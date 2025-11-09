using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http.Features;

namespace SafeVaultApp.Middleware;

public class InputSanitizationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<InputSanitizationMiddleware> _logger;
    private readonly InputSanitizationOptions _options;

    public InputSanitizationMiddleware(RequestDelegate next, ILogger<InputSanitizationMiddleware> logger, InputSanitizationOptions? options = null)
    {
        _next = next;
        _logger = logger;
        _options = options ?? new InputSanitizationOptions();
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Only sanitize POST, PUT, PATCH requests with form data or JSON
        if (HttpMethods.IsPost(context.Request.Method) || 
            HttpMethods.IsPut(context.Request.Method) || 
            HttpMethods.IsPatch(context.Request.Method))
        {
            await SanitizeRequest(context);
        }

        // Always sanitize query parameters
        SanitizeQueryParameters(context);

        await _next(context);
    }

    private async Task SanitizeRequest(HttpContext context)
    {
        try
        {
            // Sanitize form data
            if (context.Request.HasFormContentType)
            {
                var form = await context.Request.ReadFormAsync();
                var sanitizedForm = new Dictionary<string, Microsoft.Extensions.Primitives.StringValues>(StringComparer.OrdinalIgnoreCase);

                foreach (var field in form)
                {
                    // Keep excluded fields (like password) untouched
                    if (_options.ExcludedFields.Contains(field.Key, StringComparer.OrdinalIgnoreCase))
                    {
                        sanitizedForm[field.Key] = field.Value;
                        continue;
                    }

                    var sanitizedValue = SanitizeInput(field.Key, field.Value.ToString());
                    sanitizedForm[field.Key] = sanitizedValue.SanitizedValue;

                    if (sanitizedValue.WasSanitized)
                    {
                        _logger.LogInformation("Sanitized field '{FieldName}': {Original} -> {Sanitized}", 
                            field.Key, field.Value, sanitizedValue.SanitizedValue);
                    }
                }

                // Replace the form collection so downstream code sees sanitized values
                var newForm = new FormCollection(sanitizedForm);
                context.Features.Set<IFormFeature>(new FormFeature(newForm));
            }
            // Sanitize JSON body
            else if (context.Request.ContentType?.Contains("application/json") == true)
            {
                context.Request.EnableBuffering();
                using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
                var body = await reader.ReadToEndAsync();
                context.Request.Body.Position = 0;

                var sanitizedResult = SanitizeJsonContent(body);
                if (sanitizedResult.WasSanitized)
                {
                    _logger.LogInformation("Sanitized JSON body content");
                    // Replace the body content with sanitized JSON
                    var sanitizedBytes = Encoding.UTF8.GetBytes(sanitizedResult.SanitizedValue);
                    context.Request.Body = new MemoryStream(sanitizedBytes);
                    context.Request.Body.Position = 0;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during input sanitization");
        }
    }

    private void SanitizeQueryParameters(HttpContext context)
    {
        var sanitizedQuery = new Dictionary<string, Microsoft.Extensions.Primitives.StringValues>();
        bool wasModified = false;

        foreach (var param in context.Request.Query)
        {
            var sanitizedResult = SanitizeInput(param.Key, param.Value.ToString());
            sanitizedQuery[param.Key] = sanitizedResult.SanitizedValue;

            if (sanitizedResult.WasSanitized)
            {
                wasModified = true;
                _logger.LogInformation("Sanitized query parameter '{ParamName}': {Original} -> {Sanitized}", 
                    param.Key, param.Value, sanitizedResult.SanitizedValue);
            }
        }

        if (wasModified)
        {
            context.Request.Query = new QueryCollection(sanitizedQuery);
        }
    }

    private SanitizationResult SanitizeInput(string fieldName, string value)
    {
        if (string.IsNullOrEmpty(value))
            return new SanitizationResult { SanitizedValue = value, WasSanitized = false };

        // Skip sanitization for excluded fields (like passwords)
        if (_options.ExcludedFields.Contains(fieldName))
        {
            return new SanitizationResult { SanitizedValue = value, WasSanitized = false, OriginalValue = value };
        }

        var originalValue = value;
        var sanitizedValue = value;

        // Apply sanitization methods in order, preserving data integrity
        sanitizedValue = SanitizeSqlInjection(sanitizedValue);
        sanitizedValue = SanitizeXss(sanitizedValue);
        sanitizedValue = SanitizePathTraversal(sanitizedValue);
        sanitizedValue = SanitizeCommandInjection(sanitizedValue);
        sanitizedValue = SanitizeLdapInjection(sanitizedValue);
        sanitizedValue = SanitizeBufferOverflow(sanitizedValue);
        sanitizedValue = NormalizeWhitespace(sanitizedValue);

        // Ensure data integrity - if sanitization removed too much content, log a warning
        if (_options.PreserveDataIntegrity && sanitizedValue.Length < originalValue.Length * 0.5)
        {
            _logger.LogWarning("Significant content reduction in field '{FieldName}': {OriginalLength} -> {SanitizedLength}", 
                fieldName, originalValue.Length, sanitizedValue.Length);
        }

        var wasSanitized = !string.Equals(originalValue, sanitizedValue, StringComparison.Ordinal);

        return new SanitizationResult 
        { 
            SanitizedValue = sanitizedValue, 
            WasSanitized = wasSanitized,
            OriginalValue = originalValue
        };
    }

    /// <summary>
    /// Sanitizes SQL injection patterns by removing or encoding dangerous SQL keywords and characters
    /// </summary>
    private string SanitizeSqlInjection(string input)
    {
        if (_options.RemoveSqlKeywords)
        {
            // Remove SQL comments
            input = Regex.Replace(input, @"--.*$", "", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            input = Regex.Replace(input, @"/\*.*?\*/", "", RegexOptions.Singleline | RegexOptions.IgnoreCase);

            // Remove dangerous SQL keywords
            var sqlKeywords = new[] { "DROP", "DELETE", "TRUNCATE", "ALTER", "CREATE", "EXEC", "EXECUTE", "SP_", "XP_" };
            foreach (var keyword in sqlKeywords)
            {
                input = Regex.Replace(input, $@"\b{keyword}\b", "", RegexOptions.IgnoreCase);
            }

            // Remove UNION attacks
            input = Regex.Replace(input, @"\bUNION\s+(ALL\s+)?SELECT\b", "", RegexOptions.IgnoreCase);
        }

        // Escape single quotes by doubling them (standard SQL escaping)
        input = input.Replace("'", "''");

        // Remove or escape semicolons that could terminate statements
        if (_options.RemoveSemicolons)
        {
            input = input.Replace(";", "");
        }

        return input;
    }

    /// <summary>
    /// Sanitizes XSS patterns by HTML encoding or removing dangerous tags and scripts
    /// </summary>
    private string SanitizeXss(string input)
    {
        if (_options.HtmlEncode)
        {
            // HTML encode the entire input
            input = HttpUtility.HtmlEncode(input);
        }
        else
        {
            // Remove script tags and their content
            input = Regex.Replace(input, @"<script[^>]*>.*?</script>", "", RegexOptions.Singleline | RegexOptions.IgnoreCase);
            
            // Remove dangerous HTML tags
            var dangerousTags = new[] { "iframe", "object", "embed", "form", "input", "textarea", "button" };
            foreach (var tag in dangerousTags)
            {
                input = Regex.Replace(input, $@"<{tag}[^>]*>.*?</{tag}>", "", RegexOptions.Singleline | RegexOptions.IgnoreCase);
                input = Regex.Replace(input, $@"<{tag}[^>]*/>", "", RegexOptions.IgnoreCase);
            }

            // Remove event handlers
            input = Regex.Replace(input, @"on\w+\s*=\s*[""'][^""']*[""']", "", RegexOptions.IgnoreCase);

            // Remove javascript: and vbscript: protocols
            input = Regex.Replace(input, @"javascript\s*:", "", RegexOptions.IgnoreCase);
            input = Regex.Replace(input, @"vbscript\s*:", "", RegexOptions.IgnoreCase);
        }

        return input;
    }

    /// <summary>
    /// Sanitizes path traversal patterns by removing directory traversal sequences
    /// </summary>
    private string SanitizePathTraversal(string input)
    {
        // Remove various forms of directory traversal
        input = Regex.Replace(input, @"\.\.[\\/]", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"[\\/]\.\.[\\/]", "/", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\.\.\\", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\.\./", "", RegexOptions.IgnoreCase);

        // Remove URL-encoded traversal attempts
        input = Regex.Replace(input, @"%2e%2e%2f", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"%2e%2e%5c", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\.\.%2f", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\.\.%5c", "", RegexOptions.IgnoreCase);

        return input;
    }

    /// <summary>
    /// Sanitizes command injection patterns by removing dangerous command sequences
    /// </summary>
    private string SanitizeCommandInjection(string input)
    {
        // Remove command separators when followed by dangerous commands
        input = Regex.Replace(input, @";\s*(rm|del|format|fdisk|cat|type|more|less|ls|dir|whoami|id|pwd|nc|netcat|telnet)\b", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"[&|]\s*(rm|del|format|fdisk)\b", "", RegexOptions.IgnoreCase);

        // Remove command substitution patterns
        input = Regex.Replace(input, @"`[^`]*`", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\$\([^)]*\)", "", RegexOptions.IgnoreCase);

        return input;
    }

    /// <summary>
    /// Sanitizes LDAP injection patterns by removing LDAP filter manipulation characters
    /// </summary>
    private string SanitizeLdapInjection(string input)
    {
        // Escape LDAP special characters
        input = input.Replace("(", "\\(");
        input = input.Replace(")", "\\)");
        input = input.Replace("*", "\\*");
        input = input.Replace("\\", "\\\\");
        input = input.Replace("/", "\\/");

        // Remove dangerous LDAP filter patterns
        input = Regex.Replace(input, @"\(\|\(", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\)&\(", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\*\)\(", "", RegexOptions.IgnoreCase);

        return input;
    }

    /// <summary>
    /// Prevents buffer overflow by truncating input to maximum length
    /// </summary>
    private string SanitizeBufferOverflow(string input)
    {
        if (input.Length > _options.MaxInputLength)
        {
            return input.Substring(0, _options.MaxInputLength);
        }
        return input;
    }

    /// <summary>
    /// Normalizes whitespace to prevent whitespace-based attacks
    /// </summary>
    private string NormalizeWhitespace(string input)
    {
        if (_options.NormalizeWhitespace)
        {
            // Replace multiple whitespace characters with single space
            input = Regex.Replace(input, @"\s+", " ", RegexOptions.Multiline);
            
            // Trim leading and trailing whitespace
            input = input.Trim();
        }

        return input;
    }

    /// <summary>
    /// Sanitizes JSON content while preserving structure
    /// </summary>
    private SanitizationResult SanitizeJsonContent(string jsonContent)
    {
        try
        {
            var originalContent = jsonContent;

            if (string.IsNullOrWhiteSpace(jsonContent))
            {
                return new SanitizationResult { SanitizedValue = jsonContent, WasSanitized = false, OriginalValue = jsonContent };
            }

            // Parse JSON into mutable JsonNode and sanitize string values recursively
            var node = JsonNode.Parse(jsonContent);
            if (node == null)
            {
                return new SanitizationResult { SanitizedValue = jsonContent, WasSanitized = false, OriginalValue = jsonContent };
            }

            bool changed = false;
            void SanitizeNode(JsonNode? n)
            {
                if (n == null) return;

                if (n is JsonObject jo)
                {
                    // Iterate over a snapshot of keys to allow modification
                    foreach (var prop in jo.ToList())
                    {
                        var child = jo[prop.Key];
                        if (child is JsonValue cv)
                        {
                            var value = cv.GetValue<string?>();
                            if (value != null)
                            {
                                var sanitized = SanitizeInput("json_value", value);
                                if (sanitized.WasSanitized)
                                {
                                    changed = true;
                                    jo[prop.Key] = sanitized.SanitizedValue;
                                }
                                continue;
                            }
                        }

                        // Recurse for non-string or complex children
                        SanitizeNode(child);
                    }
                }
                else if (n is JsonArray ja)
                {
                    for (int i = 0; i < ja.Count; i++)
                    {
                        var child = ja[i];
                        if (child is JsonValue cv)
                        {
                            var value = cv.GetValue<string?>();
                            if (value != null)
                            {
                                var sanitized = SanitizeInput("json_value", value);
                                if (sanitized.WasSanitized)
                                {
                                    changed = true;
                                    ja[i] = sanitized.SanitizedValue;
                                }
                                continue;
                            }
                        }

                        SanitizeNode(child);
                    }
                }
                // JsonValue leaves are handled by their parent containers above
            }

            SanitizeNode(node);

            var sanitizedContent = node.ToJsonString(new JsonSerializerOptions { WriteIndented = false });

            return new SanitizationResult
            {
                SanitizedValue = sanitizedContent,
                WasSanitized = changed,
                OriginalValue = originalContent
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "JSON sanitization failed; leaving body unmodified");
            return new SanitizationResult
            {
                SanitizedValue = jsonContent,
                WasSanitized = false,
                OriginalValue = jsonContent
            };
        }
    }

    private class SanitizationResult
    {
        public string SanitizedValue { get; set; } = string.Empty;
        public bool WasSanitized { get; set; }
        public string OriginalValue { get; set; } = string.Empty;
    }
}