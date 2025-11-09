using System.Text;
using System.Text.RegularExpressions;

namespace SafeVaultApp.Middleware;

public class InputValidationMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<InputValidationMiddleware> _logger;

    // SQL Injection patterns
    private static readonly string[] SqlInjectionPatterns = {
        @"(\b(ALTER|CREATE|DELETE|DROP|EXEC(UTE)?|INSERT|MERGE|SELECT|UPDATE|UNION|USE)\b)",
        @"(\b(EXEC|EXECUTE|SP_|XP_)\b)",
        @"(\b(SCRIPT|JAVASCRIPT|VBSCRIPT|IFRAME|OBJECT|EMBED|FORM)\b)",
        @"(--|/\*|\*/|;|'|"")",
        @"(\b(OR|AND)\s+\d+\s*=\s*\d+)",
        @"(\b(OR|AND)\s+['""][\w\s]*['""])",
        @"(UNION\s+(ALL\s+)?SELECT)",
        @"(\bSELECT\s+.*\bFROM\b)"
    };

    // XSS patterns
    private static readonly string[] XssPatterns = {
        @"<script[^>]*>.*?</script>",
        @"javascript:",
        @"vbscript:",
        @"onload\s*=",
        @"onerror\s*=",
        @"onclick\s*=",
        @"onmouseover\s*=",
        @"<iframe[^>]*>",
        @"<object[^>]*>",
        @"<embed[^>]*>",
        @"<link[^>]*>",
        @"<meta[^>]*>",
        @"eval\s*\(",
        @"expression\s*\(",
        @"alert\s*\(",
        @"confirm\s*\(",
        @"prompt\s*\("
    };

    // Path traversal patterns
    private static readonly string[] PathTraversalPatterns = {
        @"\.\.[\\/]",
        @"[\\/]\.\.[\\/]",
        @"\.\.\\",
        @"\.\./",
        @"%2e%2e%2f",
        @"%2e%2e%5c",
        @"..%2f",
        @"..%5c"
    };

    // Command injection patterns
    private static readonly string[] CommandInjectionPatterns = {
        @";\s*(rm|del|format|fdisk)",
        @";\s*(cat|type|more|less)\s+",
        @";\s*(ls|dir)\s*",
        @";\s*(whoami|id|pwd)\s*",
        @";\s*(nc|netcat|telnet)\s+",
        @"&\s*(rm|del|format)",
        @"\|\s*(rm|del|format)",
        @"`[^`]*`",
        @"\$\([^)]*\)"
    };

    // LDAP injection patterns
    private static readonly string[] LdapInjectionPatterns = {
        @"\(\|\(",
        @"\)&\(",
        @"\*\)\(",
        @"\(\&\(",
        @"\(\!\(",
        @"\)\(\|"
    };

    public InputValidationMiddleware(RequestDelegate next, ILogger<InputValidationMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Only validate POST, PUT, PATCH requests with form data or JSON
        if (HttpMethods.IsPost(context.Request.Method) || 
            HttpMethods.IsPut(context.Request.Method) || 
            HttpMethods.IsPatch(context.Request.Method))
        {
            var validationResult = await ValidateRequest(context);
            if (!validationResult.IsValid)
            {
                _logger.LogWarning("Input validation failed: {Reason} from IP: {RemoteIpAddress}", 
                    validationResult.Reason, context.Connection.RemoteIpAddress);
                
                context.Response.StatusCode = 400;
                await context.Response.WriteAsync($"Invalid input detected: {validationResult.Reason}");
                return;
            }
        }

        // Validate query parameters for all requests
        var queryValidationResult = ValidateQueryParameters(context);
        if (!queryValidationResult.IsValid)
        {
            _logger.LogWarning("Query parameter validation failed: {Reason} from IP: {RemoteIpAddress}", 
                queryValidationResult.Reason, context.Connection.RemoteIpAddress);
            
            context.Response.StatusCode = 400;
            await context.Response.WriteAsync($"Invalid query parameter detected: {queryValidationResult.Reason}");
            return;
        }

        await _next(context);
    }

    private async Task<ValidationResult> ValidateRequest(HttpContext context)
    {
        try
        {
            // Validate form data
            if (context.Request.HasFormContentType)
            {
                var form = await context.Request.ReadFormAsync();
                foreach (var field in form)
                {
                    var result = ValidateInput(field.Key, field.Value.ToString() ?? string.Empty);
                    if (!result.IsValid)
                        return result;
                }
            }
            // Validate JSON body
            else if (context.Request.ContentType?.Contains("application/json") == true)
            {
                context.Request.EnableBuffering();
                using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
                var body = await reader.ReadToEndAsync();
                context.Request.Body.Position = 0;

                var result = ValidateInput("JSON Body", body);
                if (!result.IsValid)
                    return result;
            }

            return new ValidationResult { IsValid = true };
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error during input validation");
            return new ValidationResult { IsValid = false, Reason = "Validation error occurred" };
        }
    }

    private ValidationResult ValidateQueryParameters(HttpContext context)
    {
        foreach (var param in context.Request.Query)
        {
            var result = ValidateInput(param.Key, param.Value.ToString() ?? string.Empty);
            if (!result.IsValid)
                return result;
        }
        return new ValidationResult { IsValid = true };
    }

    private ValidationResult ValidateInput(string fieldName, string value)
    {
        if (string.IsNullOrEmpty(value))
            return new ValidationResult { IsValid = true };

        // Check for SQL Injection
        var sqlResult = ValidateSqlInjection(fieldName, value);
        if (!sqlResult.IsValid) return sqlResult;

        // Check for XSS
        var xssResult = ValidateXss(fieldName, value);
        if (!xssResult.IsValid) return xssResult;

        // Check for Path Traversal
        var pathResult = ValidatePathTraversal(fieldName, value);
        if (!pathResult.IsValid) return pathResult;

        // Check for Buffer Overflow
        var bufferResult = ValidateBufferOverflow(fieldName, value);
        if (!bufferResult.IsValid) return bufferResult;

        // Check for Command Injection
        var commandResult = ValidateCommandInjection(fieldName, value);
        if (!commandResult.IsValid) return commandResult;

        // Check for LDAP Injection
        var ldapResult = ValidateLdapInjection(fieldName, value);
        if (!ldapResult.IsValid) return ldapResult;

        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input for SQL injection patterns
    /// </summary>
    private ValidationResult ValidateSqlInjection(string fieldName, string value)
    {
        foreach (var pattern in SqlInjectionPatterns)
        {
            if (Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase))
            {
                return new ValidationResult 
                { 
                    IsValid = false, 
                    Reason = $"Potential SQL injection detected in field '{fieldName}'" 
                };
            }
        }
        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input for Cross-Site Scripting (XSS) patterns
    /// </summary>
    private ValidationResult ValidateXss(string fieldName, string value)
    {
        foreach (var pattern in XssPatterns)
        {
            if (Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase))
            {
                return new ValidationResult 
                { 
                    IsValid = false, 
                    Reason = $"Potential XSS attack detected in field '{fieldName}'" 
                };
            }
        }
        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input for path traversal attack patterns
    /// </summary>
    private ValidationResult ValidatePathTraversal(string fieldName, string value)
    {
        foreach (var pattern in PathTraversalPatterns)
        {
            if (Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase))
            {
                return new ValidationResult 
                { 
                    IsValid = false, 
                    Reason = $"Potential path traversal attack detected in field '{fieldName}'" 
                };
            }
        }
        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input length to prevent buffer overflow attacks
    /// </summary>
    private ValidationResult ValidateBufferOverflow(string fieldName, string value)
    {
        const int MaxInputLength = 10000;
        
        if (value.Length > MaxInputLength)
        {
            return new ValidationResult 
            { 
                IsValid = false, 
                Reason = $"Input too long in field '{fieldName}' (max {MaxInputLength} characters)" 
            };
        }
        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input for command injection patterns
    /// </summary>
    private ValidationResult ValidateCommandInjection(string fieldName, string value)
    {
        foreach (var pattern in CommandInjectionPatterns)
        {
            if (Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase))
            {
                return new ValidationResult 
                { 
                    IsValid = false, 
                    Reason = $"Potential command injection detected in field '{fieldName}'" 
                };
            }
        }
        return new ValidationResult { IsValid = true };
    }

    /// <summary>
    /// Validates input for LDAP injection patterns
    /// </summary>
    private ValidationResult ValidateLdapInjection(string fieldName, string value)
    {
        foreach (var pattern in LdapInjectionPatterns)
        {
            if (Regex.IsMatch(value, pattern, RegexOptions.IgnoreCase))
            {
                return new ValidationResult 
                { 
                    IsValid = false, 
                    Reason = $"Potential LDAP injection detected in field '{fieldName}'" 
                };
            }
        }
        return new ValidationResult { IsValid = true };
    }

    private class ValidationResult
    {
        public bool IsValid { get; set; }
        public string Reason { get; set; } = string.Empty;
    }
}