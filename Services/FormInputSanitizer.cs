using System.Text.RegularExpressions;
using System.Web;

namespace SafeVaultApp.Services;

/// <summary>
/// Service for sanitizing web form inputs with field-specific rules
/// Demonstrates how to prevent harmful scripts and queries in common form fields
/// </summary>
public class FormInputSanitizer
{
    private readonly ILogger<FormInputSanitizer> _logger;

    public FormInputSanitizer(ILogger<FormInputSanitizer> logger)
    {
        _logger = logger;
    }

    /// <summary>
    /// Sanitizes username input - removes scripts, SQL injection, and normalizes format
    /// </summary>
    /// <param name="username">Raw username input</param>
    /// <returns>Sanitized username safe for storage and display</returns>
    public string SanitizeUsername(string username)
    {
        if (string.IsNullOrEmpty(username))
            return string.Empty;

        var originalValue = username;
        var sanitized = username;

        // Step 1: Remove any HTML/Script tags that could execute
        sanitized = RemoveScriptTags(sanitized);
        
        // Step 2: Remove SQL injection patterns
        sanitized = RemoveSqlInjectionPatterns(sanitized);
        
        // Step 3: Remove special characters that could be used for attacks
        sanitized = RemoveHarmfulCharacters(sanitized);
        
        // Step 4: Normalize whitespace and length
        sanitized = NormalizeUsername(sanitized);

        if (originalValue != sanitized)
        {
            _logger.LogInformation("Username sanitized: '{Original}' -> '{Sanitized}'", originalValue, sanitized);
        }

        return sanitized;
    }

    /// <summary>
    /// Sanitizes email input - prevents XSS and maintains email format integrity
    /// </summary>
    /// <param name="email">Raw email input</param>
    /// <returns>Sanitized email safe for storage and processing</returns>
    public string SanitizeEmail(string email)
    {
        if (string.IsNullOrEmpty(email))
            return string.Empty;

        var originalValue = email;
        var sanitized = email;

        // Step 1: Remove script tags and dangerous HTML
        sanitized = RemoveScriptTags(sanitized);
        
        // Step 2: Remove SQL injection attempts
        sanitized = RemoveSqlInjectionPatterns(sanitized);
        
        // Step 3: Clean up email-specific attacks while preserving valid email format
        sanitized = SanitizeEmailSpecific(sanitized);
        
        // Step 4: Normalize email format
        sanitized = NormalizeEmail(sanitized);

        if (originalValue != sanitized)
        {
            _logger.LogInformation("Email sanitized: '{Original}' -> '{Sanitized}'", originalValue, sanitized);
        }

        return sanitized;
    }

    /// <summary>
    /// Comprehensive form sanitization for any text input
    /// </summary>
    /// <param name="fieldName">Name of the field being sanitized</param>
    /// <param name="input">Raw input value</param>
    /// <returns>Sanitized input safe for processing</returns>
    public string SanitizeGeneralInput(string fieldName, string input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;

        var originalValue = input;
        var sanitized = input;

        // Apply comprehensive sanitization
        sanitized = RemoveScriptTags(sanitized);
        sanitized = RemoveSqlInjectionPatterns(sanitized);
        sanitized = RemoveCommandInjection(sanitized);
        sanitized = RemovePathTraversal(sanitized);
        sanitized = HtmlEncodeDangerous(sanitized);
        sanitized = NormalizeWhitespace(sanitized);
        sanitized = TruncateToSafeLength(sanitized);

        if (originalValue != sanitized)
        {
            _logger.LogInformation("Field '{FieldName}' sanitized: '{Original}' -> '{Sanitized}'", 
                fieldName, originalValue, sanitized);
        }

        return sanitized;
    }

    /// <summary>
    /// Demonstrates how various attack vectors are neutralized
    /// </summary>
    /// <param name="maliciousInput">Input containing potential attacks</param>
    /// <returns>Report showing what was blocked and how</returns>
    public SanitizationReport AnalyzeAndSanitize(string maliciousInput)
    {
        var report = new SanitizationReport
        {
            OriginalInput = maliciousInput,
            ThreatsDetected = new List<string>(),
            SanitizationSteps = new List<string>()
        };

        if (string.IsNullOrEmpty(maliciousInput))
        {
            report.SanitizedInput = string.Empty;
            return report;
        }

        var current = maliciousInput;

        // Check and remove script tags
        var scriptCleaned = RemoveScriptTags(current);
        if (scriptCleaned != current)
        {
            report.ThreatsDetected.Add("XSS Script Tags");
            report.SanitizationSteps.Add($"Removed script tags: '{current}' -> '{scriptCleaned}'");
            current = scriptCleaned;
        }

        // Check and remove SQL injection
        var sqlCleaned = RemoveSqlInjectionPatterns(current);
        if (sqlCleaned != current)
        {
            report.ThreatsDetected.Add("SQL Injection");
            report.SanitizationSteps.Add($"Removed SQL injection: '{current}' -> '{sqlCleaned}'");
            current = sqlCleaned;
        }

        // Check and remove command injection
        var cmdCleaned = RemoveCommandInjection(current);
        if (cmdCleaned != current)
        {
            report.ThreatsDetected.Add("Command Injection");
            report.SanitizationSteps.Add($"Removed command injection: '{current}' -> '{cmdCleaned}'");
            current = cmdCleaned;
        }

        // Check and remove path traversal
        var pathCleaned = RemovePathTraversal(current);
        if (pathCleaned != current)
        {
            report.ThreatsDetected.Add("Path Traversal");
            report.SanitizationSteps.Add($"Removed path traversal: '{current}' -> '{pathCleaned}'");
            current = pathCleaned;
        }

        report.SanitizedInput = current;
        report.WasThreatNeutralized = report.ThreatsDetected.Any();

        return report;
    }

    #region Private Sanitization Methods

    private string RemoveScriptTags(string input)
    {
        // Remove script tags and their content
        input = Regex.Replace(input, @"<script[^>]*>.*?</script>", "", RegexOptions.Singleline | RegexOptions.IgnoreCase);
        
        // Remove other dangerous tags
        var dangerousTags = new[] { "iframe", "object", "embed", "form", "svg", "math" };
        foreach (var tag in dangerousTags)
        {
            input = Regex.Replace(input, $@"<{tag}[^>]*>.*?</{tag}>", "", RegexOptions.Singleline | RegexOptions.IgnoreCase);
            input = Regex.Replace(input, $@"<{tag}[^>]*/>", "", RegexOptions.IgnoreCase);
        }

        // Remove event handlers (onclick, onload, etc.)
        input = Regex.Replace(input, @"on\w+\s*=\s*[""'][^""']*[""']", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"on\w+\s*=\s*[^>\s]+", "", RegexOptions.IgnoreCase);
        
        // Remove dangerous protocols
        input = Regex.Replace(input, @"javascript\s*:", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"vbscript\s*:", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"data\s*:", "", RegexOptions.IgnoreCase);
        
        // Remove dangerous functions and properties
        input = Regex.Replace(input, @"\balert\s*\(", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\beval\s*\(", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\bdocument\.cookie", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\bdocument\.location", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\bwindow\.location", "", RegexOptions.IgnoreCase);
        
        // Remove CSS expression attacks
        input = Regex.Replace(input, @"expression\s*\(", "", RegexOptions.IgnoreCase);

        return input;
    }

    private string RemoveSqlInjectionPatterns(string input)
    {
        // Remove SQL comments
        input = Regex.Replace(input, @"--.*$", "", RegexOptions.Multiline);
        input = Regex.Replace(input, @"/\*.*?\*/", "", RegexOptions.Singleline);

        // Remove dangerous SQL keywords
        var sqlKeywords = new[] { "DROP", "DELETE", "TRUNCATE", "ALTER", "CREATE", "EXEC", "EXECUTE", "INSERT", "UPDATE" };
        foreach (var keyword in sqlKeywords)
        {
            input = Regex.Replace(input, $@"\b{keyword}\b", "", RegexOptions.IgnoreCase);
        }

        // Remove UNION attacks
        input = Regex.Replace(input, @"\bUNION\s+(ALL\s+)?SELECT\b", "", RegexOptions.IgnoreCase);

        // Escape single quotes
        input = input.Replace("'", "''");

        // Remove semicolons that could terminate statements
        input = input.Replace(";", "");

        return input;
    }

    private string RemoveCommandInjection(string input)
    {
        // Remove command separators with dangerous commands
        input = Regex.Replace(input, @"[;&|]\s*(rm|del|format|fdisk|cat|type|dir|ls|whoami|id|pwd)\b", "", RegexOptions.IgnoreCase);
        
        // Remove command substitution
        input = Regex.Replace(input, @"`[^`]*`", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"\$\([^)]*\)", "", RegexOptions.IgnoreCase);

        return input;
    }

    private string RemovePathTraversal(string input)
    {
        // Remove directory traversal patterns
        input = Regex.Replace(input, @"\.\.[\\/]", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"[\\/]\.\.[\\/]", "/", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"%2e%2e%2f", "", RegexOptions.IgnoreCase);
        input = Regex.Replace(input, @"%2e%2e%5c", "", RegexOptions.IgnoreCase);

        return input;
    }

    private string RemoveHarmfulCharacters(string input)
    {
        // Remove characters commonly used in attacks but not needed in usernames
        input = Regex.Replace(input, @"[<>""'&\\/]", "", RegexOptions.IgnoreCase);
        return input;
    }

    private string HtmlEncodeDangerous(string input)
    {
        // HTML encode remaining potentially dangerous characters
        input = input.Replace("<", "&lt;")
                    .Replace(">", "&gt;")
                    .Replace("\"", "&quot;")
                    .Replace("&", "&amp;");
        return input;
    }

    private string NormalizeUsername(string input)
    {
        // Normalize whitespace
        input = Regex.Replace(input, @"\s+", " ").Trim();
        
        // Limit length for usernames
        if (input.Length > 50)
            input = input.Substring(0, 50);

        return input;
    }

    private string NormalizeEmail(string input)
    {
        // Normalize whitespace but preserve email structure
        input = input.Trim();
        
        // Convert to lowercase for consistency
        input = input.ToLowerInvariant();
        
        // Limit length for emails
        if (input.Length > 254) // RFC 5321 limit
            input = input.Substring(0, 254);

        return input;
    }

    private string SanitizeEmailSpecific(string input)
    {
        // Remove multiple @ symbols (keep only the last one for valid email)
        var atCount = input.Count(c => c == '@');
        if (atCount > 1)
        {
            var lastAtIndex = input.LastIndexOf('@');
            input = input.Substring(0, lastAtIndex).Replace("@", "") + input.Substring(lastAtIndex);
        }

        return input;
    }

    private string NormalizeWhitespace(string input)
    {
        return Regex.Replace(input, @"\s+", " ").Trim();
    }

    private string TruncateToSafeLength(string input, int maxLength = 1000)
    {
        return input.Length > maxLength ? input.Substring(0, maxLength) : input;
    }

    #endregion

    public class SanitizationReport
    {
        public string OriginalInput { get; set; } = string.Empty;
        public string SanitizedInput { get; set; } = string.Empty;
        public List<string> ThreatsDetected { get; set; } = new();
        public List<string> SanitizationSteps { get; set; } = new();
        public bool WasThreatNeutralized { get; set; }
    }
}