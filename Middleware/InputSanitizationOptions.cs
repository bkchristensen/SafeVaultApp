namespace SafeVaultApp.Middleware;

/// <summary>
/// Configuration options for input sanitization middleware
/// </summary>
public class InputSanitizationOptions
{
    /// <summary>
    /// Maximum allowed input length (default: 10000 characters)
    /// </summary>
    public int MaxInputLength { get; set; } = 10000;

    /// <summary>
    /// Whether to HTML encode potentially dangerous content (default: true)
    /// </summary>
    public bool HtmlEncode { get; set; } = true;

    /// <summary>
    /// Whether to remove SQL keywords entirely (default: true)
    /// </summary>
    public bool RemoveSqlKeywords { get; set; } = true;

    /// <summary>
    /// Whether to remove semicolons that could terminate SQL statements (default: true)
    /// </summary>
    public bool RemoveSemicolons { get; set; } = true;

    /// <summary>
    /// Whether to normalize whitespace (default: true)
    /// </summary>
    public bool NormalizeWhitespace { get; set; } = true;

    /// <summary>
    /// Whether to log sanitization actions (default: true)
    /// </summary>
    public bool LogSanitization { get; set; } = true;

    /// <summary>
    /// Fields that should be excluded from sanitization (e.g., password fields, encoded data)
    /// </summary>
    public HashSet<string> ExcludedFields { get; set; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "password",
        "confirmpassword",
        "currentpassword",
        "newpassword"
    };

    /// <summary>
    /// Whether to preserve data integrity by maintaining original structure where possible
    /// </summary>
    public bool PreserveDataIntegrity { get; set; } = true;
}