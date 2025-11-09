using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services;

namespace SafeVaultApp.Pages;

public class FormSanitizationDemoModel : PageModel
{
    private readonly FormInputSanitizer _sanitizer;

    [BindProperty]
    public string Username { get; set; } = string.Empty;

    [BindProperty]
    public string Email { get; set; } = string.Empty;

    [BindProperty]
    public string Comment { get; set; } = string.Empty;

    public List<SanitizationDemoResult> SanitizationResults { get; set; } = new();

    public FormSanitizationDemoModel(FormInputSanitizer sanitizer)
    {
        _sanitizer = sanitizer;
    }

    public void OnGet()
    {
        // Initialize with example malicious inputs to demonstrate
        Username = "admin<script>alert('XSS')</script>";
        Email = "hacker@evil.com'; DROP TABLE Users; --";
        Comment = "<iframe src='javascript:alert(\"XSS\")'></iframe>'; EXEC xp_cmdshell 'format c:'; --";
    }

    public void OnPost()
    {
        SanitizationResults.Clear();

        // Sanitize and analyze username
        if (!string.IsNullOrEmpty(Username))
        {
            var usernameReport = _sanitizer.AnalyzeAndSanitize(Username);
            var sanitizedUsername = _sanitizer.SanitizeUsername(Username);
            
            SanitizationResults.Add(new SanitizationDemoResult
            {
                FieldName = "Username",
                Original = Username,
                Sanitized = sanitizedUsername,
                ThreatsBlocked = usernameReport.ThreatsDetected
            });

            // Update the bound property with sanitized value
            Username = sanitizedUsername;
        }

        // Sanitize and analyze email
        if (!string.IsNullOrEmpty(Email))
        {
            var emailReport = _sanitizer.AnalyzeAndSanitize(Email);
            var sanitizedEmail = _sanitizer.SanitizeEmail(Email);
            
            SanitizationResults.Add(new SanitizationDemoResult
            {
                FieldName = "Email",
                Original = Email,
                Sanitized = sanitizedEmail,
                ThreatsBlocked = emailReport.ThreatsDetected
            });

            Email = sanitizedEmail;
        }

        // Sanitize and analyze comment
        if (!string.IsNullOrEmpty(Comment))
        {
            var commentReport = _sanitizer.AnalyzeAndSanitize(Comment);
            var sanitizedComment = _sanitizer.SanitizeGeneralInput("comment", Comment);
            
            SanitizationResults.Add(new SanitizationDemoResult
            {
                FieldName = "Comment",
                Original = Comment,
                Sanitized = sanitizedComment,
                ThreatsBlocked = commentReport.ThreatsDetected
            });

            Comment = sanitizedComment;
        }

        // Add detailed analysis for educational purposes
        AddDetailedAnalysis();
    }

    private void AddDetailedAnalysis()
    {
        // Demonstrate specific attack patterns and how they're neutralized
        var attackExamples = new Dictionary<string, string>
        {
            ["SQL Injection"] = "'; DROP TABLE Users; --",
            ["XSS Script Tag"] = "<script>alert('XSS')</script>",
            ["XSS Event Handler"] = "<img src='x' onerror='alert(1)'>",
            ["Command Injection"] = "; rm -rf /",
            ["Path Traversal"] = "../../../etc/passwd",
            ["LDAP Injection"] = "(|(uid=admin)(uid=*))"
        };

        foreach (var example in attackExamples)
        {
            if (SanitizationResults.Any(r => r.Original.Contains(example.Value)))
                continue; // Already demonstrated

            var report = _sanitizer.AnalyzeAndSanitize(example.Value);
            if (report.WasThreatNeutralized)
            {
                SanitizationResults.Add(new SanitizationDemoResult
                {
                    FieldName = $"Example: {example.Key}",
                    Original = example.Value,
                    Sanitized = report.SanitizedInput,
                    ThreatsBlocked = report.ThreatsDetected
                });
            }
        }
    }

    public class SanitizationDemoResult
    {
        public string FieldName { get; set; } = string.Empty;
        public string Original { get; set; } = string.Empty;
        public string Sanitized { get; set; } = string.Empty;
        public List<string> ThreatsBlocked { get; set; } = new();
    }
}