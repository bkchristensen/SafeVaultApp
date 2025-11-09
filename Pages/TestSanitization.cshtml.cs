using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SafeVaultApp.Pages;

public class TestSanitizationModel : PageModel
{
    [BindProperty]
    public string SqlTest { get; set; } = string.Empty;

    [BindProperty]
    public string XssTest { get; set; } = string.Empty;

    [BindProperty]
    public string PathTest { get; set; } = string.Empty;

    [BindProperty]
    public string CommandTest { get; set; } = string.Empty;

    [BindProperty]
    public string LdapTest { get; set; } = string.Empty;

    [BindProperty]
    public string WhitespaceTest { get; set; } = string.Empty;

    [BindProperty]
    public string NormalTest { get; set; } = string.Empty;

    [BindProperty]
    public string Password { get; set; } = string.Empty;

    public List<SanitizationResult> TestResults { get; set; } = new();

    public void OnGet()
    {
        // Initialize with example values
        SqlTest = "admin'; DROP TABLE Users; --";
        XssTest = "<script>alert('XSS')</script>";
        PathTest = "../../../etc/passwd";
        CommandTest = "file.txt; rm -rf /";
        LdapTest = "(|(uid=admin)(uid=*))";
        WhitespaceTest = "  multiple    spaces   ";
        NormalTest = "This is normal text";
    }

    public void OnPost()
    {
        // Capture the sanitized values (they would have been processed by middleware)
        var originalValues = new Dictionary<string, string>
        {
            { "SQL Test", Request.Query["sqlTest"].FirstOrDefault() ?? SqlTest },
            { "XSS Test", Request.Query["xssTest"].FirstOrDefault() ?? XssTest },
            { "Path Test", Request.Query["pathTest"].FirstOrDefault() ?? PathTest },
            { "Command Test", Request.Query["commandTest"].FirstOrDefault() ?? CommandTest },
            { "LDAP Test", Request.Query["ldapTest"].FirstOrDefault() ?? LdapTest },
            { "Whitespace Test", Request.Query["whitespaceTest"].FirstOrDefault() ?? WhitespaceTest },
            { "Normal Test", Request.Query["normalTest"].FirstOrDefault() ?? NormalTest }
        };

        // Show results (in a real scenario, you'd compare original vs sanitized)
        TestResults = originalValues.Select(kvp => new SanitizationResult
        {
            FieldName = kvp.Key,
            OriginalValue = GetOriginalValue(kvp.Key),
            SanitizedValue = kvp.Value,
            WasSanitized = GetOriginalValue(kvp.Key) != kvp.Value
        }).ToList();
    }

    private string GetOriginalValue(string fieldName)
    {
        return fieldName switch
        {
            "SQL Test" => "admin'; DROP TABLE Users; --",
            "XSS Test" => "<script>alert('XSS')</script>",
            "Path Test" => "../../../etc/passwd",
            "Command Test" => "file.txt; rm -rf /",
            "LDAP Test" => "(|(uid=admin)(uid=*))",
            "Whitespace Test" => "  multiple    spaces   ",
            "Normal Test" => "This is normal text",
            _ => ""
        };
    }

    public class SanitizationResult
    {
        public string FieldName { get; set; } = string.Empty;
        public string OriginalValue { get; set; } = string.Empty;
        public string SanitizedValue { get; set; } = string.Empty;
        public bool WasSanitized { get; set; }
    }
}