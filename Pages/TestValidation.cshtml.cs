using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SafeVaultApp.Pages;

public class TestValidationModel : PageModel
{
    [BindProperty]
    public string TestInput { get; set; } = string.Empty;

    [BindProperty]
    public string PathInput { get; set; } = string.Empty;

    public string ValidationResult { get; set; } = string.Empty;

    public void OnGet()
    {
        // Initialize the page
    }

    public void OnPost()
    {
        // If we reach this point, the input validation middleware allowed the request
        ValidationResult = "Input validation successful! Your inputs passed all security checks.";
    }
}