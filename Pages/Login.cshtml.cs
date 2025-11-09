using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace SafeVaultApp.Pages
{
    public class LoginModel : PageModel
    {
    private readonly SafeVaultApp.Services.AuthenticationService _authService;
        private readonly ILogger<LoginModel> _logger;

        public LoginModel(SafeVaultApp.Services.AuthenticationService authService, ILogger<LoginModel> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        [BindProperty]
        public string Username { get; set; } = string.Empty;

        public string ErrorMessage { get; set; } = string.Empty;
        public string SuccessMessage { get; set; } = string.Empty;

        public void OnGet()
        {
            // Display page
        }

        public async Task<IActionResult> OnPostAsync(string password)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(Username) || string.IsNullOrWhiteSpace(password))
                {
                    ErrorMessage = "Username and password are required.";
                    return Page();
                }

                _logger.LogInformation("Login attempt for username: {Username}", Username);

                var result = await _authService.LoginAsync(Username, password);

                if (result.IsSuccess)
                {
                    _logger.LogInformation("Successful login for user: {Username}", Username);
                    SuccessMessage = $"Welcome back, {result.User!.FirstName}! Login successful.";
                    
                    // Create authentication cookie with basic claims
                    var claims = new List<System.Security.Claims.Claim>
                    {
                        new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, result.User.Username),
                        new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.NameIdentifier, result.User.Id.ToString()),
                        new System.Security.Claims.Claim("FullName", (result.User.FirstName ?? string.Empty) + " " + (result.User.LastName ?? string.Empty)),
                    };

                    // Add default role claim if available
                    if (result.User != null)
                    {
                        // DefaultRoleId might be null; we leave role claims to later role assignment flows
                    }

                    var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
                    var principal = new ClaimsPrincipal(identity);

                    await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);

                    // Redirect to home after login
                    return RedirectToPage("/Index");
                }
                else
                {
                    _logger.LogWarning("Failed login attempt for username: {Username}. Reason: {Reason}", Username, result.Message);
                    ErrorMessage = result.Message;
                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during login attempt for username: {Username}", Username);
                ErrorMessage = "An unexpected error occurred. Please try again.";
                return Page();
            }
        }
    }
}