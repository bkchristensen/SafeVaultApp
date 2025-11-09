using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services;
using SafeVaultApp.Data;
using System.ComponentModel.DataAnnotations;

namespace SafeVaultApp.Pages
{
    public class RegisterModel : PageModel
    {
        private readonly AuthenticationService _authService;
        private readonly ILogger<RegisterModel> _logger;

        public RegisterModel(AuthenticationService authService, ILogger<RegisterModel> logger)
        {
            _authService = authService;
            _logger = logger;
        }

        [BindProperty]
        public string Username { get; set; } = string.Empty;

        [BindProperty]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [BindProperty]
        public string FirstName { get; set; } = string.Empty;

        [BindProperty]
        public string LastName { get; set; } = string.Empty;

        [BindProperty]
        public string Password { get; set; } = string.Empty;

        [BindProperty]
        public string ConfirmPassword { get; set; } = string.Empty;

        [TempData]
        public string? ErrorMessage { get; set; }

        [TempData]
        public string? SuccessMessage { get; set; }

        public bool ShowPasswordStrength => !string.IsNullOrEmpty(Password);

        public class PasswordStrengthInfo
        {
            public bool MeetsMinLength { get; set; }
            public bool HasUppercase { get; set; }
            public bool HasLowercase { get; set; }
            public bool HasNumber { get; set; }
            public bool HasSpecialChar { get; set; }
            public int Score { get; set; }
            public string Strength { get; set; } = "Weak";
            public string ColorClass { get; set; } = "text-danger";
        }

        public PasswordStrengthInfo GetPasswordStrength()
        {
            var info = new PasswordStrengthInfo();
            
            if (string.IsNullOrEmpty(Password))
                return info;

            info.MeetsMinLength = Password.Length >= 8;
            info.HasUppercase = Password.Any(char.IsUpper);
            info.HasLowercase = Password.Any(char.IsLower);
            info.HasNumber = Password.Any(char.IsDigit);
            info.HasSpecialChar = Password.Any(c => "!@#$%^&*()_+-=[]{}|;':\",./<>?".Contains(c));

            // Calculate score
            if (info.MeetsMinLength) info.Score++;
            if (info.HasUppercase) info.Score++;
            if (info.HasLowercase) info.Score++;
            if (info.HasNumber) info.Score++;
            if (info.HasSpecialChar) info.Score++;

            // Determine strength and color
            info.Strength = info.Score switch
            {
                0 or 1 or 2 => "Weak",
                3 => "Fair",
                4 => "Good", 
                5 => "Strong",
                _ => "Weak"
            };

            info.ColorClass = info.Score switch
            {
                0 or 1 or 2 => "text-danger",
                3 => "text-warning",
                4 => "text-info",
                5 => "text-success",
                _ => "text-danger"
            };

            return info;
        }

        public void OnGet()
        {
            // Initialize page
        }

        public async Task<IActionResult> OnPostAsync()
        {
            try
            {
                // Clear previous messages
                ErrorMessage = null;
                SuccessMessage = null;

                // Validate input
                if (!ModelState.IsValid)
                {
                    return Page();
                }

                // Validate required fields
                if (string.IsNullOrWhiteSpace(Username))
                {
                    ModelState.AddModelError(nameof(Username), "Username is required.");
                    return Page();
                }

                if (string.IsNullOrWhiteSpace(Email))
                {
                    ModelState.AddModelError(nameof(Email), "Email is required.");
                    return Page();
                }

                if (string.IsNullOrWhiteSpace(Password))
                {
                    ModelState.AddModelError(nameof(Password), "Password is required.");
                    return Page();
                }

                // Validate password confirmation
                if (Password != ConfirmPassword)
                {
                    ModelState.AddModelError(nameof(ConfirmPassword), "Passwords do not match.");
                    return Page();
                }

                // Validate password strength
                var passwordStrength = GetPasswordStrength();
                if (passwordStrength.Score < 4)
                {
                    ModelState.AddModelError(nameof(Password), 
                        "Password must meet minimum security requirements (at least 4 out of 5 criteria).");
                    return Page();
                }

                // Validate username format
                if (Username.Length < 3 || Username.Length > 50)
                {
                    ModelState.AddModelError(nameof(Username), 
                        "Username must be between 3 and 50 characters.");
                    return Page();
                }

                // Username can only contain alphanumeric characters and underscores
                if (!Username.All(c => char.IsLetterOrDigit(c) || c == '_'))
                {
                    ModelState.AddModelError(nameof(Username), 
                        "Username can only contain letters, numbers, and underscores.");
                    return Page();
                }

                // Validate email format (additional validation beyond attribute)
                if (!IsValidEmail(Email))
                {
                    ModelState.AddModelError(nameof(Email), "Please enter a valid email address.");
                    return Page();
                }

                // Attempt registration
                var result = await _authService.RegisterAsync(Username.Trim(), Email.Trim(), FirstName.Trim(), LastName.Trim(), Password);

                if (result.IsSuccess)
                {
                    _logger.LogInformation("User registration successful for username: {Username}", Username);
                    
                    SuccessMessage = "Registration successful! You can now log in with your credentials.";
                    
                    // Clear form data
                    Username = string.Empty;
                    Email = string.Empty;
                    FirstName = string.Empty;
                    LastName = string.Empty;
                    Password = string.Empty;
                    ConfirmPassword = string.Empty;
                    
                    // Redirect to login page
                    return RedirectToPage("/Login", new { message = "Registration successful! Please log in." });
                }
                else
                {
                    // Registration failed
                    _logger.LogWarning("User registration failed for username: {Username}. Error: {Error}", 
                        Username, result.Message);
                    
                    // Check for specific error types
                    if (result.Message?.Contains("username", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        ModelState.AddModelError(nameof(Username), result.Message);
                    }
                    else if (result.Message?.Contains("email", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        ModelState.AddModelError(nameof(Email), result.Message);
                    }
                    else if (result.Message?.Contains("password", StringComparison.OrdinalIgnoreCase) == true)
                    {
                        ModelState.AddModelError(nameof(Password), result.Message);
                    }
                    else
                    {
                        ErrorMessage = result.Message ?? "Registration failed. Please try again.";
                    }
                    
                    return Page();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error during user registration for username: {Username}", Username);
                
                ErrorMessage = "An unexpected error occurred during registration. Please try again later.";
                return Page();
            }
        }

        private static bool IsValidEmail(string email)
        {
            if (string.IsNullOrWhiteSpace(email))
                return false;

            try
            {
                // Use .NET's built-in email validation
                var addr = new System.Net.Mail.MailAddress(email);
                return addr.Address == email;
            }
            catch
            {
                return false;
            }
        }

        // Helper method for client-side password strength checking
        public static string GetPasswordStrengthJson(string password)
        {
            if (string.IsNullOrEmpty(password))
                return "{}";

            var meetsMinLength = password.Length >= 8;
            var hasUppercase = password.Any(char.IsUpper);
            var hasLowercase = password.Any(char.IsLower);
            var hasNumber = password.Any(char.IsDigit);
            var hasSpecialChar = password.Any(c => "!@#$%^&*()_+-=[]{}|;':\",./<>?".Contains(c));

            var score = 0;
            if (meetsMinLength) score++;
            if (hasUppercase) score++;
            if (hasLowercase) score++;
            if (hasNumber) score++;
            if (hasSpecialChar) score++;

            var strength = score switch
            {
                0 or 1 or 2 => "Weak",
                3 => "Fair",
                4 => "Good",
                5 => "Strong",
                _ => "Weak"
            };

            return System.Text.Json.JsonSerializer.Serialize(new
            {
                meetsMinLength,
                hasUppercase,
                hasLowercase,
                hasNumber,
                hasSpecialChar,
                score,
                strength
            });
        }
    }
}