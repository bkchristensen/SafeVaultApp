using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services;
using System.Security.Cryptography;
using System.Text;

namespace SafeVaultApp.Pages
{
    public class SecureCredentialDemoModel : PageModel
    {
        private readonly SecureQueryService _secureQueryService;
        private readonly ILogger<SecureCredentialDemoModel> _logger;
        
        public SecureCredentialDemoModel(SecureQueryService secureQueryService, ILogger<SecureCredentialDemoModel> logger)
        {
            _secureQueryService = secureQueryService;
            _logger = logger;
        }

        [BindProperty]
        public string Username { get; set; } = string.Empty;
        
        [BindProperty]
        public string SearchTerm { get; set; } = string.Empty;
        
        [BindProperty]
        public string Category { get; set; } = string.Empty;
        
        public string LoginResult { get; set; } = string.Empty;
        public string SearchResult { get; set; } = string.Empty;

        public void OnGet()
        {
            // Initialize with empty values
            Username = "";
            SearchTerm = "";
            Category = "";
        }

        public async Task<IActionResult> OnPostSecureLoginAsync(string password)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(Username) || string.IsNullOrWhiteSpace(password))
                {
                    LoginResult = "❌ Please enter both username and password.";
                    return Page();
                }

                _logger.LogInformation("Secure login attempt for username: {Username}", Username);

                // Hash the password (in production, use bcrypt, Argon2, or similar)
                var passwordHash = HashPassword(password);

                // Use our secure authentication method
                var user = await _secureQueryService.AuthenticateUserAsync(Username, passwordHash);
                
                if (user != null)
                {
                    LoginResult = $"✅ Login successful! Welcome {user.Username}. " +
                                $"User ID: {user.Id}, Email: {user.Email}, Active: {user.IsActive}";
                    
                    _logger.LogInformation("Successful login for user: {Username}", Username);
                }
                else
                {
                    LoginResult = $"❌ Login failed. Invalid credentials for '{Username}'. " +
                                $"Even SQL injection attempts like '{Username}' are safely handled as literal search terms.";
                    
                    // Log potential injection attempts
                    if (ContainsSQLInjectionAttempt(Username) || ContainsSQLInjectionAttempt(password))
                    {
                        _logger.LogWarning("SQL injection attempt detected in login. Username: {Username}", Username);
                        LoginResult += " 🚨 SQL injection attempt detected and safely neutralized!";
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during secure login attempt");
                LoginResult = "❌ An error occurred during login. The system safely handled the request.";
            }

            return Page();
        }

        public async Task<IActionResult> OnPostSecureSearchAsync()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(SearchTerm))
                {
                    SearchResult = "Please enter a search term.";
                    return Page();
                }

                _logger.LogInformation("Secure search for term: {SearchTerm}", SearchTerm);

                // Use our secure search method with parameterized queries
                var users = await _secureQueryService.SearchUsersRawSqlAsync(SearchTerm, 10);
                
                if (users.Any())
                {
                    var userList = string.Join(", ", users.Select(u => $"{u.Username} ({u.Email})"));
                    SearchResult = $"✅ Found {users.Count} user(s): {userList}";
                }
                else
                {
                    SearchResult = $"✅ Search completed successfully. No users found matching '{SearchTerm}'. ";
                    
                    // Check if this was a potential injection attempt
                    if (ContainsSQLInjectionAttempt(SearchTerm))
                    {
                        SearchResult += "🛡️ SQL injection attempt safely handled - malicious input treated as literal search term.";
                        _logger.LogWarning("SQL injection attempt in search: {SearchTerm}", SearchTerm);
                    }
                    else
                    {
                        SearchResult += "The search term was processed safely using parameterized queries.";
                    }
                }

                _logger.LogInformation("Search completed. Found {Count} users for term: {SearchTerm}", users.Count, SearchTerm);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during secure search");
                SearchResult = "❌ An error occurred during search. The system safely handled the request.";
            }

            return Page();
        }

        /// <summary>
        /// Simple password hashing for demo purposes
        /// In production, use bcrypt, Argon2, or ASP.NET Core Identity
        /// </summary>
        private static string HashPassword(string password)
        {
            using var sha256 = SHA256.Create();
            var hashedBytes = sha256.ComputeHash(Encoding.UTF8.GetBytes(password + "SafeVaultSalt"));
            return Convert.ToBase64String(hashedBytes);
        }

        /// <summary>
        /// Detect potential SQL injection patterns for logging purposes
        /// </summary>
        private static bool ContainsSQLInjectionAttempt(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            var lowercaseInput = input.ToLower();
            
            // Common SQL injection patterns
            string[] sqlInjectionPatterns = {
                "'", "\"", ";", "--", "/*", "*/", 
                " or ", " and ", " union ", " select ", " insert ", " update ", " delete ", " drop ",
                " exec ", " execute ", " xp_", " sp_", "@@", "waitfor", "benchmark",
                "1=1", "1='1'", "or 1=1", "or '1'='1'", "admin'--", "' or ''='"
            };

            return sqlInjectionPatterns.Any(pattern => lowercaseInput.Contains(pattern));
        }

        /// <summary>
        /// Demonstration method showing how parameterized queries prevent injection
        /// </summary>
        public string GetParameterizedQueryExample(string userInput)
        {
            // This shows the concept - actual EF Core handles parameterization automatically
            return $"SELECT * FROM Users WHERE Username = @p0 (Parameter @p0 = '{userInput}')";
        }

        /// <summary>
        /// Show what an unsafe query would look like (for educational comparison)
        /// </summary>
        public string GetUnsafeQueryExample(string userInput)
        {
            return $"SELECT * FROM Users WHERE Username = '{userInput}' -- DANGEROUS!";
        }
    }
}