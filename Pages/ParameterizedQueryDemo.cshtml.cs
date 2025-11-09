using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services;
using SafeVaultApp.Data;

namespace SafeVaultApp.Pages
{
    public class ParameterizedQueryDemoModel : PageModel
    {
        private readonly SecureQueryService _secureQueryService;
        private readonly ILogger<ParameterizedQueryDemoModel> _logger;
        
        public ParameterizedQueryDemoModel(SecureQueryService secureQueryService, ILogger<ParameterizedQueryDemoModel> logger)
        {
            _secureQueryService = secureQueryService;
            _logger = logger;
        }

        [BindProperty]
        public string SearchTerm { get; set; } = string.Empty;
        
        [BindProperty]
        public string UnsafeSearchTerm { get; set; } = string.Empty;
        
        public string SecureQueryResult { get; set; } = string.Empty;
        public string UnsafeQueryResult { get; set; } = string.Empty;

        public void OnGet()
        {
            // Initialize with safe demo values
            SearchTerm = "";
            UnsafeSearchTerm = "";
        }

        public async Task<IActionResult> OnPostSecureQueryAsync()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(SearchTerm))
                {
                    SecureQueryResult = "Please enter a search term.";
                    return Page();
                }

                _logger.LogInformation("Executing secure parameterized query for search term: {SearchTerm}", SearchTerm);

                // Use our secure query service to find users
                var users = await _secureQueryService.FindUsersByUsernameAsync(SearchTerm);
                
                if (users.Any())
                {
                    var userList = string.Join(", ", users.Select(u => $"{u.Username} ({u.Email})"));
                    SecureQueryResult = $"✅ Found {users.Count} user(s): {userList}";
                }
                else
                {
                    SecureQueryResult = $"✅ Query executed successfully. No users found matching '{SearchTerm}'. " +
                                      $"Even malicious input like SQL injection attempts are safely handled as literal search terms.";
                }

                // Log the security success
                _logger.LogInformation("Secure query completed successfully. Found {Count} users.", users.Count);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error executing secure query");
                SecureQueryResult = "❌ An error occurred while executing the secure query.";
            }

            return Page();
        }

        public async Task<IActionResult> OnPostUnsafeQueryAsync()
        {
            try
            {
                if (string.IsNullOrWhiteSpace(UnsafeSearchTerm))
                {
                    UnsafeQueryResult = "Please enter a search term.";
                    return Page();
                }

                _logger.LogWarning("DEMO: Executing potentially unsafe query pattern for educational purposes. Search term: {SearchTerm}", UnsafeSearchTerm);

                // For demonstration purposes only - show what WOULD happen with unsafe queries
                // We're not actually executing unsafe SQL, just showing the pattern
                var simulatedUnsafeSQL = $"SELECT * FROM Users WHERE FirstName LIKE '%{UnsafeSearchTerm}%'";
                
                // Instead of executing the unsafe query, we'll demonstrate the concept
                if (ContainsSQLInjectionAttempt(UnsafeSearchTerm))
                {
                    UnsafeQueryResult = $"🚨 SQL INJECTION DETECTED! The input '{UnsafeSearchTerm}' contains potential SQL injection patterns. " +
                                      $"In a real unsafe implementation, this could: " +
                                      $"1) Access unauthorized data, 2) Modify/delete records, 3) Execute system commands. " +
                                      $"Generated SQL would be: {simulatedUnsafeSQL}";
                }
                else
                {
                    // For safe demo inputs, we can actually execute a secure version
                    var users = await _secureQueryService.FindUsersByFirstNameAsync(UnsafeSearchTerm);
                    UnsafeQueryResult = $"⚠️ This appears to be safe input, but the query method is still vulnerable. " +
                                      $"Found {users.Count} users. In production, ALWAYS use parameterized queries!";
                }

                _logger.LogWarning("DEMO: Unsafe query demonstration completed for educational purposes");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error in unsafe query demonstration");
                UnsafeQueryResult = "❌ An error occurred during the unsafe query demonstration.";
            }

            return Page();
        }

        private static bool ContainsSQLInjectionAttempt(string input)
        {
            if (string.IsNullOrEmpty(input))
                return false;

            var lowercaseInput = input.ToLower();
            
            // Common SQL injection patterns
            string[] sqlInjectionPatterns = {
                "'", "\"", ";", "--", "/*", "*/", "xp_", "sp_",
                "drop", "delete", "insert", "update", "create",
                "alter", "exec", "execute", "union", "select",
                "script", "javascript", "vbscript", "onload",
                "onerror", "alert", "eval", "expression"
            };

            return sqlInjectionPatterns.Any(pattern => lowercaseInput.Contains(pattern));
        }
    }
}