using Konscious.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Data;
using SafeVaultApp.Data.Models;
using System.Security.Cryptography;
using System.Text;

namespace SafeVaultApp.Services
{
    /// <summary>
    /// 🔐 Secure User Authentication Service
    /// Provides enterprise-grade user authentication with Argon2 password hashing
    /// </summary>
    public class AuthenticationService
    {
        private readonly SafeVaultDbContext _context;
        private readonly ILogger<AuthenticationService> _logger;
        private readonly FormInputSanitizer _sanitizer;

        // Argon2 configuration parameters for security vs performance balance
        private const int SALT_SIZE = 32; // 256 bits
        private const int HASH_SIZE = 32; // 256 bits  
        private const int TIME_COST = 3; // Number of iterations
        private const int MEMORY_COST = 65536; // 64 MB memory usage
        private const int PARALLELISM = 1; // Single-threaded

        public AuthenticationService(
            SafeVaultDbContext context, 
            ILogger<AuthenticationService> logger,
            FormInputSanitizer sanitizer)
        {
            _context = context;
            _logger = logger;
            _sanitizer = sanitizer;
        }

        /// <summary>
        /// 🔐 SECURE LOGIN: Authenticate user with username and password
        /// Uses Argon2 for secure password verification
        /// </summary>
        public async Task<AuthenticationResult> LoginAsync(string username, string password)
        {
            try
            {
                // Input validation and sanitization
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
                {
                    _logger.LogWarning("Login attempt with empty credentials");
                    return AuthenticationResult.Failed("Username and password are required");
                }

                // Sanitize username to prevent injection attacks
                var sanitizedUsername = _sanitizer.SanitizeUsername(username);
                
                if (sanitizedUsername != username)
                {
                    _logger.LogWarning("Malicious login attempt detected for username: {Username}", username);
                    return AuthenticationResult.Failed("Invalid username format");
                }

                // Rate limiting check (prevent brute force)
                var rateLimitResult = await CheckRateLimitAsync(sanitizedUsername);
                if (!rateLimitResult.IsAllowed)
                {
                    _logger.LogWarning("Rate limit exceeded for username: {Username}", sanitizedUsername);
                    return AuthenticationResult.Failed($"Too many login attempts. Try again in {rateLimitResult.RetryAfterMinutes} minutes");
                }

                // Find user by username
                var user = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == sanitizedUsername && u.IsActive);

                if (user == null)
                {
                    _logger.LogWarning("Login attempt for non-existent user: {Username}", sanitizedUsername);
                    await RecordFailedAttemptAsync(sanitizedUsername);
                    
                    // Return generic error to prevent username enumeration
                    return AuthenticationResult.Failed("Invalid username or password");
                }

                // Verify password using Argon2
                var isPasswordValid = await VerifyPasswordAsync(password, user.PasswordHash, user.Salt);
                
                if (!isPasswordValid)
                {
                    _logger.LogWarning("Failed login attempt for user: {Username}", sanitizedUsername);
                    await RecordFailedAttemptAsync(sanitizedUsername);
                    return AuthenticationResult.Failed("Invalid username or password");
                }

                // Update last login timestamp
                user.LastLoginAt = DateTime.UtcNow;
                await _context.SaveChangesAsync();

                // Clear any failed attempts
                await ClearFailedAttemptsAsync(sanitizedUsername);

                _logger.LogInformation("Successful login for user: {Username}", sanitizedUsername);
                return AuthenticationResult.Success(user);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during login attempt for username: {Username}", username);
                return AuthenticationResult.Failed("An error occurred during login");
            }
        }

        /// <summary>
        /// 📝 SECURE REGISTRATION: Register new user with secure password hashing
        /// </summary>
        public async Task<AuthenticationResult> RegisterAsync(string username, string email, string password, string firstName, string lastName)
        {
            try
            {
                // Input validation
                if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(email) || 
                    string.IsNullOrWhiteSpace(password) || string.IsNullOrWhiteSpace(firstName) || 
                    string.IsNullOrWhiteSpace(lastName))
                {
                    return AuthenticationResult.Failed("All fields are required");
                }

                // Sanitize inputs
                var sanitizedUsername = _sanitizer.SanitizeUsername(username);
                var sanitizedEmail = _sanitizer.SanitizeEmail(email);
                var sanitizedFirstName = _sanitizer.SanitizeGeneralInput("firstName", firstName);
                var sanitizedLastName = _sanitizer.SanitizeGeneralInput("lastName", lastName);

                // Password strength validation
                var passwordValidation = ValidatePasswordStrength(password);
                if (!passwordValidation.IsValid)
                {
                    return AuthenticationResult.Failed(passwordValidation.ErrorMessage);
                }

                // Check if username already exists
                var existingUser = await _context.Users
                    .FirstOrDefaultAsync(u => u.Username == sanitizedUsername);
                
                if (existingUser != null)
                {
                    _logger.LogWarning("Registration attempt with existing username: {Username}", sanitizedUsername);
                    return AuthenticationResult.Failed("Username already exists");
                }

                // Check if email already exists
                var existingEmail = await _context.Users
                    .FirstOrDefaultAsync(u => u.Email == sanitizedEmail);
                
                if (existingEmail != null)
                {
                    _logger.LogWarning("Registration attempt with existing email: {Email}", sanitizedEmail);
                    return AuthenticationResult.Failed("Email already registered");
                }

                // Generate salt and hash password
                var salt = GenerateSalt();
                var passwordHash = await HashPasswordAsync(password, salt);

                // Create new user
                var newUser = new User
                {
                    Username = sanitizedUsername,
                    Email = sanitizedEmail,
                    PasswordHash = passwordHash,
                    Salt = salt,
                    FirstName = sanitizedFirstName,
                    LastName = sanitizedLastName,
                    IsActive = true,
                    CreatedAt = DateTime.UtcNow
                };

                _context.Users.Add(newUser);
                await _context.SaveChangesAsync();

                _logger.LogInformation("New user registered: {Username}", sanitizedUsername);
                return AuthenticationResult.Success(newUser);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during user registration for username: {Username}", username);
                return AuthenticationResult.Failed("An error occurred during registration");
            }
        }

        /// <summary>
        /// 🔒 Hash password using Argon2id (most secure variant)
        /// </summary>
        private async Task<string> HashPasswordAsync(string password, byte[] salt)
        {
            using var argon2 = new Argon2id(Encoding.UTF8.GetBytes(password))
            {
                Salt = salt,
                DegreeOfParallelism = PARALLELISM,
                Iterations = TIME_COST,
                MemorySize = MEMORY_COST
            };

            var hash = await argon2.GetBytesAsync(HASH_SIZE);
            return Convert.ToBase64String(hash);
        }

        /// <summary>
        /// 🔍 Verify password using Argon2id
        /// </summary>
        private async Task<bool> VerifyPasswordAsync(string password, string storedHash, byte[] salt)
        {
            var computedHash = await HashPasswordAsync(password, salt);
            return string.Equals(computedHash, storedHash, StringComparison.Ordinal);
        }

        /// <summary>
        /// 🎲 Generate cryptographically secure salt
        /// </summary>
        private byte[] GenerateSalt()
        {
            var salt = new byte[SALT_SIZE];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(salt);
            return salt;
        }

        /// <summary>
        /// 💪 Validate password strength
        /// </summary>
        private PasswordValidationResult ValidatePasswordStrength(string password)
        {

            // Normalize and trim to avoid accidental leading/trailing whitespace causing surprising failures
            var pwd = password ?? string.Empty;
            pwd = pwd.Normalize(System.Text.NormalizationForm.FormC);
            var trimmed = pwd.Trim();

            if (string.IsNullOrWhiteSpace(trimmed))
                return new PasswordValidationResult(false, "Password is required");

            if (trimmed.Length < 8)
                return new PasswordValidationResult(false, "Password must be at least 8 characters long (after trimming)");

            if (trimmed.Length > 128)
                return new PasswordValidationResult(false, "Password must not exceed 128 characters");

            bool hasUpper = trimmed.Any(char.IsUpper);
            bool hasLower = trimmed.Any(char.IsLower);
            bool hasDigit = trimmed.Any(char.IsDigit);
            bool hasSpecial = trimmed.Any(c => !char.IsLetterOrDigit(c));

            if (!hasUpper)
                return new PasswordValidationResult(false, "Password must contain at least one uppercase letter");

            if (!hasLower)
                return new PasswordValidationResult(false, "Password must contain at least one lowercase letter");

            if (!hasDigit)
                return new PasswordValidationResult(false, "Password must contain at least one number");

            if (!hasSpecial)
                return new PasswordValidationResult(false, "Password must contain at least one special character");

            // Check for common weak passwords
            var commonPasswords = new[] { "password", "123456", "qwerty", "admin", "letmein", "welcome" };
            if (commonPasswords.Any(weak => trimmed.ToLower().Contains(weak)))
                return new PasswordValidationResult(false, "Password contains commonly used patterns");

            return new PasswordValidationResult(true, "Password is strong");
        }

        /// <summary>
        /// 🚫 Rate limiting to prevent brute force attacks
        /// </summary>
        private async Task<RateLimitResult> CheckRateLimitAsync(string username)
        {
            var cutoffTime = DateTime.UtcNow.AddMinutes(-15); // 15-minute window
            
            var recentAttempts = await _context.AuditLogs
                .Where(a => a.Action == "LOGIN_FAILED" &&
                           a.Details != null &&
                           a.Details.Contains(username) &&
                           a.Timestamp > cutoffTime)
                .CountAsync();

            const int maxAttempts = 5;
            if (recentAttempts >= maxAttempts)
            {
                return new RateLimitResult(false, 15);
            }

            return new RateLimitResult(true, 0);
        }

        /// <summary>
        /// 📝 Record failed login attempt for security monitoring
        /// </summary>
        private async Task RecordFailedAttemptAsync(string username)
        {
            var auditLog = new AuditLog
            {
                Action = "LOGIN_FAILED",
                Details = $"Failed login attempt for username: {username}",
                Timestamp = DateTime.UtcNow,
                IpAddress = "Unknown", // Could be enhanced to capture actual IP
                UserAgent = "Unknown"  // Could be enhanced to capture actual user agent
            };

            _context.AuditLogs.Add(auditLog);
            await _context.SaveChangesAsync();
        }

        /// <summary>
        /// ✅ Clear failed login attempts after successful login
        /// </summary>
        private async Task ClearFailedAttemptsAsync(string username)
        {
            // This could be implemented to clean up old failed attempts
            // For now, we'll just log the successful login
            var auditLog = new AuditLog
            {
                Action = "LOGIN_SUCCESS",
                Details = $"Successful login for username: {username}",
                Timestamp = DateTime.UtcNow,
                IpAddress = "Unknown",
                UserAgent = "Unknown"
            };

            _context.AuditLogs.Add(auditLog);
            await _context.SaveChangesAsync();
        }

        /// <summary>
        /// 👤 Get user by ID (for session management)
        /// </summary>
        public async Task<User?> GetUserByIdAsync(int userId)
        {
            return await _context.Users
                .FirstOrDefaultAsync(u => u.Id == userId && u.IsActive);
        }

        /// <summary>
        /// 🔄 Change user password with current password verification
        /// </summary>
        public async Task<AuthenticationResult> ChangePasswordAsync(int userId, string currentPassword, string newPassword)
        {
            try
            {
                var user = await GetUserByIdAsync(userId);
                if (user == null)
                {
                    return AuthenticationResult.Failed("User not found");
                }

                // Verify current password
                var isCurrentPasswordValid = await VerifyPasswordAsync(currentPassword, user.PasswordHash, user.Salt);
                if (!isCurrentPasswordValid)
                {
                    _logger.LogWarning("Invalid current password for password change attempt. User: {Username}", user.Username);
                    return AuthenticationResult.Failed("Current password is incorrect");
                }

                // Validate new password strength
                var passwordValidation = ValidatePasswordStrength(newPassword);
                if (!passwordValidation.IsValid)
                {
                    return AuthenticationResult.Failed(passwordValidation.ErrorMessage);
                }

                // Generate new salt and hash
                var newSalt = GenerateSalt();
                var newPasswordHash = await HashPasswordAsync(newPassword, newSalt);

                // Update user
                user.PasswordHash = newPasswordHash;
                user.Salt = newSalt;
                await _context.SaveChangesAsync();

                _logger.LogInformation("Password changed successfully for user: {Username}", user.Username);
                return AuthenticationResult.Success(user, "Password changed successfully");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error during password change for user ID: {UserId}", userId);
                return AuthenticationResult.Failed("An error occurred while changing password");
            }
        }
    }

    /// <summary>
    /// Authentication result wrapper
    /// </summary>
    public class AuthenticationResult
    {
        public bool IsSuccess { get; private set; }
        public string Message { get; private set; }
        public User? User { get; private set; }

        private AuthenticationResult(bool isSuccess, string message, User? user = null)
        {
            IsSuccess = isSuccess;
            Message = message;
            User = user;
        }

        public static AuthenticationResult Success(User user, string message = "Authentication successful")
        {
            return new AuthenticationResult(true, message, user);
        }

        public static AuthenticationResult Failed(string message)
        {
            return new AuthenticationResult(false, message);
        }
    }

    /// <summary>
    /// Password validation result
    /// </summary>
    public class PasswordValidationResult
    {
        public bool IsValid { get; }
        public string ErrorMessage { get; }

        public PasswordValidationResult(bool isValid, string errorMessage)
        {
            IsValid = isValid;
            ErrorMessage = errorMessage;
        }
    }

    /// <summary>
    /// Rate limiting result
    /// </summary>
    public class RateLimitResult
    {
        public bool IsAllowed { get; }
        public int RetryAfterMinutes { get; }

        public RateLimitResult(bool isAllowed, int retryAfterMinutes)
        {
            IsAllowed = isAllowed;
            RetryAfterMinutes = retryAfterMinutes;
        }
    }
}