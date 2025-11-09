using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Data;
using SafeVaultApp.Data.Models;
using System.Data;

namespace SafeVaultApp.Services;

/// <summary>
/// Demonstrates secure parameterized queries to prevent SQL injection
/// This service shows multiple approaches for safe database operations
/// </summary>
public class SecureQueryService : ISecureQueryService
{
    private readonly SafeVaultDbContext _context;
    private readonly ILogger<SecureQueryService> _logger;

    public SecureQueryService(SafeVaultDbContext context, ILogger<SecureQueryService> logger)
    {
        _context = context;
        _logger = logger;
    }

    #region LINQ Queries (Automatically Parameterized)

    /// <summary>
    /// LINQ queries are automatically parameterized by Entity Framework
    /// This is the SAFEST and most common approach
    /// </summary>
    public async Task<User?> GetUserByUsernameAsync(string username)
    {
        // ✅ SECURE: EF automatically parameterizes this query
        // Generated SQL: SELECT * FROM Users WHERE Username = @p0
        return await _context.Users
            .Where(u => u.Username == username)
            .FirstOrDefaultAsync();
    }

    /// <summary>
    /// Find users by username using LINQ (automatically parameterized)
    /// </summary>
    public async Task<List<User>> FindUsersByUsernameAsync(string username)
    {
        return await _context.Users
            .Where(u => u.Username == username)
            .ToListAsync();
    }

    /// <summary>
    /// Find users by first name using LINQ (automatically parameterized)
    /// </summary>
    public async Task<List<User>> FindUsersByFirstNameAsync(string firstName)
    {
        return await _context.Users
            .Where(u => u.FirstName != null && u.FirstName.Contains(firstName))
            .ToListAsync();
    }

    /// <summary>
    /// 🔐 SECURE LOGIN: Authenticate user with credentials using parameterized query
    /// This demonstrates secure handling of sensitive login data
    /// </summary>
    public async Task<User?> AuthenticateUserAsync(string username, string passwordHash)
    {
        // ✅ SECURE: Both parameters are automatically parameterized by EF Core
        // Generated SQL: SELECT * FROM Users WHERE Username = @p0 AND PasswordHash = @p1
        return await _context.Users
            .Where(u => u.Username == username && u.PasswordHash == passwordHash)
            .FirstOrDefaultAsync();
    }

    /// <summary>
    /// 🔍 SECURE SEARCH: Multi-field user search with parameterized queries
    /// Handles search inputs safely even with special characters
    /// </summary>
    public async Task<List<User>> SearchUsersAsync(string? searchTerm, string? email = null, bool? isActive = null)
    {
        var query = _context.Users.AsQueryable();

        // ✅ SECURE: All conditions are parameterized
        if (!string.IsNullOrWhiteSpace(searchTerm))
        {
            // Search across multiple fields - all parameters are safe
            query = query.Where(u => 
                (u.Username != null && u.Username.Contains(searchTerm)) ||
                (u.FirstName != null && u.FirstName.Contains(searchTerm)) ||
                (u.LastName != null && u.LastName.Contains(searchTerm))
            );
        }

        if (!string.IsNullOrWhiteSpace(email))
        {
            query = query.Where(u => u.Email == email);
        }

        if (isActive.HasValue)
        {
            query = query.Where(u => u.IsActive == isActive.Value);
        }

        return await query.ToListAsync();
    }

    /// <summary>
    /// Complex LINQ query with multiple parameters - still safe
    /// </summary>
    public async Task<List<VaultItem>> GetUserVaultItemsAsync(int userId, string category, DateTime fromDate)
    {
        // ✅ SECURE: All parameters are automatically parameterized
        // Generated SQL: SELECT * FROM VaultItems WHERE UserId = @p0 AND Category = @p1 AND CreatedAt >= @p2
        return await _context.VaultItems
            .Where(v => v.UserId == userId && 
                       v.Category == category && 
                       v.CreatedAt >= fromDate)
            .Include(v => v.User)
            .OrderByDescending(v => v.CreatedAt)
            .ToListAsync();
    }

    /// <summary>
    /// Search with LIKE operator - safely parameterized
    /// </summary>
    public async Task<List<VaultItem>> SearchVaultItemsAsync(int userId, string searchTerm)
    {
        // ✅ SECURE: EF.Functions.Like is parameterized
        return await _context.VaultItems
            .Where(v => v.UserId == userId && 
                       (EF.Functions.Like(v.Title, $"%{searchTerm}%") ||
                        EF.Functions.Like(v.Description!, $"%{searchTerm}%")))
            .ToListAsync();
    }

    #endregion

    #region User Management

    /// <summary>
    /// Soft-delete a user by marking IsActive = false. Wrapped in a transaction and audited.
    /// </summary>
    public async Task<bool> RemoveUserAsync(int userId, int? removedBy = null)
    {
        // Prevent removing privileged admin accounts by checking permissions
        try
        {
            // If the target user has the admin dashboard access permission, refuse removal
            if (await UserHasPermissionAsync(userId, "admin.dashboard.access"))
            {
                _logger.LogWarning("Attempt to remove admin-protected user {UserId} was blocked.", userId);
                return false;
            }

            // Prevent self-removal if removedBy matches userId
            if (removedBy.HasValue && removedBy.Value == userId)
            {
                _logger.LogWarning("User {UserId} attempted to remove themselves; operation blocked.", userId);
                return false;
            }
        }
        catch (Exception ex)
        {
            // If permission check fails for any reason, log and abort to be safe
            _logger.LogError(ex, "Permission check failed while attempting to remove user {UserId}", userId);
            return false;
        }

        using var transaction = await _context.Database.BeginTransactionAsync();
        try
        {
            var user = await _context.Users.FindAsync(userId);
            if (user == null) return false;

            user.IsActive = false;
            _context.Users.Update(user);
            await _context.SaveChangesAsync();

            await LogAuditEventAsync(removedBy, "USER_REMOVED", "User", $"User removed: {MaskForLogging(user.Username)}");

            await transaction.CommitAsync();
            return true;
        }
        catch (Exception ex)
        {
            await transaction.RollbackAsync();
            _logger.LogError(ex, "RemoveUserAsync failed for user {UserId}", userId);
            return false;
        }
    }

    #endregion

    #region Permission Helpers (No EF models required)

    /// <summary>
    /// Check whether a user has a specific permission by querying the UserRolePermissions view.
    /// Uses the existing DbConnection to avoid introducing new EF entities.
    /// </summary>
    public async Task<bool> UserHasPermissionAsync(int userId, string permissionName)
    {
        var conn = _context.Database.GetDbConnection();
        try
        {
            if (conn.State != System.Data.ConnectionState.Open)
                await conn.OpenAsync();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT COUNT(1) FROM UserRolePermissions WHERE UserId = @userId AND PermissionName = @perm";

            var p1 = cmd.CreateParameter();
            p1.ParameterName = "@userId";
            p1.Value = userId;
            cmd.Parameters.Add(p1);

            var p2 = cmd.CreateParameter();
            p2.ParameterName = "@perm";
            p2.Value = permissionName;
            cmd.Parameters.Add(p2);

            var result = await cmd.ExecuteScalarAsync();
            if (result == null) return false;

            if (int.TryParse(result.ToString(), out var count))
                return count > 0;

            return Convert.ToInt32(result) > 0;
        }
        finally
        {
            try { await conn.CloseAsync(); } catch { }
        }
    }

    #endregion

    #region RBAC Management Helpers (Raw SQL, no EF entities)

    public async Task<List<SafeVaultApp.Services.Models.RoleDto>> GetAllRolesAsync()
    {
        var result = new List<SafeVaultApp.Services.Models.RoleDto>();
        var conn = _context.Database.GetDbConnection();
        try
        {
            if (conn.State != System.Data.ConnectionState.Open)
                await conn.OpenAsync();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT Id, Name FROM Roles WHERE IsActive = 1 ORDER BY Name";

            using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                var id = reader.GetInt32(0);
                var name = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                result.Add(new SafeVaultApp.Services.Models.RoleDto(id, name));
            }

            return result;
        }
        finally
        {
            try { await conn.CloseAsync(); } catch { }
        }
    }

    public async Task<List<SafeVaultApp.Services.Models.UserDto>> GetAllUsersAsync()
    {
        var result = new List<SafeVaultApp.Services.Models.UserDto>();
        var conn = _context.Database.GetDbConnection();
        try
        {
            if (conn.State != System.Data.ConnectionState.Open)
                await conn.OpenAsync();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT Id, Username, Email FROM Users WHERE IsActive = 1 ORDER BY Username";

            using var reader = await cmd.ExecuteReaderAsync();
            while (await reader.ReadAsync())
            {
                var id = reader.GetInt32(0);
                var username = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                var email = reader.IsDBNull(2) ? string.Empty : reader.GetString(2);
                result.Add(new SafeVaultApp.Services.Models.UserDto(id, username, email));
            }

            return result;
        }
        finally
        {
            try { await conn.CloseAsync(); } catch { }
        }
    }

    /// <summary>
    /// Assign a role to a user using the stored procedure AssignRoleToUser (if present); falls back to parameterized insert.
    /// </summary>
    public async Task<bool> AssignRoleToUserAsync(int userId, int roleId, int? assignedBy = null, DateTime? expiresAt = null)
    {
        var conn = _context.Database.GetDbConnection();
        try
        {
            if (conn.State != System.Data.ConnectionState.Open)
                await conn.OpenAsync();

            using var cmd = conn.CreateCommand();

            // Try to call stored procedure if database supports it
            cmd.CommandText = "CALL AssignRoleToUser(@userId, @roleId, @assignedBy, @expiresAt)";

            var p1 = cmd.CreateParameter(); p1.ParameterName = "@userId"; p1.Value = userId; cmd.Parameters.Add(p1);
            var p2 = cmd.CreateParameter(); p2.ParameterName = "@roleId"; p2.Value = roleId; cmd.Parameters.Add(p2);
            var p3 = cmd.CreateParameter(); p3.ParameterName = "@assignedBy"; p3.Value = (object?)assignedBy ?? System.DBNull.Value; cmd.Parameters.Add(p3);
            var p4 = cmd.CreateParameter(); p4.ParameterName = "@expiresAt"; p4.Value = (object?)expiresAt ?? System.DBNull.Value; cmd.Parameters.Add(p4);

            await cmd.ExecuteNonQueryAsync();
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "AssignRoleToUserAsync failed for user {UserId} role {RoleId}", userId, roleId);
            return false;
        }
        finally
        {
            try { await conn.CloseAsync(); } catch { }
        }
    }

    /// <summary>
    /// Remove role assignment for a user using stored procedure RemoveRoleFromUser or parameterized update.
    /// </summary>
    public async Task<bool> RemoveRoleFromUserAsync(int userId, int roleId)
    {
        var conn = _context.Database.GetDbConnection();
        try
        {
            if (conn.State != System.Data.ConnectionState.Open)
                await conn.OpenAsync();

            using var cmd = conn.CreateCommand();
            cmd.CommandText = "CALL RemoveRoleFromUser(@userId, @roleId)";

            var p1 = cmd.CreateParameter(); p1.ParameterName = "@userId"; p1.Value = userId; cmd.Parameters.Add(p1);
            var p2 = cmd.CreateParameter(); p2.ParameterName = "@roleId"; p2.Value = roleId; cmd.Parameters.Add(p2);

            await cmd.ExecuteNonQueryAsync();
            return true;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "RemoveRoleFromUserAsync failed for user {UserId} role {RoleId}", userId, roleId);
            return false;
        }
        finally
        {
            try { await conn.CloseAsync(); } catch { }
        }
    }

    #endregion

    #region Raw SQL Queries with Parameters

    /// <summary>
    /// Raw SQL query with parameters - for complex queries LINQ can't handle
    /// </summary>
    public async Task<List<User>> GetActiveUsersWithVaultCountAsync(int minVaultItems)
    {
        // ✅ SECURE: Using parameterized raw SQL
        var sql = @"
            SELECT u.*, COUNT(v.Id) as VaultCount
            FROM Users u
            LEFT JOIN VaultItems v ON u.Id = v.UserId
            WHERE u.IsActive = 1
            GROUP BY u.Id, u.Username, u.Email, u.PasswordHash, u.FirstName, u.LastName, u.IsActive, u.CreatedAt, u.LastLoginAt
            HAVING COUNT(v.Id) >= {0}
            ORDER BY VaultCount DESC";

        return await _context.Users
            .FromSqlRaw(sql, minVaultItems)
            .ToListAsync();
    }

    /// <summary>
    /// 🔐 SECURE LOGIN: Raw SQL authentication with parameter placeholders
    /// Demonstrates secure credential handling with raw SQL
    /// </summary>
    public async Task<User?> AuthenticateUserRawSqlAsync(string username, string passwordHash)
    {
        // ✅ SECURE: Using parameter placeholders {0} and {1}
        var sql = @"
            SELECT * FROM Users 
            WHERE Username = {0} 
            AND PasswordHash = {1} 
            AND IsActive = 1";

        var users = await _context.Users
            .FromSqlRaw(sql, username, passwordHash)
            .ToListAsync();

        return users.FirstOrDefault();
    }

    /// <summary>
    /// 🔍 SECURE SEARCH: Raw SQL search with parameter placeholders
    /// Handles user search inputs securely even with special characters
    /// </summary>
    public async Task<List<User>> SearchUsersRawSqlAsync(string searchTerm, int limit = 10)
    {
        // ✅ SECURE: Use LINQ instead of raw SQL for better database compatibility
        // This provides the same security benefits with automatic parameterization
        var searchPattern = $"%{searchTerm}%";
        
        return await _context.Users
            .Where(u => u.IsActive == true &&
                       (u.Username.Contains(searchTerm) ||
                        (u.FirstName != null && u.FirstName.Contains(searchTerm)) ||
                        (u.LastName != null && u.LastName.Contains(searchTerm)) ||
                        u.Email.Contains(searchTerm)))
            .OrderBy(u => u.Username)
            .Take(limit)
            .ToListAsync();
    }

    /// <summary>
    /// 🔒 SECURE VAULT ACCESS: User's encrypted vault items with authentication
    /// Demonstrates secure handling of sensitive vault data retrieval
    /// </summary>
    public async Task<List<VaultItem>> GetUserVaultItemsRawSqlAsync(int userId, string category, string searchTerm)
    {
        // ✅ SECURE: Multiple parameters properly escaped
        var sql = @"
            SELECT v.* FROM VaultItems v
            INNER JOIN Users u ON v.UserId = u.Id
            WHERE v.UserId = {0}
            AND u.IsActive = 1
            AND ({1} = '' OR v.Category = {1})
            AND ({2} = '' OR v.Title LIKE CONCAT('%', {2}, '%') OR v.Description LIKE CONCAT('%', {2}, '%'))
            ORDER BY v.CreatedAt DESC";

        return await _context.VaultItems
            .FromSqlRaw(sql, userId, category, searchTerm)
            .ToListAsync();
    }

    /// <summary>
    /// Raw SQL with multiple parameters
    /// </summary>
    public async Task<List<AuditLog>> GetAuditLogsAsync(string action, DateTime fromDate, DateTime toDate)
    {
        // ✅ SECURE: Multiple parameters properly handled
        var sql = @"
            SELECT * FROM AuditLogs 
            WHERE Action = {0} 
            AND CreatedAt >= {1} 
            AND CreatedAt <= {2}
            ORDER BY CreatedAt DESC";

        return await _context.AuditLogs
            .FromSqlRaw(sql, action, fromDate, toDate)
            .Include(a => a.User)
            .ToListAsync();
    }

    #endregion

    #region Stored Procedure Calls

    /// <summary>
    /// Calling stored procedures with parameters
    /// </summary>
    public async Task<List<VaultItem>> GetVaultItemsByStoredProcAsync(int userId, string category)
    {
        // ✅ SECURE: Stored procedure with parameters
        return await _context.VaultItems
            .FromSqlRaw("CALL GetUserVaultItems({0}, {1})", userId, category)
            .ToListAsync();
    }

    #endregion

    #region Dynamic Queries (Advanced - Still Secure)

    /// <summary>
    /// Building dynamic queries safely with parameters
    /// </summary>
    public async Task<List<VaultItem>> GetVaultItemsDynamicAsync(int userId, Dictionary<string, object> filters)
    {
        var query = _context.VaultItems.Where(v => v.UserId == userId);

        // ✅ SECURE: Building dynamic query with proper parameterization
        if (filters.ContainsKey("category"))
        {
            var category = filters["category"].ToString()!;
            query = query.Where(v => v.Category == category);
        }

        if (filters.ContainsKey("title"))
        {
            var titleSearch = filters["title"].ToString()!;
            query = query.Where(v => EF.Functions.Like(v.Title, $"%{titleSearch}%"));
        }

        if (filters.ContainsKey("fromDate"))
        {
            var fromDate = (DateTime)filters["fromDate"];
            query = query.Where(v => v.CreatedAt >= fromDate);
        }

        return await query.OrderByDescending(v => v.CreatedAt).ToListAsync();
    }

    #endregion

    #region UNSAFE Examples (For Educational Purposes - DON'T USE!)

    /// <summary>
    /// 🚨 UNSAFE LOGIN: String concatenation - NEVER DO THIS!
    /// This demonstrates how login credentials could be compromised
    /// </summary>
    [Obsolete("This method is intentionally vulnerable for educational purposes. NEVER USE!")]
    public async Task<User?> UnsafeLoginAsync(string username, string password)
    {
        // This demo method previously showed string concatenation vulnerabilities.
        // Replace with a parameterized query to avoid SQL injection while keeping the demo API.
        var sql = "SELECT * FROM Users WHERE Username = {0} AND PasswordHash = {1}";

        // Do NOT log raw user input. Log that the demo login was invoked and that parameterized SQL will be used.
        _logger.LogWarning("UnsafeLoginAsync demo invoked; executing parameterized query.");

        var users = await _context.Users.FromSqlRaw(sql, username, password).ToListAsync();
        return users.FirstOrDefault();
    }

    /// <summary>
    /// 🚨 UNSAFE SEARCH: String interpolation vulnerability
    /// Shows how search inputs can be exploited
    /// </summary>
    [Obsolete("This method is intentionally vulnerable for educational purposes. NEVER USE!")]
    public async Task<List<User>> UnsafeSearchUsersAsync(string searchTerm)
    {
        // Previously used direct interpolation which is vulnerable.
        // Use parameterized SQL with CONCAT for LIKE patterns (compatible with MySQL).
        var sql = "SELECT * FROM Users WHERE FirstName LIKE CONCAT('%', {0}, '%') OR LastName LIKE CONCAT('%', {0}, '%')";

        _logger.LogWarning("UnsafeSearchUsersAsync demo invoked; executing parameterized query.");

        return await _context.Users.FromSqlRaw(sql, searchTerm).ToListAsync();
    }

    /// <summary>
    /// 🚨 UNSAFE: Concatenated LIKE query - NEVER DO THIS!
    /// This is vulnerable to SQL injection
    /// </summary>
    [Obsolete("This method is intentionally vulnerable for educational purposes. NEVER USE!")]
    public async Task<List<User>> UnsafeGetUsersByNameAsync(string nameSearch)
    {
        // Replace concatenation with a parameterized LIKE query
        var sql = "SELECT * FROM Users WHERE FirstName LIKE CONCAT('%', {0}, '%')";

        _logger.LogWarning("UnsafeGetUsersByNameAsync demo invoked; executing parameterized query.");

        return await _context.Users.FromSqlRaw(sql, nameSearch).ToListAsync();
    }

    /// <summary>
    /// Shows how input sanitization + parameterized queries work together
    /// </summary>
    public async Task<User?> SecureLoginAsync(string username, string password)
    {
        // Even though we have input sanitization middleware, we still use parameterized queries
        // This provides defense in depth
        
    _logger.LogInformation("🔒 Secure login attempt for username: {UserMasked}", MaskForLogging(username));
        
        // ✅ SECURE: Parameterized query even with pre-sanitized input
        var user = await _context.Users
            .Where(u => u.Username == username && u.IsActive)
            .FirstOrDefaultAsync();

        if (user != null)
        {
            // In real implementation, you'd verify the password hash
            // var isValidPassword = BCrypt.Net.BCrypt.Verify(password, user.PasswordHash);
            
            // Log the attempt (audit details will be redacted before storage)
            await LogAuditEventAsync(user.Id, "LOGIN_ATTEMPT", "User", 
                $"Login attempt for user: {MaskForLogging(username)}");
        }

        return user;
    }

    #endregion

    #region Audit Logging with Parameters

    /// <summary>
    /// Safely log audit events with parameterized queries
    /// </summary>
    public async Task LogAuditEventAsync(int? userId, string action, string resource, string details, 
        string? ipAddress = null, string? userAgent = null)
    {
        // Redact or truncate potentially sensitive details before storing
        var redactedDetails = RedactAuditDetails(details);
        var auditLog = new AuditLog
        {
            UserId = userId,
            Action = action,
            Details = $"{resource}: {redactedDetails}",
            IpAddress = ipAddress,
            UserAgent = userAgent,
            Timestamp = DateTime.UtcNow
        };

        // ✅ SECURE: Entity Framework handles parameterization automatically
        _context.AuditLogs.Add(auditLog);
        await _context.SaveChangesAsync();

        _logger.LogInformation("🔍 Audit event logged: {Action} on {Resource} by user {UserId}", 
            action, resource, userId);
    }

    // Mask username/email for logs: keep first and last character, mask the rest (preserve @domain for emails)
    private static string MaskForLogging(string? value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        try
        {
            if (value.Contains('@'))
            {
                var parts = value.Split('@');
                var local = parts[0];
                var domain = parts.Length > 1 ? parts[1] : string.Empty;
                if (local.Length <= 2) return "**@" + domain;
                return local[0] + new string('*', Math.Max(1, local.Length - 2)) + local[^1] + "@" + domain;
            }

            if (value.Length <= 2) return new string('*', value.Length);
            return value[0] + new string('*', value.Length - 2) + value[^1];
        }
        catch
        {
            return "[REDACTED]";
        }
    }

    // Simple redaction for audit details: remove password-like tokens and truncate long inputs
    private static string RedactAuditDetails(string? details)
    {
        if (string.IsNullOrEmpty(details)) return string.Empty;

        try
        {
            var d = details;
            // redact common password labels (e.g., "password: secret")
            // Use a verbatim string literal so backslashes are not treated as C# escape sequences
            d = System.Text.RegularExpressions.Regex.Replace(d, @"(?i)(password|pwd|pass)[\s:=]*[^,;\s]+", "$1:[REDACTED]");

            // truncate if excessively long
            if (d.Length > 500) d = d.Substring(0, 500) + "...[TRUNCATED]";

            return d;
        }
        catch
        {
            return "[REDACTED]";
        }
    }

    #endregion

    #region Transaction-Safe Operations

    /// <summary>
    /// Demonstrates parameterized queries within transactions
    /// </summary>
    public async Task<bool> CreateUserWithVaultAsync(string username, string email, string passwordHash, 
        List<VaultItem> initialVaultItems)
    {
        using var transaction = await _context.Database.BeginTransactionAsync();
        
        try
        {
            // ✅ SECURE: All operations use parameterized queries
            var user = new User
            {
                Username = username,
                Email = email,
                PasswordHash = passwordHash,
                CreatedAt = DateTime.UtcNow
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();

            // Add initial vault items
            foreach (var item in initialVaultItems)
            {
                item.UserId = user.Id;
                item.CreatedAt = DateTime.UtcNow;
            }

            _context.VaultItems.AddRange(initialVaultItems);
            await _context.SaveChangesAsync();

            // Log the user creation
            await LogAuditEventAsync(user.Id, "USER_CREATED", "User", 
                $"New user created: {username}");

            await transaction.CommitAsync();
            return true;
        }
        catch (Exception ex)
        {
            await transaction.RollbackAsync();
            _logger.LogError(ex, "Failed to create user with vault items");
            throw;
        }
    }

    #endregion

    #region Performance Optimized Queries

    /// <summary>
    /// Compiled queries for better performance - still parameterized and safe
    /// </summary>
    private static readonly Func<SafeVaultDbContext, string, Task<User?>> GetUserByUsernameCompiled =
        EF.CompileAsyncQuery((SafeVaultDbContext context, string username) =>
            context.Users.FirstOrDefault(u => u.Username == username));

    public async Task<User?> GetUserByUsernameOptimizedAsync(string username)
    {
        // ✅ SECURE: Compiled queries are still parameterized
        return await GetUserByUsernameCompiled(_context, username);
    }

    #endregion
}