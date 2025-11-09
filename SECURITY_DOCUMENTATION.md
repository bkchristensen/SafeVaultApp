# 🛡️ Secure Query Handling Documentation

## Overview
The SafeVault application demonstrates comprehensive secure handling of user-provided data, including login credentials and search inputs, using multiple layers of protection.

## 🔐 Security Layers

### 1. Input Sanitization & Validation Middleware
- **Input Sanitization**: Cleans malicious characters while preserving data integrity
- **Input Validation**: Blocks known attack patterns (SQL injection, XSS, command injection)
- **Location**: `Middleware/InputSanitizationMiddleware.cs`, `Middleware/InputValidationMiddleware.cs`

### 2. Parameterized Queries
- **LINQ Queries**: Automatically parameterized by Entity Framework Core
- **Raw SQL**: Manual parameterization using placeholder syntax
- **Stored Procedures**: Parameters passed safely to database procedures

## 🔒 Secure Authentication Examples

### LINQ Authentication (Recommended)
```csharp
public async Task<User?> AuthenticateUserAsync(string username, string passwordHash)
{
    // ✅ SECURE: EF automatically parameterizes this query
    // Generated SQL: SELECT * FROM Users WHERE Username = @p0 AND PasswordHash = @p1
    return await _context.Users
        .Where(u => u.Username == username && u.PasswordHash == passwordHash)
        .FirstOrDefaultAsync();
}
```

### Raw SQL Authentication
```csharp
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
```

## 🔍 Secure Search Examples

### Multi-Field LINQ Search
```csharp
public async Task<List<User>> SearchUsersAsync(string? searchTerm, string? email = null, bool? isActive = null)
{
    var query = _context.Users.AsQueryable();

    // ✅ SECURE: All conditions are parameterized
    if (!string.IsNullOrWhiteSpace(searchTerm))
    {
        query = query.Where(u => 
            (u.Username != null && u.Username.Contains(searchTerm)) ||
            (u.FirstName != null && u.FirstName.Contains(searchTerm)) ||
            (u.LastName != null && u.LastName.Contains(searchTerm))
        );
    }

    if (!string.IsNullOrWhiteSpace(email))
        query = query.Where(u => u.Email == email);

    if (isActive.HasValue)
        query = query.Where(u => u.IsActive == isActive.Value);

    return await query.ToListAsync();
}
```

### Raw SQL Search with Parameters
```csharp
public async Task<List<User>> SearchUsersRawSqlAsync(string searchTerm, int limit = 10)
{
    // ✅ SECURE: All user inputs are parameterized using {0}, {1}, etc.
    var sql = @"
        SELECT * FROM Users 
        WHERE (Username LIKE CONCAT('%', {0}, '%') 
            OR FirstName LIKE CONCAT('%', {0}, '%') 
            OR LastName LIKE CONCAT('%', {0}, '%')
            OR Email LIKE CONCAT('%', {0}, '%'))
        AND IsActive = 1
        ORDER BY Username
        LIMIT {1}";

    return await _context.Users
        .FromSqlRaw(sql, searchTerm, limit)
        .ToListAsync();
}
```

## 🚨 Vulnerable Patterns (NEVER USE!)

### Unsafe Login (String Concatenation)
```csharp
// ❌ EXTREMELY DANGEROUS - DON'T DO THIS!
var unsafeSql = $"SELECT * FROM Users WHERE Username = '{username}' AND PasswordHash = '{password}'";

// Attack input: username = "admin' OR '1'='1' --"
// Results in: SELECT * FROM Users WHERE Username = 'admin' OR '1'='1' --' AND PasswordHash = 'anything'
// The OR '1'='1' bypasses authentication, -- comments out password check
```

### Unsafe Search (String Interpolation)
```csharp
// ❌ DANGEROUS - Vulnerable to injection
var unsafeSql = $"SELECT * FROM Users WHERE FirstName LIKE '%{searchTerm}%'";

// Attack input: searchTerm = "'; DROP TABLE Users; --"
// Results in: SELECT * FROM Users WHERE FirstName LIKE '%'; DROP TABLE Users; --%'
// Could delete the entire Users table!
```

## 🧪 Test Cases for SQL Injection

### Authentication Bypass Attempts
- `admin' OR '1'='1' --`
- `' OR 1=1 --`
- `admin'/*`
- `' UNION SELECT * FROM Users --`

### Data Extraction Attempts
- `' UNION SELECT username, password FROM admin --`
- `' OR 1=1 LIMIT 1 --`
- `'; SELECT * FROM Users; --`

### Data Destruction Attempts
- `'; DROP TABLE Users; --`
- `'; DELETE FROM Users; --`
- `'; UPDATE Users SET PasswordHash='hacked'; --`

## ✅ How Parameterized Queries Protect Against These Attacks

1. **Parameter Separation**: User input is sent separately from SQL code
2. **Automatic Escaping**: Database engine automatically escapes special characters
3. **Type Safety**: Parameters are typed, preventing code injection
4. **Literal Treatment**: Malicious input becomes literal search text, not executable code

### Example Protection
**Malicious Input**: `admin' OR '1'='1' --`

**With String Concatenation** (Vulnerable):
```sql
SELECT * FROM Users WHERE Username = 'admin' OR '1'='1' --' AND PasswordHash = 'password'
-- This executes the OR condition and comments out the password check
```

**With Parameterized Query** (Safe):
```sql
SELECT * FROM Users WHERE Username = @p0 AND PasswordHash = @p1
-- Parameter @p0 = "admin' OR '1'='1' --"  (treated as literal text)
-- Parameter @p1 = "hashedpassword"
```

## 🔧 Implementation Files

### Core Service
- `Services/SecureQueryService.cs` - All secure query methods

### Demo Pages
- `Pages/SecureCredentialDemo.cshtml` - Login and search security demo
- `Pages/ParameterizedQueryDemo.cshtml` - General SQL security demo

### Middleware
- `Middleware/InputSanitizationMiddleware.cs` - Input cleaning
- `Middleware/InputValidationMiddleware.cs` - Attack pattern blocking

### Tests
- `Tests/TestFormInputSanitizer.cs` - Input sanitization tests
- `Tests/TestInputValidationMiddleware.cs` - Validation middleware tests

## 🚀 Production Recommendations

### Password Security
1. **Use bcrypt, Argon2, or PBKDF2** for password hashing
2. **Add unique salts** for each password
3. **Implement rate limiting** to prevent brute force
4. **Account lockout** after failed attempts
5. **HTTPS only** for credential transmission

### Additional Protections
1. **Two-factor authentication** for sensitive accounts
2. **Session management** with secure tokens
3. **Input length limits** to prevent buffer overflows
4. **Database permissions** - principle of least privilege
5. **Regular security audits** and penetration testing

## 📊 Security Test Results

The SafeVault application successfully handles all common SQL injection patterns:
- ✅ Authentication bypass attempts are blocked
- ✅ Data extraction attempts are neutralized
- ✅ Data destruction attempts are prevented
- ✅ All user inputs are safely parameterized
- ✅ Multiple security layers provide defense in depth

This comprehensive approach ensures that user-provided data, including sensitive login credentials and search inputs, are handled securely at all levels of the application.