// Tests/TestSqlInjectionAttacks.cs
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVaultApp.Data;
using SafeVaultApp.Data.Models;
using SafeVaultApp.Services;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestSqlInjectionAttacks
{
    private SafeVaultDbContext _context;
    private SecureQueryService _secureQueryService;
    private Mock<ILogger<SecureQueryService>> _loggerMock;

    [SetUp]
    public void Setup()
    {
        // Setup in-memory database for testing
        var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;

        _context = new SafeVaultDbContext(options);
        _loggerMock = new Mock<ILogger<SecureQueryService>>();
        _secureQueryService = new SecureQueryService(_context, _loggerMock.Object);

        // Seed test data
        SeedTestData();
    }

    [TearDown]
    public void TearDown()
    {
        _context.Dispose();
    }

    private void SeedTestData()
    {
        var users = new List<User>
        {
            new User
            {
                Id = 1,
                Username = "admin",
                Email = "admin@safevault.com",
                PasswordHash = "hashed_admin_password",
                FirstName = "Admin",
                LastName = "User",
                IsActive = true,
                CreatedAt = DateTime.UtcNow
            },
            new User
            {
                Id = 2,
                Username = "testuser",
                Email = "test@safevault.com",
                PasswordHash = "hashed_test_password",
                FirstName = "Test",
                LastName = "User",
                IsActive = true,
                CreatedAt = DateTime.UtcNow
            },
            new User
            {
                Id = 3,
                Username = "inactive",
                Email = "inactive@safevault.com",
                PasswordHash = "hashed_inactive_password",
                FirstName = "Inactive",
                LastName = "User",
                IsActive = false,
                CreatedAt = DateTime.UtcNow
            }
        };

        _context.Users.AddRange(users);
        _context.SaveChanges();
    }

    #region Authentication Bypass SQL Injection Tests

    [Test]
    public async Task AuthenticateUser_WithClassicSqlInjection_DoesNotBypassAuthentication()
    {
        // Arrange - Classic SQL injection attempt
        var maliciousUsername = "admin' OR '1'='1' --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithUnionBasedInjection_DoesNotBypassAuthentication()
    {
        // Arrange - UNION-based SQL injection attempt
        var maliciousUsername = "admin' UNION SELECT * FROM Users WHERE '1'='1' --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "UNION-based SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithBooleanBasedInjection_DoesNotBypassAuthentication()
    {
        // Arrange - Boolean-based blind SQL injection
        var maliciousUsername = "admin' OR 1=1 --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "Boolean-based SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithCommentBasedInjection_DoesNotBypassAuthentication()
    {
        // Arrange - Comment-based SQL injection
        var maliciousUsername = "admin'/*";
        var maliciousPassword = "*/OR/**/1=1/*";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, maliciousPassword);

        // Assert
        Assert.That(result, Is.Null, "Comment-based SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithTimeBasedInjection_DoesNotBypassAuthentication()
    {
        // Arrange - Time-based blind SQL injection
        var maliciousUsername = "admin'; WAITFOR DELAY '00:00:05' --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "Time-based SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithStackedQueries_DoesNotBypassAuthentication()
    {
        // Arrange - Stacked queries injection
        var maliciousUsername = "admin'; INSERT INTO Users (Username) VALUES ('hacker'); --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "Stacked queries injection should not bypass authentication");
        
        // Verify no additional users were inserted
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(3), "No additional users should be inserted via SQL injection");
    }

    #endregion

    #region Data Extraction SQL Injection Tests

    [Test]
    public async Task SearchUsers_WithDataExtractionAttempt_DoesNotExposeData()
    {
        // Arrange - Attempt to extract password hashes
        var maliciousSearch = "test' UNION SELECT username, password, null, null, null, null, null, null FROM Users --";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(maliciousSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "Data extraction attempt should return no results");
    }

    [Test]
    public async Task SearchUsers_WithInformationSchemaInjection_DoesNotExposeSchema()
    {
        // Arrange - Attempt to extract database schema
        var maliciousSearch = "test' UNION SELECT table_name, column_name, null, null, null, null, null, null FROM information_schema.columns --";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(maliciousSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "Schema extraction attempt should return no results");
    }

    [Test]
    public async Task FindUsersByUsername_WithSubqueryInjection_DoesNotExtractData()
    {
        // Arrange - Subquery injection attempt
        var maliciousUsername = "admin' AND (SELECT COUNT(*) FROM Users WHERE PasswordHash LIKE 'h%') > 0 --";

        // Act
        var results = await _secureQueryService.FindUsersByUsernameAsync(maliciousUsername);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "Subquery injection should not extract data");
    }

    #endregion

    #region Data Destruction SQL Injection Tests

    [Test]
    public async Task AuthenticateUser_WithDropTableAttempt_DoesNotDestroyData()
    {
        // Arrange - DROP TABLE injection attempt
        var maliciousUsername = "admin'; DROP TABLE Users; --";
        var anyPassword = "password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, anyPassword);

        // Assert
        Assert.That(result, Is.Null, "DROP TABLE injection should not succeed");
        
        // Verify table still exists and data is intact
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(3), "Users table should still exist with original data");
        
        var adminUser = await _context.Users.FirstOrDefaultAsync(u => u.Username == "admin");
        Assert.That(adminUser, Is.Not.Null, "Admin user should still exist");
    }

    [Test]
    public async Task SearchUsers_WithDeleteAttempt_DoesNotDeleteData()
    {
        // Arrange - DELETE injection attempt
        var maliciousSearch = "test'; DELETE FROM Users WHERE Username = 'admin'; --";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(maliciousSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "DELETE injection should not succeed");
        
        // Verify admin user still exists
        var adminUser = await _context.Users.FirstOrDefaultAsync(u => u.Username == "admin");
        Assert.That(adminUser, Is.Not.Null, "Admin user should not be deleted");
    }

    [Test]
    public async Task SearchUsers_WithUpdateAttempt_DoesNotModifyData()
    {
        // Arrange - UPDATE injection attempt
        var maliciousSearch = "test'; UPDATE Users SET PasswordHash = 'hacked' WHERE Username = 'admin'; --";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(maliciousSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "UPDATE injection should not succeed");
        
        // Verify admin password hash is unchanged
        var adminUser = await _context.Users.FirstOrDefaultAsync(u => u.Username == "admin");
        Assert.That(adminUser, Is.Not.Null);
        Assert.That(adminUser.PasswordHash, Is.EqualTo("hashed_admin_password"), "Password hash should not be modified");
    }

    #endregion

    #region Valid Authentication Tests (Control Group)

    [Test]
    public async Task AuthenticateUser_WithValidCredentials_SucceedsAuthentication()
    {
        // Arrange - Valid credentials
        var validUsername = "admin";
        var validPasswordHash = "hashed_admin_password";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(validUsername, validPasswordHash);

        // Assert
        Assert.That(result, Is.Not.Null, "Valid credentials should authenticate successfully");
        Assert.That(result.Username, Is.EqualTo("admin"));
        Assert.That(result.Email, Is.EqualTo("admin@safevault.com"));
    }

    [Test]
    public async Task SearchUsers_WithValidTerm_ReturnsCorrectResults()
    {
        // Arrange - Valid search term
        var validSearch = "admin";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(validSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(1), "Valid search should return correct results");
        Assert.That(results[0].Username, Is.EqualTo("admin"));
    }

    #endregion

    #region Advanced SQL Injection Patterns

    [Test]
    public async Task AuthenticateUser_WithHexEncodedInjection_DoesNotBypass()
    {
        // Arrange - Hex-encoded SQL injection
        var maliciousUsername = "admin' OR 0x313D31 --"; // 0x313D31 = '1=1' in hex

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, "password");

        // Assert
        Assert.That(result, Is.Null, "Hex-encoded SQL injection should not bypass authentication");
    }

    [Test]
    public async Task AuthenticateUser_WithDoubleEncodingInjection_DoesNotBypass()
    {
        // Arrange - Double-encoded SQL injection
        var maliciousUsername = "admin%2527%20OR%20%25271%2527%253D%25271"; // Double URL encoded ' OR '1'='1

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, "password");

        // Assert
        Assert.That(result, Is.Null, "Double-encoded SQL injection should not bypass authentication");
    }

    [Test]
    public async Task SearchUsers_WithConcatenationInjection_DoesNotExtractData()
    {
        // Arrange - String concatenation injection
        var maliciousSearch = "test' + (SELECT PasswordHash FROM Users WHERE Username='admin') + '";

        // Act
        var results = await _secureQueryService.SearchUsersRawSqlAsync(maliciousSearch);

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "Concatenation injection should not extract data");
    }

    [Test]
    public async Task AuthenticateUser_WithCaseSensitiveInjection_DoesNotBypass()
    {
        // Arrange - Case manipulation injection
        var maliciousUsername = "admin' oR '1'='1' --";

        // Act
        var result = await _secureQueryService.AuthenticateUserAsync(maliciousUsername, "password");

        // Assert
        Assert.That(result, Is.Null, "Case-sensitive SQL injection should not bypass authentication");
    }

    #endregion

    #region Performance and Resource Exhaustion Tests

    [Test]
    public async Task SearchUsers_WithLargeInjectionPayload_DoesNotCausePerformanceIssue()
    {
        // Arrange - Large injection payload that could cause performance issues
        var largePayload = "test' UNION SELECT " + string.Join(", ", Enumerable.Repeat("'large_string'", 100)) + " --";

        // Act
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var results = await _secureQueryService.SearchUsersRawSqlAsync(largePayload);
        stopwatch.Stop();

        // Assert
        Assert.That(results.Count, Is.EqualTo(0), "Large payload injection should not succeed");
        Assert.That(stopwatch.ElapsedMilliseconds, Is.LessThan(5000), "Query should not take excessively long");
    }

    [Test]
    public async Task AuthenticateUser_WithRepeatedInjectionAttempts_MaintainsPerformance()
    {
        // Arrange - Multiple injection attempts
        var injectionAttempts = new[]
        {
            "admin' OR '1'='1' --",
            "admin'; DROP TABLE Users; --",
            "admin' UNION SELECT * FROM Users --",
            "admin' AND 1=SLEEP(5) --",
            "admin'/**/OR/**/1=1/**/--"
        };

        // Act & Assert
        foreach (var attempt in injectionAttempts)
        {
            var result = await _secureQueryService.AuthenticateUserAsync(attempt, "password");
            Assert.That(result, Is.Null, $"Injection attempt '{attempt}' should not succeed");
        }

        // Verify system integrity after all attempts
        var userCount = await _context.Users.CountAsync();
        Assert.That(userCount, Is.EqualTo(3), "User count should remain unchanged after all injection attempts");
    }

    #endregion

    #region Database Integrity Verification

    [Test]
    public async Task AfterAllInjectionAttempts_DatabaseIntegrityIsPreserved()
    {
        // Arrange - Run multiple types of injection attacks
        var attacks = new[]
        {
            ("admin' OR '1'='1' --", "bypass"),
            ("admin'; DROP TABLE Users; --", "destruction"),
            ("admin' UNION SELECT PasswordHash FROM Users --", "extraction"),
            ("admin'; UPDATE Users SET IsActive = 0; --", "modification")
        };

        // Act - Execute all attacks
        foreach (var (username, attackType) in attacks)
        {
            await _secureQueryService.AuthenticateUserAsync(username, "password");
            await _secureQueryService.SearchUsersRawSqlAsync(username);
        }

        // Assert - Verify database integrity
        var users = await _context.Users.ToListAsync();
        
        Assert.That(users.Count, Is.EqualTo(3), "Original user count should be preserved");
        
        var adminUser = users.FirstOrDefault(u => u.Username == "admin");
        Assert.That(adminUser, Is.Not.Null, "Admin user should exist");
        Assert.That(adminUser.PasswordHash, Is.EqualTo("hashed_admin_password"), "Password hash should be unchanged");
        Assert.That(adminUser.IsActive, Is.True, "Admin should still be active");
        
        var testUser = users.FirstOrDefault(u => u.Username == "testuser");
        Assert.That(testUser, Is.Not.Null, "Test user should exist");
        Assert.That(testUser.IsActive, Is.True, "Test user should still be active");
    }

    #endregion
}