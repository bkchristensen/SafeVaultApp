// Tests/TestAttackSimulations.cs
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Logging;
using Moq;
using SafeVaultApp.Middleware;
using SafeVaultApp.Services;
using SafeVaultApp.Data;
using Microsoft.EntityFrameworkCore;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestAttackSimulations
{
    [Test]
    public async Task UnsafeLogin_WithClassicSqlInjection_DoesNotBypass()
    {
        // Arrange - in-memory DB + service
        var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;

        using var ctx = new SafeVaultDbContext(options);
        ctx.Users.Add(new Data.Models.User
        {
            Id = 1,
            Username = "admin",
            PasswordHash = "pw-hash",
            Email = "admin@example.com",
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        });
        await ctx.SaveChangesAsync();

        var loggerMock = new Mock<ILogger<SecureQueryService>>();
        var srv = new SecureQueryService(ctx, loggerMock.Object);

        // Classic SQL injection attempt
        var maliciousUsername = "admin' OR '1'='1' --";

        // Act
    var user = await srv.AuthenticateUserAsync(maliciousUsername, "whatever");

        // Assert
        Assert.That(user, Is.Null, "UnsafeLoginAsync should not be vulnerable after parameterization");
    }

    [Test]
    public async Task Middleware_FormPost_XssIsSanitized_ButPasswordExcluded()
    {
        // Arrange
        var nextCalled = false;
        RequestDelegate next = (HttpContext ctx) => { nextCalled = true; return Task.CompletedTask; };
        var loggerMock = new Mock<ILogger<InputSanitizationMiddleware>>();
        var options = new InputSanitizationOptions();

        var middleware = new InputSanitizationMiddleware(next, loggerMock.Object, options);

        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";

        var formData = "comment=%3Cscript%3Ealert('xss')%3C%2Fscript%3E&password=Secret123"; // urlencoded
        var bytes = Encoding.UTF8.GetBytes(formData);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;

        // Act
        await middleware.InvokeAsync(context);

        // Assert next called
        Assert.That(nextCalled, Is.True);

        // The middleware replaces IFormFeature; ensure we can read form
        var form = await context.Request.ReadFormAsync();
        var comment = form["comment"].ToString();
        var password = form["password"].ToString();

        Assert.That(comment, Does.Not.Contain("<script>"));
        Assert.That(comment, Does.Not.Contain("</script>"));
        // Password should be excluded from sanitization
        Assert.That(password, Is.EqualTo("Secret123"));
    }

    [Test]
    public async Task Middleware_JsonPost_XssIsEncodedInBody()
    {
        // Arrange
        var nextCalled = false;
        RequestDelegate next = (HttpContext ctx) => { nextCalled = true; return Task.CompletedTask; };
        var loggerMock = new Mock<ILogger<InputSanitizationMiddleware>>();
        var options = new InputSanitizationOptions();

        var middleware = new InputSanitizationMiddleware(next, loggerMock.Object, options);

        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/json";

        var payload = "{\"note\": \"<script>alert(1)</script> Welcome\"}";
        var bytes = Encoding.UTF8.GetBytes(payload);
        context.Request.Body = new MemoryStream(bytes);
        context.Request.ContentLength = bytes.Length;

        // Act
        await middleware.InvokeAsync(context);

        // Assert
        Assert.That(nextCalled, Is.True);

        // Read the possibly replaced body
        context.Request.Body.Position = 0;
        using var reader = new StreamReader(context.Request.Body, Encoding.UTF8);
        var bodyText = await reader.ReadToEndAsync();

        // The sanitized body should not contain raw script tags
    Assert.That(bodyText, Does.Not.Contain("<script>"));
    Assert.That(bodyText, Does.Not.Contain("</script>"));
    // With HtmlEncode=true the encoded form should be present (or at least the alert text should remain)
    Assert.That(bodyText, Does.Contain("&lt;script").Or.Contain("alert"));
    }

    [Test]
    public async Task SearchUsersRawSql_WithInjectionAttempt_ReturnsNoData()
    {
        // Arrange - in-memory DB + service
        var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;

        using var ctx = new SafeVaultDbContext(options);
        ctx.Users.Add(new Data.Models.User
        {
            Id = 1,
            Username = "admin",
            PasswordHash = "pw-hash",
            Email = "admin@example.com",
            IsActive = true,
            CreatedAt = DateTime.UtcNow
        });
        await ctx.SaveChangesAsync();

        var loggerMock = new Mock<ILogger<SecureQueryService>>();
        var srv = new SecureQueryService(ctx, loggerMock.Object);

        var malicious = "admin' UNION SELECT username, password, null, null, null, null, null, null FROM Users --";

        // Act
        var results = await srv.SearchUsersRawSqlAsync(malicious);

        // Assert
        Assert.That(results, Is.Not.Null);
        Assert.That(results.Count, Is.EqualTo(0));
    }
}
