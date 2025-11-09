// Tests/TestInputSanitizationMiddleware.cs
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Moq;
using SafeVaultApp.Middleware;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestInputSanitizationMiddleware 
{
    private InputSanitizationMiddleware _middleware;
    private Mock<RequestDelegate> _nextMock;
    private Mock<ILogger<InputSanitizationMiddleware>> _loggerMock;
    private InputSanitizationOptions _options;

    [SetUp]
    public void Setup()
    {
        _nextMock = new Mock<RequestDelegate>();
        _loggerMock = new Mock<ILogger<InputSanitizationMiddleware>>();
        _options = new InputSanitizationOptions();
        _middleware = new InputSanitizationMiddleware(_nextMock.Object, _loggerMock.Object, _options);
    }

    [Test]
    public async Task TestSqlInjectionSanitization_RemovesMaliciousContent()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = "user'; DROP TABLE Users; --"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert - Should continue to next middleware after sanitization
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // The dangerous SQL should be sanitized (quotes escaped, comments removed)
        Assert.That(context.Request.Query["input"].ToString(), Does.Not.Contain("DROP TABLE"));
        Assert.That(context.Request.Query["input"].ToString(), Does.Not.Contain("--"));
    }

    [Test]
    public async Task TestXssSanitization_EncodesScriptTags()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = "<script>alert('XSS')</script>"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Script tags should be encoded or removed
        var sanitizedValue = context.Request.Query["input"].ToString();
        Assert.That(sanitizedValue, Does.Not.Contain("<script>"));
        Assert.That(sanitizedValue, Does.Not.Contain("</script>"));
    }

    [Test]
    public async Task TestPathTraversalSanitization_RemovesTraversalPatterns()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["path"] = "../../../etc/passwd"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Path traversal should be removed
        var sanitizedValue = context.Request.Query["path"].ToString();
        Assert.That(sanitizedValue, Does.Not.Contain("../"));
        Assert.That(sanitizedValue, Does.Not.Contain("..\\"));
    }

    [Test]
    public async Task TestBufferOverflowSanitization_TruncatesLongInput()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        var longInput = new string('A', 15000); // Exceeds default limit
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["data"] = longInput
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Input should be truncated to max length
        var sanitizedValue = context.Request.Query["data"].ToString();
        Assert.That(sanitizedValue.Length, Is.LessThanOrEqualTo(_options.MaxInputLength));
    }

    [Test]
    public async Task TestValidInput_PassesThroughUnchanged()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        var validInput = "This is a perfectly normal input";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = validInput
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Valid input should remain unchanged
        Assert.That(context.Request.Query["input"].ToString(), Is.EqualTo(validInput));
    }

    [Test]
    public async Task TestExcludedFields_SkipsSanitization()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        var passwordValue = "Pa$$w0rd<script>";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["password"] = passwordValue // Password field should be excluded
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Password field should not be sanitized
        Assert.That(context.Request.Query["password"].ToString(), Is.EqualTo(passwordValue));
    }

    [Test]
    public async Task TestCommandInjectionSanitization_RemovesCommands()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["cmd"] = "file.txt; rm -rf /"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Dangerous command should be removed
        var sanitizedValue = context.Request.Query["cmd"].ToString();
        Assert.That(sanitizedValue, Does.Not.Contain("; rm -rf"));
    }

    [Test]
    public async Task TestLdapInjectionSanitization_EscapesSpecialChars()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["filter"] = "(|(uid=admin)(uid=*))"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // LDAP special characters should be escaped
        var sanitizedValue = context.Request.Query["filter"].ToString();
        Assert.That(sanitizedValue, Does.Not.Contain("(|(uid="));
    }

    [Test]
    public async Task TestWhitespaceNormalization_NormalizesSpaces()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["text"] = "  Multiple    spaces   and\t\ttabs  "
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
        
        // Whitespace should be normalized
        var sanitizedValue = context.Request.Query["text"].ToString();
        Assert.That(sanitizedValue, Is.EqualTo("Multiple spaces and tabs"));
    }
}