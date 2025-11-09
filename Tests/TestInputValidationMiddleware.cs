// Tests/TestInputValidationMiddleware.cs
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Moq;
using SafeVaultApp.Middleware;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestInputValidationMiddleware 
{
    private InputValidationMiddleware _middleware;
    private Mock<RequestDelegate> _nextMock;
    private Mock<ILogger<InputValidationMiddleware>> _loggerMock;

    [SetUp]
    public void Setup()
    {
        _nextMock = new Mock<RequestDelegate>();
        _loggerMock = new Mock<ILogger<InputValidationMiddleware>>();
        _middleware = new InputValidationMiddleware(_nextMock.Object, _loggerMock.Object);
    }

    [Test]
    public async Task TestForSQLInjection_DetectsSqlInjectionAttempt()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = "'; DROP TABLE Users; --"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }

    [Test]
    public async Task TestForXSS_DetectsXssAttempt()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = "<script>alert('XSS')</script>"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }

    [Test]
    public async Task TestValidInput_PassesThrough()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["input"] = "This is a valid input"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.Not.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Once());
    }

    [Test]
    public async Task TestPathTraversal_DetectsPathTraversalAttempt()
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
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }

    [Test]
    public async Task TestCommandInjection_DetectsCommandInjectionAttempt()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["cmd"] = "; rm -rf /"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }

    [Test]
    public async Task TestLdapInjection_DetectsLdapInjectionAttempt()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["filter"] = "(|(uid=*))"
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }

    [Test]
    public async Task TestBufferOverflow_DetectsLongInput()
    {
        // Arrange
        var context = new DefaultHttpContext();
        context.Request.Method = "POST";
        context.Request.ContentType = "application/x-www-form-urlencoded";
        var longInput = new string('A', 10001); // Exceeds 10000 character limit
        context.Request.Query = new QueryCollection(new Dictionary<string, StringValues>
        {
            ["data"] = longInput
        });

        // Act
        await _middleware.InvokeAsync(context);

        // Assert
        Assert.That(context.Response.StatusCode, Is.EqualTo(400));
        _nextMock.Verify(next => next(It.IsAny<HttpContext>()), Times.Never());
    }
}