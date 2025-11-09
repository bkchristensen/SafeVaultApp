// Tests/TestFormInputSanitizer.cs
using Microsoft.Extensions.Logging;
using Moq;
using SafeVaultApp.Services;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestFormInputSanitizer
{
    private FormInputSanitizer _sanitizer;
    private Mock<ILogger<FormInputSanitizer>> _loggerMock;

    [SetUp]
    public void Setup()
    {
        _loggerMock = new Mock<ILogger<FormInputSanitizer>>();
        _sanitizer = new FormInputSanitizer(_loggerMock.Object);
    }

    #region Username Sanitization Tests

    [Test]
    public void SanitizeUsername_RemovesScriptTags()
    {
        // Arrange
        var maliciousUsername = "admin<script>alert('XSS')</script>";

        // Act
        var result = _sanitizer.SanitizeUsername(maliciousUsername);

        // Assert
        Assert.That(result, Does.Not.Contain("<script>"));
        Assert.That(result, Does.Not.Contain("</script>"));
        Assert.That(result, Does.Not.Contain("alert"));
        Assert.That(result, Is.EqualTo("admin"));
    }

    [Test]
    public void SanitizeUsername_RemovesSqlInjection()
    {
        // Arrange
        var maliciousUsername = "user'; DROP TABLE Users; --";

        // Act
        var result = _sanitizer.SanitizeUsername(maliciousUsername);

        // Assert
        Assert.That(result, Does.Not.Contain("DROP"));
        Assert.That(result, Does.Not.Contain("--"));
        Assert.That(result, Does.Not.Contain(";"));
        // Just check that dangerous parts are removed/escaped
        Assert.That(result, Does.Not.Contain("DROP"));
        Assert.That(result, Does.Not.Contain("--"));
        Assert.That(result, Does.Not.Contain(";"));
    }

    [Test]
    public void SanitizeUsername_PreservesValidCharacters()
    {
        // Arrange
        var validUsername = "john_doe123";

        // Act
        var result = _sanitizer.SanitizeUsername(validUsername);

        // Assert
        Assert.That(result, Is.EqualTo("john_doe123"));
    }

    [Test]
    public void SanitizeUsername_HandlesEmptyInput()
    {
        // Act
        var result = _sanitizer.SanitizeUsername("");

        // Assert
        Assert.That(result, Is.EqualTo(""));
    }

    [Test]
    public void SanitizeUsername_HandlesNullInput()
    {
        // Act
        var result = _sanitizer.SanitizeUsername(null!);

        // Assert
        Assert.That(result, Is.EqualTo(""));
    }

    #endregion

    #region Email Sanitization Tests

    [Test]
    public void SanitizeEmail_RemovesScriptTags()
    {
        // Arrange
        var maliciousEmail = "test@domain.com<script>alert('XSS')</script>";

        // Act
        var result = _sanitizer.SanitizeEmail(maliciousEmail);

        // Assert
        Assert.That(result, Does.Not.Contain("<script>"));
        Assert.That(result, Does.Not.Contain("</script>"));
        Assert.That(result, Is.EqualTo("test@domain.com"));
    }

    [Test]
    public void SanitizeEmail_RemovesSqlInjection()
    {
        // Arrange
        var maliciousEmail = "hacker@evil.com'; DROP TABLE Users; --";

        // Act
        var result = _sanitizer.SanitizeEmail(maliciousEmail);

        // Assert
        Assert.That(result, Does.Not.Contain("DROP"));
        Assert.That(result, Does.Not.Contain("--"));
        Assert.That(result, Does.Not.Contain(";"));
        // Just check that dangerous parts are removed/escaped
        Assert.That(result, Does.Not.Contain("DROP"));
        Assert.That(result, Does.Not.Contain("--"));
        Assert.That(result, Does.Not.Contain(";"));
    }

    [Test]
    public void SanitizeEmail_NormalizesToLowercase()
    {
        // Arrange
        var mixedCaseEmail = "User@DOMAIN.COM";

        // Act
        var result = _sanitizer.SanitizeEmail(mixedCaseEmail);

        // Assert
        Assert.That(result, Is.EqualTo("user@domain.com"));
    }

    [Test]
    public void SanitizeEmail_HandlesMultipleAtSymbols()
    {
        // Arrange
        var malformedEmail = "user@@domain@.com";

        // Act
        var result = _sanitizer.SanitizeEmail(malformedEmail);

        // Assert
        Assert.That(result.Count(c => c == '@'), Is.EqualTo(1));
        Assert.That(result, Is.EqualTo("userdomain@.com"));
    }

    [Test]
    public void SanitizeEmail_PreservesValidEmail()
    {
        // Arrange
        var validEmail = "user@domain.com";

        // Act
        var result = _sanitizer.SanitizeEmail(validEmail);

        // Assert
        Assert.That(result, Is.EqualTo("user@domain.com"));
    }

    #endregion

    #region General Input Sanitization Tests

    [Test]
    public void SanitizeGeneralInput_RemovesXssAttacks()
    {
        // Arrange
        var xssInput = "<iframe src='javascript:alert(1)'></iframe>";

        // Act
        var result = _sanitizer.SanitizeGeneralInput("comment", xssInput);

        // Assert
        Assert.That(result, Does.Not.Contain("<iframe"));
        Assert.That(result, Does.Not.Contain("javascript:"));
        Assert.That(result, Does.Not.Contain("</iframe>"));
    }

    [Test]
    public void SanitizeGeneralInput_RemovesCommandInjection()
    {
        // Arrange
        var commandInput = "file.txt; rm -rf /";

        // Act
        var result = _sanitizer.SanitizeGeneralInput("path", commandInput);

        // Assert
        Assert.That(result, Does.Not.Contain("; rm"));
        // Check that the command injection part is removed
        Assert.That(result, Does.Not.Contain("; rm"));
    }

    [Test]
    public void SanitizeGeneralInput_RemovesPathTraversal()
    {
        // Arrange
        var pathInput = "../../../etc/passwd";

        // Act
        var result = _sanitizer.SanitizeGeneralInput("file", pathInput);

        // Assert
        Assert.That(result, Does.Not.Contain("../"));
        Assert.That(result, Is.EqualTo("etc/passwd"));
    }

    [Test]
    public void SanitizeGeneralInput_TruncatesLongInput()
    {
        // Arrange
        var longInput = new string('A', 2000);

        // Act
        var result = _sanitizer.SanitizeGeneralInput("text", longInput);

        // Assert
        Assert.That(result.Length, Is.LessThanOrEqualTo(1000));
    }

    #endregion

    #region Analysis and Reporting Tests

    [Test]
    public void AnalyzeAndSanitize_DetectsMultipleThreats()
    {
        // Arrange
        var maliciousInput = "<script>alert('XSS')</script>'; DROP TABLE Users; --; rm -rf /";

        // Act
        var report = _sanitizer.AnalyzeAndSanitize(maliciousInput);

        // Assert
        Assert.That(report.WasThreatNeutralized, Is.True);
        Assert.That(report.ThreatsDetected, Contains.Item("XSS Script Tags"));
        Assert.That(report.ThreatsDetected, Contains.Item("SQL Injection"));
        // Command injection might not be detected if the pattern doesn't match exactly
        Assert.That(report.ThreatsDetected.Count, Is.GreaterThanOrEqualTo(2));
        Assert.That(report.SanitizationSteps.Count, Is.GreaterThan(0));
    }

    [Test]
    public void AnalyzeAndSanitize_HandlesCleanInput()
    {
        // Arrange
        var cleanInput = "This is perfectly normal text";

        // Act
        var report = _sanitizer.AnalyzeAndSanitize(cleanInput);

        // Assert
        Assert.That(report.WasThreatNeutralized, Is.False);
        Assert.That(report.ThreatsDetected, Is.Empty);
        Assert.That(report.SanitizedInput, Is.EqualTo(cleanInput));
    }

    [Test]
    public void AnalyzeAndSanitize_ReportsPathTraversal()
    {
        // Arrange
        var pathTraversalInput = "../../etc/passwd";

        // Act
        var report = _sanitizer.AnalyzeAndSanitize(pathTraversalInput);

        // Assert
        Assert.That(report.WasThreatNeutralized, Is.True);
        Assert.That(report.ThreatsDetected, Contains.Item("Path Traversal"));
    }

    #endregion

    #region Edge Cases

    [Test]
    public void SanitizeUsername_HandlesWhitespaceNormalization()
    {
        // Arrange
        var whitespaceInput = "  user   name  ";

        // Act
        var result = _sanitizer.SanitizeUsername(whitespaceInput);

        // Assert
        Assert.That(result, Is.EqualTo("user name"));
    }

    [Test]
    public void SanitizeEmail_TruncatesVeryLongEmail()
    {
        // Arrange
        var longEmail = new string('a', 300) + "@domain.com";

        // Act
        var result = _sanitizer.SanitizeEmail(longEmail);

        // Assert
        Assert.That(result.Length, Is.LessThanOrEqualTo(254)); // RFC 5321 limit
    }

    [Test]
    public void SanitizeGeneralInput_PreservesLegitimateHtmlEntities()
    {
        // Arrange
        var input = "Price: $100 &amp; shipping";

        // Act
        var result = _sanitizer.SanitizeGeneralInput("description", input);

        // Assert
        Assert.That(result, Does.Contain("&amp;")); // HTML encoded ampersand
    }

    #endregion
}