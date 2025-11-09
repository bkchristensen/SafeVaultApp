// Tests/TestSecureQueryServiceHelpers.cs
using System.Reflection;
using SafeVaultApp.Services;

namespace SafeVaultApp.Tests;

[TestFixture]
public class TestSecureQueryServiceHelpers
{
    private static MethodInfo GetNonPublicStaticMethod(string name)
    {
        var t = typeof(SecureQueryService);
        var m = t.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static);
        if (m == null) throw new InvalidOperationException($"Method {name} not found on {t.FullName}");
        return m;
    }

    [Test]
    public void MaskForLogging_MasksEmailLocalPart()
    {
        // Arrange
        var method = GetNonPublicStaticMethod("MaskForLogging");
        var input = "alice@example.com";

        // Act
        var result = (string)method.Invoke(null, new object?[] { input })!;

        // Assert
        // Expect first and last char of local part preserved, middle masked
        Assert.That(result, Is.EqualTo("a***e@example.com"));
    }

    [Test]
    public void MaskForLogging_MasksShortValues()
    {
        var method = GetNonPublicStaticMethod("MaskForLogging");
        var input = "ab"; // <=2 should be fully masked

        var result = (string)method.Invoke(null, new object?[] { input })!;

        Assert.That(result, Is.EqualTo("**"));
    }

    [Test]
    public void MaskForLogging_MasksNonEmail()
    {
        var method = GetNonPublicStaticMethod("MaskForLogging");
        var input = "bob"; // 3 chars -> b*b

        var result = (string)method.Invoke(null, new object?[] { input })!;

        Assert.That(result, Is.EqualTo("b*b"));
    }

    [Test]
    public void RedactAuditDetails_RedactsPasswordLikeTokens()
    {
        var method = GetNonPublicStaticMethod("RedactAuditDetails");
        var input = "User performed action; password: secret123, other=1";

        var result = (string)method.Invoke(null, new object?[] { input })!;

        Assert.That(result, Does.Not.Contain("secret123"));
        Assert.That(result, Does.Contain("password:[REDACTED]"));
    }

    [Test]
    public void RedactAuditDetails_TruncatesLongDetails()
    {
        var method = GetNonPublicStaticMethod("RedactAuditDetails");
        var longText = new string('A', 600);

        var input = "Details: " + longText;
        var result = (string)method.Invoke(null, new object?[] { input })!;

        Assert.That(result.Length, Is.LessThanOrEqualTo(500 + "...[TRUNCATED]".Length));
        Assert.That(result, Does.EndWith("...[TRUNCATED]"));
    }
}
