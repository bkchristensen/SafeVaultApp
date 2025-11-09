using System.Security.Claims;
using Microsoft.Extensions.Logging;
using Moq;
using NUnit.Framework;
using SafeVaultApp.Services;
using SafeVaultApp.Services.Authorization;

namespace SafeVaultApp.Tests
{
    [TestFixture]
    public class TestPermissionHandler
    {
        [Test]
        public async Task PermissionHandler_Succeeds_When_Service_Returns_True()
        {
            var mockSecure = new Mock<SafeVaultApp.Services.ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.UserHasPermissionAsync(42, "admin.dashboard.access")).ReturnsAsync(true);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var handlerLogger = loggerFactory.CreateLogger<PermissionHandler>();

            var handler = new PermissionHandler(mockSecure.Object, handlerLogger);

            var requirement = new PermissionRequirement("admin.dashboard.access");
            var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "42") }, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new Microsoft.AspNetCore.Authorization.AuthorizationHandlerContext(new[] { requirement }, user, null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.True);
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task PermissionHandler_Fails_When_Service_Returns_False()
        {
            var mockSecure = new Mock<SafeVaultApp.Services.ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.UserHasPermissionAsync(13, "admin.dashboard.access")).ReturnsAsync(false);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var handlerLogger = loggerFactory.CreateLogger<PermissionHandler>();

            var handler = new PermissionHandler(mockSecure.Object, handlerLogger);

            var requirement = new PermissionRequirement("admin.dashboard.access");
            var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "13") }, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var context = new Microsoft.AspNetCore.Authorization.AuthorizationHandlerContext(new[] { requirement }, user, null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.False);
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task PermissionHandler_Does_Not_Succeed_For_Unauthenticated_User()
        {
            var mockSecure = new Mock<SafeVaultApp.Services.ISecureQueryService>(MockBehavior.Strict);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var handlerLogger = loggerFactory.CreateLogger<PermissionHandler>();

            var handler = new PermissionHandler(mockSecure.Object, handlerLogger);

            var requirement = new PermissionRequirement("admin.dashboard.access");
            var identity = new ClaimsIdentity(); // not authenticated
            var user = new ClaimsPrincipal(identity);

            var context = new Microsoft.AspNetCore.Authorization.AuthorizationHandlerContext(new[] { requirement }, user, null);

            await handler.HandleAsync(context);

            Assert.That(context.HasSucceeded, Is.False);
            // No calls to secure service expected
            mockSecure.Verify(s => s.UserHasPermissionAsync(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
        }
    }
}
