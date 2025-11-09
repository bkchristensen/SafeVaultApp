using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Moq;
using NUnit.Framework;
using SafeVaultApp.Services;
using SafeVaultApp.Services.Authorization;

namespace SafeVaultApp.Tests
{
    [TestFixture]
    public class TestAdminPolicy
    {
        private ServiceProvider BuildServiceProvider(Mock<ISecureQueryService> mockSecure)
        {
            var services = new ServiceCollection();
            services.AddLogging(builder => builder.AddDebug());

            // Register PermissionHandler and the mocked ISecureQueryService
            services.AddSingleton<IAuthorizationHandler, PermissionHandler>();
            services.AddSingleton<ISecureQueryService>(mockSecure.Object);

            // Configure authorization with the same policy used by the app
            services.AddAuthorization(options =>
            {
                options.AddPolicy("AdminDashboardAccess", policy =>
                    policy.Requirements.Add(new PermissionRequirement("admin.dashboard.access")));
            });

            return services.BuildServiceProvider();
        }

        [Test]
        public async Task AdminPolicy_Allows_User_With_Permission()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.UserHasPermissionAsync(7, "admin.dashboard.access")).ReturnsAsync(true);

            using var sp = BuildServiceProvider(mockSecure);
            var authz = sp.GetRequiredService<IAuthorizationService>();

            var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "7") }, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var res = await authz.AuthorizeAsync(user, null, "AdminDashboardAccess");

            Assert.That(res.Succeeded, Is.True);
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task AdminPolicy_Denies_User_Without_Permission()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.UserHasPermissionAsync(8, "admin.dashboard.access")).ReturnsAsync(false);

            using var sp = BuildServiceProvider(mockSecure);
            var authz = sp.GetRequiredService<IAuthorizationService>();

            var identity = new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "8") }, "TestAuth");
            var user = new ClaimsPrincipal(identity);

            var res = await authz.AuthorizeAsync(user, null, "AdminDashboardAccess");

            Assert.That(res.Succeeded, Is.False);
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task AdminPolicy_Denies_Unauthenticated_User()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);

            using var sp = BuildServiceProvider(mockSecure);
            var authz = sp.GetRequiredService<IAuthorizationService>();

            var identity = new ClaimsIdentity(); // not authenticated
            var user = new ClaimsPrincipal(identity);

            var res = await authz.AuthorizeAsync(user, null, "AdminDashboardAccess");

            Assert.That(res.Succeeded, Is.False);
            // secure service should not be called for unauthenticated user
            mockSecure.Verify(s => s.UserHasPermissionAsync(It.IsAny<int>(), It.IsAny<string>()), Times.Never);
        }
    }
}
