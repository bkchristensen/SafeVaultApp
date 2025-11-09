using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;
using Moq;
using NUnit.Framework;
using SafeVaultApp.Pages.Admin;
using SafeVaultApp.Services;
using SafeVaultApp.Services.Models;

namespace SafeVaultApp.Tests
{
    [TestFixture]
    public class TestAdminPageModel
    {
        private IndexModel CreateModel(Mock<ISecureQueryService> mockSecure, ClaimsPrincipal? user = null)
        {
            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var logger = loggerFactory.CreateLogger<IndexModel>();

            var model = new IndexModel(mockSecure.Object, logger);

            // Set PageContext and HttpContext.User so GetCurrentUserId works
            var httpContext = new DefaultHttpContext();
            if (user != null) httpContext.User = user;
            model.PageContext = new PageContext()
            {
                HttpContext = httpContext
            };

            return model;
        }

        [Test]
        public async Task OnGetAsync_Populates_Users_And_Roles()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.GetAllUsersAsync()).ReturnsAsync(new System.Collections.Generic.List<UserDto> { new UserDto(1, "u1", "u1@example.com") });
            mockSecure.Setup(s => s.GetAllRolesAsync()).ReturnsAsync(new System.Collections.Generic.List<RoleDto> { new RoleDto(10, "Admin") });

            var model = CreateModel(mockSecure);

            await model.OnGetAsync();

            Assert.That(model.Users, Has.Count.EqualTo(1));
            Assert.That(model.Roles, Has.Count.EqualTo(1));
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task OnPostAssignAsync_Sets_SuccessMessage_When_Assign_Succeeds()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.AssignRoleToUserAsync(2, 11, 99, null)).ReturnsAsync(true);

            var claims = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "99") }, "TestAuth"));
            var model = CreateModel(mockSecure, claims);

            model.SelectedUserId = 2;
            model.SelectedRoleId = 11;

            var result = await model.OnPostAssignAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.SuccessMessage, Does.Contain("Role assigned successfully"));
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task OnPostAssignAsync_Sets_ErrorMessage_When_Assign_Fails()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.AssignRoleToUserAsync(3, 12, 100, null)).ReturnsAsync(false);

            var claims = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim(ClaimTypes.NameIdentifier, "100") }, "TestAuth"));
            var model = CreateModel(mockSecure, claims);

            model.SelectedUserId = 3;
            model.SelectedRoleId = 12;

            var result = await model.OnPostAssignAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.ErrorMessage, Does.Contain("Failed to assign role"));
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task OnPostAssignAsync_Validation_Fails_When_No_Selection()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            var model = CreateModel(mockSecure);

            model.SelectedUserId = 0;
            model.SelectedRoleId = 0;

            var result = await model.OnPostAssignAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.ErrorMessage, Does.Contain("Please select both a user and a role."));
            // no calls expected
            mockSecure.Verify(s => s.AssignRoleToUserAsync(It.IsAny<int>(), It.IsAny<int>(), It.IsAny<int?>(), It.IsAny<System.DateTime?>()), Times.Never);
        }

        [Test]
        public async Task OnPostRemoveAsync_Sets_SuccessMessage_When_Remove_Succeeds()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.RemoveRoleFromUserAsync(4, 13)).ReturnsAsync(true);

            var model = CreateModel(mockSecure);
            model.SelectedUserId = 4;
            model.SelectedRoleId = 13;

            var result = await model.OnPostRemoveAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.SuccessMessage, Does.Contain("Role removed successfully."));
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task OnPostRemoveAsync_Sets_ErrorMessage_When_Remove_Fails()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            mockSecure.Setup(s => s.RemoveRoleFromUserAsync(5, 14)).ReturnsAsync(false);

            var model = CreateModel(mockSecure);
            model.SelectedUserId = 5;
            model.SelectedRoleId = 14;

            var result = await model.OnPostRemoveAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.ErrorMessage, Does.Contain("Failed to remove role"));
            mockSecure.VerifyAll();
        }

        [Test]
        public async Task OnPostRemoveAsync_Validation_Fails_When_No_Selection()
        {
            var mockSecure = new Mock<ISecureQueryService>(MockBehavior.Strict);
            var model = CreateModel(mockSecure);

            model.SelectedUserId = 0;
            model.SelectedRoleId = 0;

            var result = await model.OnPostRemoveAsync();

            Assert.That(result, Is.TypeOf<RedirectToPageResult>());
            Assert.That(model.ErrorMessage, Does.Contain("Please select both a user and a role."));
            mockSecure.Verify(s => s.RemoveRoleFromUserAsync(It.IsAny<int>(), It.IsAny<int>()), Times.Never);
        }
    }
}
