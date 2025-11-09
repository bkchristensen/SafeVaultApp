using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using NUnit.Framework;
using SafeVaultApp.Data;
using SafeVaultApp.Services;

namespace SafeVaultApp.Tests
{
    [TestFixture]
    public class TestAuthenticationService
    {
        private SafeVaultDbContext CreateInMemoryContext(string dbName)
        {
            var options = new DbContextOptionsBuilder<SafeVaultDbContext>()
                .UseInMemoryDatabase(dbName)
                .Options;

            return new SafeVaultDbContext(options);
        }

        [Test]
        public async Task Register_Then_Login_Succeeds()
        {
            var dbName = nameof(Register_Then_Login_Succeeds) + Guid.NewGuid();
            await using var ctx = CreateInMemoryContext(dbName);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var authLogger = loggerFactory.CreateLogger<AuthenticationService>();
            var sanitizerLogger = loggerFactory.CreateLogger<FormInputSanitizer>();
            var sanitizer = new FormInputSanitizer(sanitizerLogger);

            var svc = new AuthenticationService(ctx, authLogger, sanitizer);

            var username = "testuser";
            var email = "test@example.com";
            var password = "Str0ng!Passw0rd";

            var reg = await svc.RegisterAsync(username, email, password, "Test", "User");
            Assert.That(reg.IsSuccess, Is.True, "Registration should succeed");
            Assert.That(reg.User, Is.Not.Null);

            var login = await svc.LoginAsync(username, password);
            Assert.That(login.IsSuccess, Is.True, "Login with correct password should succeed");
            Assert.That(login.User, Is.Not.Null);
            Assert.That(login.User!.Username, Is.EqualTo(username));
        }

        [Test]
        public async Task Login_With_Wrong_Password_Fails()
        {
            var dbName = nameof(Login_With_Wrong_Password_Fails) + Guid.NewGuid();
            await using var ctx = CreateInMemoryContext(dbName);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var authLogger = loggerFactory.CreateLogger<AuthenticationService>();
            var sanitizerLogger = loggerFactory.CreateLogger<FormInputSanitizer>();
            var sanitizer = new FormInputSanitizer(sanitizerLogger);

            var svc = new AuthenticationService(ctx, authLogger, sanitizer);

            var username = "testuser2";
            var email = "test2@example.com";
            var password = "Str0ng!Passw0rd";

            var reg = await svc.RegisterAsync(username, email, password, "Test", "User");
            Assert.That(reg.IsSuccess, Is.True);

            var login = await svc.LoginAsync(username, "WrongPassword1!");
            Assert.That(login.IsSuccess, Is.False, "Login with wrong password should fail");
            Assert.That(login.Message, Does.Contain("Invalid"));
        }

        [Test]
        public async Task Login_RateLimit_Triggers_After_5_Failed_Attempts()
        {
            var dbName = nameof(Login_RateLimit_Triggers_After_5_Failed_Attempts) + Guid.NewGuid();
            await using var ctx = CreateInMemoryContext(dbName);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var authLogger = loggerFactory.CreateLogger<AuthenticationService>();
            var sanitizerLogger = loggerFactory.CreateLogger<FormInputSanitizer>();
            var sanitizer = new FormInputSanitizer(sanitizerLogger);

            var svc = new AuthenticationService(ctx, authLogger, sanitizer);

            var username = "ratelimituser";
            var email = "rl@example.com";
            var password = "Str0ng!Passw0rd";

            var reg = await svc.RegisterAsync(username, email, password, "Rate", "Limit");
            Assert.That(reg.IsSuccess, Is.True);

            // Insert 5 failed attempts within the 15 minute window
            for (int i = 0; i < 5; i++)
            {
                ctx.AuditLogs.Add(new Data.Models.AuditLog
                {
                    Action = "LOGIN_FAILED",
                    Details = $"Failed login attempt for username: {username}",
                    Timestamp = DateTime.UtcNow
                });
            }
            await ctx.SaveChangesAsync();

            var login = await svc.LoginAsync(username, password);
            Assert.That(login.IsSuccess, Is.False, "Login should be blocked by rate limit");
            Assert.That(login.Message, Does.Contain("Too many login attempts"));
        }

        [Test]
        public async Task Register_Accepts_9_Char_Password()
        {
            var dbName = nameof(Register_Accepts_9_Char_Password) + Guid.NewGuid();
            await using var ctx = CreateInMemoryContext(dbName);

            var loggerFactory = LoggerFactory.Create(builder => builder.AddDebug());
            var authLogger = loggerFactory.CreateLogger<AuthenticationService>();
            var sanitizerLogger = loggerFactory.CreateLogger<FormInputSanitizer>();
            var sanitizer = new FormInputSanitizer(sanitizerLogger);

            var svc = new AuthenticationService(ctx, authLogger, sanitizer);

            var username = "ninecharuser";
            var email = "nine@example.com";
            // 9 characters, includes upper, lower, digit and special
            var password = "Ab1!defgh";

            var reg = await svc.RegisterAsync(username, email, password, "Nine", "Char");
            Assert.That(reg.IsSuccess, Is.True, "Registration with valid 9-char password should succeed");
        }
    }
}
