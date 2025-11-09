using Microsoft.EntityFrameworkCore;
using SafeVaultApp.Data;
using SafeVaultApp.Middleware;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddRazorPages();

// Authentication - cookie based (simple session for demo)
builder.Services.AddAuthentication(Microsoft.AspNetCore.Authentication.Cookies.CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Login";
        options.AccessDeniedPath = "/AccessDenied";
        options.ExpireTimeSpan = TimeSpan.FromHours(8);
        options.SlidingExpiration = true;
    });

// Authorization: add a default policy for admin dashboard (permission-based)
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminDashboardAccess", policy =>
        policy.Requirements.Add(new SafeVaultApp.Services.Authorization.PermissionRequirement("admin.dashboard.access")));
});

// Register form input sanitizer service
builder.Services.AddScoped<SafeVaultApp.Services.FormInputSanitizer>();

// Register secure query service (concrete + interface) so other code can request either
builder.Services.AddScoped<SafeVaultApp.Services.SecureQueryService>();
builder.Services.AddScoped<SafeVaultApp.Services.ISecureQueryService, SafeVaultApp.Services.SecureQueryService>();

// Register authentication service
builder.Services.AddScoped<SafeVaultApp.Services.AuthenticationService>();

// Register permission handler
builder.Services.AddScoped<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, SafeVaultApp.Services.Authorization.PermissionHandler>();

// Configure Entity Framework and SafeVaultDbContext
builder.Services.AddDbContext<SafeVaultDbContext>(options =>
    options.UseMySql(
        builder.Configuration.GetConnectionString("Default"),
        ServerVersion.AutoDetect(builder.Configuration.GetConnectionString("Default"))
    ));

var app = builder.Build();

// Seed initial admin account and RBAC essentials (runs once at startup)
using (var scope = app.Services.CreateScope())
{
    var services = scope.ServiceProvider;
    var logger = services.GetRequiredService<ILogger<Program>>();
    try
    {
        var db = services.GetRequiredService<SafeVaultApp.Data.SafeVaultDbContext>();
        var auth = services.GetRequiredService<SafeVaultApp.Services.AuthenticationService>();
        var secureQuery = services.GetRequiredService<SafeVaultApp.Services.SecureQueryService>();

        async Task SeedAsync()
        {
            var conn = db.Database.GetDbConnection();
            try
            {
                if (conn.State != System.Data.ConnectionState.Open)
                    await conn.OpenAsync();

                // Ensure Admin role exists
                using (var cmd = conn.CreateCommand())
                {
                    cmd.CommandText = "SELECT Id FROM Roles WHERE Name = @name LIMIT 1";
                    var p = cmd.CreateParameter(); p.ParameterName = "@name"; p.Value = "Admin"; cmd.Parameters.Add(p);
                    var res = await cmd.ExecuteScalarAsync();
                    int adminRoleId;
                    if (res == null || res == System.DBNull.Value)
                    {
                        // Insert Admin role
                        using var insert = conn.CreateCommand();
                        insert.CommandText = "INSERT INTO Roles (Name, Description) VALUES (@name, @desc)";
                        var p1 = insert.CreateParameter(); p1.ParameterName = "@name"; p1.Value = "Admin"; insert.Parameters.Add(p1);
                        var p2 = insert.CreateParameter(); p2.ParameterName = "@desc"; p2.Value = "Administrator with access to user management and most system features"; insert.Parameters.Add(p2);
                        await insert.ExecuteNonQueryAsync();

                        // get id
                        using var getId = conn.CreateCommand();
                        getId.CommandText = "SELECT Id FROM Roles WHERE Name = @name LIMIT 1";
                        var gp = getId.CreateParameter(); gp.ParameterName = "@name"; gp.Value = "Admin"; getId.Parameters.Add(gp);
                        adminRoleId = Convert.ToInt32(await getId.ExecuteScalarAsync());
                    }
                    else
                    {
                        adminRoleId = Convert.ToInt32(res);
                    }

                    // Ensure admin.dashboard.access permission exists
                    using (var cmdPerm = conn.CreateCommand())
                    {
                        cmdPerm.CommandText = "SELECT Id FROM Permissions WHERE Name = @pname LIMIT 1";
                        var pp = cmdPerm.CreateParameter(); pp.ParameterName = "@pname"; pp.Value = "admin.dashboard.access"; cmdPerm.Parameters.Add(pp);
                        var pres = await cmdPerm.ExecuteScalarAsync();
                        int permId;
                        if (pres == null || pres == System.DBNull.Value)
                        {
                            using var insertPerm = conn.CreateCommand();
                            insertPerm.CommandText = "INSERT INTO Permissions (Name, Description, Resource, Action) VALUES (@name, @desc, @res, @act)";
                            var ip1 = insertPerm.CreateParameter(); ip1.ParameterName = "@name"; ip1.Value = "admin.dashboard.access"; insertPerm.Parameters.Add(ip1);
                            var ip2 = insertPerm.CreateParameter(); ip2.ParameterName = "@desc"; ip2.Value = "Access admin dashboard"; insertPerm.Parameters.Add(ip2);
                            var ip3 = insertPerm.CreateParameter(); ip3.ParameterName = "@res"; ip3.Value = "AdminDashboard"; insertPerm.Parameters.Add(ip3);
                            var ip4 = insertPerm.CreateParameter(); ip4.ParameterName = "@act"; ip4.Value = "Access"; insertPerm.Parameters.Add(ip4);
                            await insertPerm.ExecuteNonQueryAsync();

                            using var getPermId = conn.CreateCommand();
                            getPermId.CommandText = "SELECT Id FROM Permissions WHERE Name = @pname LIMIT 1";
                            var gp1 = getPermId.CreateParameter(); gp1.ParameterName = "@pname"; gp1.Value = "admin.dashboard.access"; getPermId.Parameters.Add(gp1);
                            permId = Convert.ToInt32(await getPermId.ExecuteScalarAsync());
                        }
                        else
                        {
                            permId = Convert.ToInt32(pres);
                        }

                        // Ensure RolePermissions link exists
                        using var checkRp = conn.CreateCommand();
                        checkRp.CommandText = "SELECT COUNT(1) FROM RolePermissions WHERE RoleId = @rid AND PermissionId = @pid";
                        var cr1 = checkRp.CreateParameter(); cr1.ParameterName = "@rid"; cr1.Value = adminRoleId; checkRp.Parameters.Add(cr1);
                        var cr2 = checkRp.CreateParameter(); cr2.ParameterName = "@pid"; cr2.Value = permId; checkRp.Parameters.Add(cr2);
                        var crres = await checkRp.ExecuteScalarAsync();
                        if (Convert.ToInt32(crres) == 0)
                        {
                            using var insertRp = conn.CreateCommand();
                            insertRp.CommandText = "INSERT INTO RolePermissions (RoleId, PermissionId, GrantedAt) VALUES (@rid, @pid, NOW())";
                            var ir1 = insertRp.CreateParameter(); ir1.ParameterName = "@rid"; ir1.Value = adminRoleId; insertRp.Parameters.Add(ir1);
                            var ir2 = insertRp.CreateParameter(); ir2.ParameterName = "@pid"; ir2.Value = permId; insertRp.Parameters.Add(ir2);
                            await insertRp.ExecuteNonQueryAsync();
                        }
                    }

                    // Create a default admin user if not exists
                    var adminUsername = builder.Configuration.GetValue<string>("Seed:AdminUsername") ?? "admin";
                    var adminEmail = builder.Configuration.GetValue<string>("Seed:AdminEmail") ?? "admin@example.com";
                    var adminPassword = builder.Configuration.GetValue<string>("Seed:AdminPassword") ?? "ChangeMe!123";

                    var existing = await db.Users.FirstOrDefaultAsync(u => u.Username == adminUsername);
                    int adminUserId;
                    if (existing == null)
                    {
                        var reg = await auth.RegisterAsync(adminUsername, adminEmail, adminPassword, "System", "Administrator");
                        if (reg.IsSuccess && reg.User != null)
                        {
                            adminUserId = reg.User.Id;
                            logger.LogInformation("Seed: created admin user {User}", adminUsername);
                        }
                        else
                        {
                            logger.LogWarning("Seed: failed to create admin user: {Msg}", reg.Message);
                            return;
                        }
                    }
                    else
                    {
                        adminUserId = existing.Id;
                    }

                    // Assign Admin role to user
                    var assigned = await secureQuery.AssignRoleToUserAsync(adminUserId, adminRoleId, null, null);
                    if (assigned)
                        logger.LogInformation("Seed: assigned Admin role to user {UserId}", adminUserId);
                }
            }
            finally
            {
                try { await conn.CloseAsync(); } catch { }
            }
        }

        // Run seeding (sync wait)
        SeedAsync().GetAwaiter().GetResult();
    }
    catch (Exception ex)
    {
        logger.LogError(ex, "Error during RBAC seeding");
    }
}

// Configure the HTTP request pipeline.
if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error");
    // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
    app.UseHsts();
}

app.UseHttpsRedirection();

// Add input sanitization middleware first to clean inputs
app.UseInputSanitization(options => 
{
    options.HtmlEncode = true;
    options.RemoveSqlKeywords = true;
    options.NormalizeWhitespace = true;
    options.MaxInputLength = 5000; // Reduced for safer handling
});

// Add input validation middleware as backup protection
app.UseInputValidation();

app.UseRouting();

// Authentication must come before Authorization
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages()
   .WithStaticAssets();

// Minimal logout endpoint protected by antiforgery token.
app.MapPost("/logout", async (HttpContext http) =>
{
    var antiforgery = http.RequestServices.GetService<Microsoft.AspNetCore.Antiforgery.IAntiforgery>();
    try
    {
        // Validate antiforgery token to mitigate CSRF attacks
        if (antiforgery != null)
        {
            await antiforgery.ValidateRequestAsync(http);
        }

        await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        http.Response.StatusCode = 200;
        await http.Response.WriteAsync("OK");
    }
    catch (Microsoft.AspNetCore.Antiforgery.AntiforgeryValidationException afEx)
    {
        var logger = http.RequestServices.GetService<ILogger<Program>>();
        logger?.LogWarning(afEx, "Antiforgery validation failed for logout request");
        http.Response.StatusCode = 400;
        await http.Response.WriteAsync("Invalid request");
    }
    catch (Exception ex)
    {
        var logger = http.RequestServices.GetService<ILogger<Program>>();
        logger?.LogError(ex, "Error during logout endpoint");
        http.Response.StatusCode = 500;
        await http.Response.WriteAsync("ERROR");
    }
});

app.Run();
