namespace SafeVaultApp.Middleware;

public static class InputValidationMiddlewareExtensions
{
    /// <summary>
    /// Adds input validation middleware to the application pipeline.
    /// This middleware validates all incoming requests for SQL injection, XSS, 
    /// path traversal attacks, and other malicious patterns.
    /// </summary>
    /// <param name="builder">The application builder</param>
    /// <returns>The application builder for chaining</returns>
    public static IApplicationBuilder UseInputValidation(this IApplicationBuilder builder)
    {
        return builder.UseMiddleware<InputValidationMiddleware>();
    }
}