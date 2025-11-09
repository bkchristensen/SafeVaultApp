namespace SafeVaultApp.Middleware;

public static class InputSanitizationMiddlewareExtensions
{
    /// <summary>
    /// Adds input sanitization middleware to the application pipeline.
    /// This middleware sanitizes incoming requests by removing or encoding malicious patterns
    /// while preserving data integrity and legitimate user input.
    /// </summary>
    /// <param name="builder">The application builder</param>
    /// <param name="options">Optional configuration for sanitization behavior</param>
    /// <returns>The application builder for chaining</returns>
    public static IApplicationBuilder UseInputSanitization(this IApplicationBuilder builder, InputSanitizationOptions? options = null)
    {
        return builder.UseMiddleware<InputSanitizationMiddleware>(options);
    }

    /// <summary>
    /// Adds input sanitization middleware with custom configuration
    /// </summary>
    /// <param name="builder">The application builder</param>
    /// <param name="configureOptions">Action to configure sanitization options</param>
    /// <returns>The application builder for chaining</returns>
    public static IApplicationBuilder UseInputSanitization(this IApplicationBuilder builder, Action<InputSanitizationOptions> configureOptions)
    {
        var options = new InputSanitizationOptions();
        configureOptions(options);
        return builder.UseMiddleware<InputSanitizationMiddleware>(options);
    }
}