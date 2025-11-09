using Microsoft.AspNetCore.Authorization;
using System.Security.Claims;

namespace SafeVaultApp.Services.Authorization
{
    public class PermissionHandler : AuthorizationHandler<PermissionRequirement>
    {
    private readonly SafeVaultApp.Services.ISecureQueryService _secureQuery;
        private readonly ILogger<PermissionHandler> _logger;

        public PermissionHandler(SafeVaultApp.Services.ISecureQueryService secureQuery, ILogger<PermissionHandler> logger)
        {
            _secureQuery = secureQuery;
            _logger = logger;
        }

        protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
        {
            if (!context.User.Identity?.IsAuthenticated ?? true)
            {
                _logger.LogDebug("PermissionHandler: user not authenticated");
                return;
            }

            var idClaim = context.User.FindFirst(ClaimTypes.NameIdentifier)?.Value;
            if (string.IsNullOrEmpty(idClaim) || !int.TryParse(idClaim, out var userId))
            {
                _logger.LogDebug("PermissionHandler: no valid user id claim");
                return;
            }

            try
            {
                var has = await _secureQuery.UserHasPermissionAsync(userId, requirement.PermissionName);
                if (has)
                {
                    context.Succeed(requirement);
                    _logger.LogDebug("PermissionHandler: user {UserId} granted {Permission}", userId, requirement.PermissionName);
                }
                else
                {
                    _logger.LogDebug("PermissionHandler: user {UserId} denied {Permission}", userId, requirement.PermissionName);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error checking permission {Permission} for user {UserId}", requirement.PermissionName, idClaim);
            }
        }
    }
}
