using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SafeVaultApp.Services.Models;

namespace SafeVaultApp.Pages.Admin
{
    [Authorize(Policy = "AdminDashboardAccess")]
    public class IndexModel : PageModel
    {
        private readonly SafeVaultApp.Services.ISecureQueryService _secureQuery;
        private readonly ILogger<IndexModel> _logger;

        public IndexModel(SafeVaultApp.Services.ISecureQueryService secureQuery, ILogger<IndexModel> logger)
        {
            _secureQuery = secureQuery;
            _logger = logger;
        }

        [BindProperty]
        public int SelectedUserId { get; set; }

        [BindProperty]
        public int SelectedRoleId { get; set; }

        public List<UserDto> Users { get; set; } = new();
        public List<RoleDto> Roles { get; set; } = new();

        [TempData]
        public string? SuccessMessage { get; set; }

        [TempData]
        public string? ErrorMessage { get; set; }

        public async Task OnGetAsync()
        {
            Users = await _secureQuery.GetAllUsersAsync();
            Roles = await _secureQuery.GetAllRolesAsync();
        }

        public async Task<IActionResult> OnPostAssignAsync()
        {
            try
            {
                if (SelectedUserId <= 0 || SelectedRoleId <= 0)
                {
                    ErrorMessage = "Please select both a user and a role.";
                    return RedirectToPage();
                }

                var currentUserId = GetCurrentUserId();
                var ok = await _secureQuery.AssignRoleToUserAsync(SelectedUserId, SelectedRoleId, currentUserId, null);
                if (ok)
                {
                    SuccessMessage = "Role assigned successfully.";
                }
                else
                {
                    ErrorMessage = "Failed to assign role. Check logs for details.";
                }
                return RedirectToPage();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error assigning role");
                ErrorMessage = "Unexpected error while assigning role.";
                return RedirectToPage();
            }
        }

        public async Task<IActionResult> OnPostRemoveAsync()
        {
            try
            {
                if (SelectedUserId <= 0 || SelectedRoleId <= 0)
                {
                    ErrorMessage = "Please select both a user and a role.";
                    return RedirectToPage();
                }

                var ok = await _secureQuery.RemoveRoleFromUserAsync(SelectedUserId, SelectedRoleId);
                if (ok)
                {
                    SuccessMessage = "Role removed successfully.";
                }
                else
                {
                    ErrorMessage = "Failed to remove role. Check logs for details.";
                }
                return RedirectToPage();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error removing role");
                ErrorMessage = "Unexpected error while removing role.";
                return RedirectToPage();
            }
        }

        public async Task<IActionResult> OnPostDeleteUserAsync()
        {
            try
            {
                if (SelectedUserId <= 0)
                {
                    ErrorMessage = "Please select a user to remove.";
                    return RedirectToPage();
                }
                var currentUserId = GetCurrentUserId();

                // Prevent removing yourself
                if (currentUserId.HasValue && currentUserId.Value == SelectedUserId)
                {
                    ErrorMessage = "You cannot remove your own admin account.";
                    return RedirectToPage();
                }

                // Check whether the target user is an admin (has admin.dashboard.access)
                try
                {
                    if (await _secureQuery.UserHasPermissionAsync(SelectedUserId, "admin.dashboard.access"))
                    {
                        ErrorMessage = "Cannot remove a user with administrative privileges.";
                        return RedirectToPage();
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Permission check failed while preparing to remove user {UserId}", SelectedUserId);
                    ErrorMessage = "Permission check failed; aborting removal.";
                    return RedirectToPage();
                }

                var ok = await _secureQuery.RemoveUserAsync(SelectedUserId, currentUserId);
                if (ok)
                {
                    SuccessMessage = "User removed (deactivated) successfully.";
                }
                else
                {
                    ErrorMessage = "Failed to remove user. Check logs for details.";
                }

                return RedirectToPage();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Error removing user");
                ErrorMessage = "Unexpected error while removing user.";
                return RedirectToPage();
            }
        }

        private int? GetCurrentUserId()
        {
            var idClaim = User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value;
            if (int.TryParse(idClaim, out var id)) return id;
            return null;
        }
    }
}
