using System.Collections.Generic;
using System.Threading.Tasks;

namespace SafeVaultApp.Services
{
    public interface ISecureQueryService
    {
        Task<bool> UserHasPermissionAsync(int userId, string permissionName);
        Task<List<Models.RoleDto>> GetAllRolesAsync();
        Task<List<Models.UserDto>> GetAllUsersAsync();
        Task<bool> AssignRoleToUserAsync(int userId, int roleId, int? assignedBy = null, System.DateTime? expiresAt = null);
        Task<bool> RemoveRoleFromUserAsync(int userId, int roleId);
        Task<bool> RemoveUserAsync(int userId, int? removedBy = null);
    }
}
