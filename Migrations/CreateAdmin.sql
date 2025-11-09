-- CreateAdmin.sql
-- Idempotent script to ensure the Admin role and admin.dashboard.access permission exist
-- and are linked in RolePermissions. Safe to run multiple times.

START TRANSACTION;

-- Ensure Admin role exists
INSERT INTO Roles (Name, Description, IsActive, CreatedAt)
SELECT 'Admin', 'Administrator with access to user management and most system features', 1, NOW()
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM Roles WHERE Name = 'Admin');

-- Ensure admin.dashboard.access permission exists
INSERT INTO Permissions (Name, Description, Resource, Action, IsActive, CreatedAt)
SELECT 'admin.dashboard.access', 'Access admin dashboard', 'AdminDashboard', 'Access', 1, NOW()
FROM DUAL
WHERE NOT EXISTS (SELECT 1 FROM Permissions WHERE Name = 'admin.dashboard.access');

-- Link the Admin role to the admin.dashboard.access permission if not already linked
INSERT INTO RolePermissions (RoleId, PermissionId, GrantedAt)
SELECT r.Id, p.Id, NOW()
FROM Roles r
JOIN Permissions p ON p.Name = 'admin.dashboard.access'
LEFT JOIN RolePermissions rp ON rp.RoleId = r.Id AND rp.PermissionId = p.Id
WHERE r.Name = 'Admin' AND rp.Id IS NULL;

COMMIT;

-- Optional: If you want to create a default admin user and assign the role here,
-- prefer to let the application seeder handle password hashing. The seeder will
-- create the admin user and call the assignment logic if this role/permission exist.

-- End of CreateAdmin.sql
