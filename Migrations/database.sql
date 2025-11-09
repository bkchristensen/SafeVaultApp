-- =====================================================
-- SafeVault Database Schema with RBAC Support
-- Role-Based Access Control (RBAC) Implementation
-- =====================================================

-- 1. ROLES TABLE: Define system roles
CREATE TABLE Roles (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    Name VARCHAR(50) NOT NULL UNIQUE,
    Description TEXT,
    IsActive TINYINT(1) DEFAULT 1,
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    INDEX idx_role_name (Name),
    INDEX idx_role_active (IsActive)
);

-- 2. PERMISSIONS TABLE: Define granular permissions
CREATE TABLE Permissions (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    Name VARCHAR(100) NOT NULL UNIQUE,
    Description TEXT,
    Resource VARCHAR(50) NOT NULL,  -- e.g., 'Users', 'VaultItems', 'AdminDashboard'
    Action VARCHAR(50) NOT NULL,    -- e.g., 'Create', 'Read', 'Update', 'Delete', 'Access'
    IsActive TINYINT(1) DEFAULT 1,
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    
    INDEX idx_permission_name (Name),
    INDEX idx_resource_action (Resource, Action),
    INDEX idx_permission_active (IsActive)
);

-- 3. ROLE_PERMISSIONS TABLE: Many-to-many relationship
-- 3. UPDATED USERS TABLE: Enhanced with RBAC support
CREATE TABLE Users (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    Username VARCHAR(50) NOT NULL UNIQUE,
    Email VARCHAR(254) NOT NULL UNIQUE,
    PasswordHash VARCHAR(255) NOT NULL,
    Salt BINARY(32) NOT NULL,
    FirstName VARCHAR(100),
    LastName VARCHAR(100),
    DefaultRoleId INT,  -- User's primary role
    IsActive TINYINT(1) DEFAULT 1,
    IsEmailVerified TINYINT(1) DEFAULT 0,
    LastLoginAt DATETIME NULL,
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (DefaultRoleId) REFERENCES Roles(Id) ON DELETE SET NULL,
    
    INDEX idx_username (Username),
    INDEX idx_email (Email),
    INDEX idx_user_active (IsActive),
    INDEX idx_user_role (DefaultRoleId),
    INDEX idx_last_login (LastLoginAt)
);

-- 4. ROLE_PERMISSIONS TABLE: Many-to-many relationship
CREATE TABLE RolePermissions (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    RoleId INT NOT NULL,
    PermissionId INT NOT NULL,
    GrantedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    GrantedBy INT,  -- UserID who granted this permission
    
    FOREIGN KEY (RoleId) REFERENCES Roles(Id) ON DELETE CASCADE,
    FOREIGN KEY (PermissionId) REFERENCES Permissions(Id) ON DELETE CASCADE,
    FOREIGN KEY (GrantedBy) REFERENCES Users(Id) ON DELETE SET NULL,
    
    UNIQUE INDEX idx_role_permission (RoleId, PermissionId),
    INDEX idx_role_permissions (RoleId),
    INDEX idx_permission_roles (PermissionId)
);

-- 5. USER_ROLES TABLE: Many-to-many (users can have multiple roles)
CREATE TABLE UserRoles (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    UserId INT NOT NULL,
    RoleId INT NOT NULL,
    AssignedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    AssignedBy INT,  -- UserID who assigned this role
    ExpiresAt DATETIME NULL,  -- Optional role expiration
    IsActive TINYINT(1) DEFAULT 1,
    
    FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE,
    FOREIGN KEY (RoleId) REFERENCES Roles(Id) ON DELETE CASCADE,
    FOREIGN KEY (AssignedBy) REFERENCES Users(Id) ON DELETE SET NULL,
    
    UNIQUE INDEX idx_user_role_active (UserId, RoleId, IsActive),
    INDEX idx_user_roles (UserId),
    INDEX idx_role_users (RoleId),
    INDEX idx_role_expiration (ExpiresAt)
);

-- 6. VAULT_ITEMS TABLE: Updated with access control
CREATE TABLE VaultItems (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    UserId INT NOT NULL,
    Title VARCHAR(100) NOT NULL,
    Description TEXT,
    Category VARCHAR(50) NOT NULL,
    EncryptedData LONGTEXT NOT NULL,
    AccessLevel ENUM('Private', 'Shared', 'Public') DEFAULT 'Private',
    CreatedAt DATETIME DEFAULT CURRENT_TIMESTAMP,
    UpdatedAt DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE CASCADE,
    
    INDEX idx_user_items (UserId),
    INDEX idx_category (Category),
    INDEX idx_access_level (AccessLevel),
    INDEX idx_created_at (CreatedAt)
);

-- 7. AUDIT_LOGS TABLE: Enhanced security auditing
CREATE TABLE AuditLogs (
    Id INT PRIMARY KEY AUTO_INCREMENT,
    UserId INT NULL,
    Action VARCHAR(50) NOT NULL,
    Resource VARCHAR(100),
    ResourceId INT NULL,
    Details TEXT,
    IpAddress VARCHAR(45),
    UserAgent TEXT,
    RoleAtTime VARCHAR(50),  -- User's role when action was performed
    Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    Severity ENUM('Low', 'Medium', 'High', 'Critical') DEFAULT 'Medium',
    
    FOREIGN KEY (UserId) REFERENCES Users(Id) ON DELETE SET NULL,
    
    INDEX idx_user_audit (UserId),
    INDEX idx_action (Action),
    INDEX idx_resource (Resource, ResourceId),
    INDEX idx_timestamp (Timestamp),
    INDEX idx_severity (Severity),
    INDEX idx_ip_address (IpAddress)
);

-- =====================================================
-- RBAC SEED DATA: Default Roles and Permissions
-- =====================================================

-- Insert Default Roles
INSERT INTO Roles (Name, Description) VALUES 
('SuperAdmin', 'System administrator with full access to all features and settings'),
('Admin', 'Administrator with access to user management and most system features'),
('User', 'Standard user with access to personal vault and basic features'),
('ReadOnlyUser', 'User with read-only access to shared resources'),
('Guest', 'Limited access user for demonstration purposes');

-- Insert Core Permissions
INSERT INTO Permissions (Name, Description, Resource, Action) VALUES 
-- User Management Permissions
('users.create', 'Create new users', 'Users', 'Create'),
('users.read', 'View user information', 'Users', 'Read'),
('users.update', 'Update user information', 'Users', 'Update'),
('users.delete', 'Delete users', 'Users', 'Delete'),
('users.manage_roles', 'Assign/remove user roles', 'Users', 'ManageRoles'),

-- Vault Item Permissions
('vault.create', 'Create vault items', 'VaultItems', 'Create'),
('vault.read_own', 'Read own vault items', 'VaultItems', 'ReadOwn'),
('vault.read_all', 'Read all vault items', 'VaultItems', 'ReadAll'),
('vault.update_own', 'Update own vault items', 'VaultItems', 'UpdateOwn'),
('vault.update_all', 'Update all vault items', 'VaultItems', 'UpdateAll'),
('vault.delete_own', 'Delete own vault items', 'VaultItems', 'DeleteOwn'),
('vault.delete_all', 'Delete all vault items', 'VaultItems', 'DeleteAll'),

-- Admin Dashboard Permissions
('admin.dashboard.access', 'Access admin dashboard', 'AdminDashboard', 'Access'),
('admin.system.configure', 'Configure system settings', 'SystemSettings', 'Configure'),
('admin.logs.view', 'View system audit logs', 'AuditLogs', 'Read'),
('admin.roles.manage', 'Manage roles and permissions', 'Roles', 'Manage'),

-- Security Permissions
('security.tests.run', 'Run security tests', 'SecurityTests', 'Execute'),
('security.reports.view', 'View security reports', 'SecurityReports', 'Read'),

-- System Permissions
('system.backup', 'Perform system backups', 'System', 'Backup'),
('system.restore', 'Restore system from backup', 'System', 'Restore'),
('system.maintenance', 'Perform system maintenance', 'System', 'Maintenance');

-- Assign Permissions to Roles

-- SuperAdmin: Full access to everything
INSERT INTO RolePermissions (RoleId, PermissionId) 
SELECT r.Id, p.Id 
FROM Roles r 
CROSS JOIN Permissions p 
WHERE r.Name = 'SuperAdmin';

-- Admin: Most permissions except system-critical ones
INSERT INTO RolePermissions (RoleId, PermissionId) 
SELECT r.Id, p.Id 
FROM Roles r 
CROSS JOIN Permissions p 
WHERE r.Name = 'Admin' 
AND p.Name NOT IN ('system.restore', 'admin.roles.manage', 'users.delete');

-- User: Standard user permissions
INSERT INTO RolePermissions (RoleId, PermissionId) 
SELECT r.Id, p.Id 
FROM Roles r 
CROSS JOIN Permissions p 
WHERE r.Name = 'User' 
AND p.Name IN (
    'vault.create', 'vault.read_own', 'vault.update_own', 'vault.delete_own',
    'users.read', 'security.tests.run'
);

-- ReadOnlyUser: Limited read permissions
INSERT INTO RolePermissions (RoleId, PermissionId) 
SELECT r.Id, p.Id 
FROM Roles r 
CROSS JOIN Permissions p 
WHERE r.Name = 'ReadOnlyUser' 
AND p.Name IN ('vault.read_own', 'users.read');

-- Guest: Very limited permissions
INSERT INTO RolePermissions (RoleId, PermissionId) 
SELECT r.Id, p.Id 
FROM Roles r 
CROSS JOIN Permissions p 
WHERE r.Name = 'Guest' 
AND p.Name IN ('security.tests.run');

-- =====================================================
-- RBAC HELPER VIEWS
-- =====================================================

-- View: User Roles and Permissions
CREATE VIEW UserRolePermissions AS
SELECT 
    u.Id as UserId,
    u.Username,
    u.Email,
    r.Name as RoleName,
    p.Name as PermissionName,
    p.Resource,
    p.Action,
    ur.AssignedAt,
    ur.ExpiresAt,
    ur.IsActive as RoleActive
FROM Users u
JOIN UserRoles ur ON u.Id = ur.UserId
JOIN Roles r ON ur.RoleId = r.Id
JOIN RolePermissions rp ON r.Id = rp.RoleId
JOIN Permissions p ON rp.PermissionId = p.Id
WHERE u.IsActive = 1 AND r.IsActive = 1 AND p.IsActive = 1
AND (ur.ExpiresAt IS NULL OR ur.ExpiresAt > NOW())
AND ur.IsActive = 1;

-- View: Role Summary
CREATE VIEW RoleSummary AS
SELECT 
    r.Id,
    r.Name,
    r.Description,
    COUNT(DISTINCT ur.UserId) as UserCount,
    COUNT(DISTINCT rp.PermissionId) as PermissionCount,
    r.CreatedAt
FROM Roles r
LEFT JOIN UserRoles ur ON r.Id = ur.RoleId AND ur.IsActive = 1
LEFT JOIN RolePermissions rp ON r.Id = rp.RoleId
WHERE r.IsActive = 1
GROUP BY r.Id, r.Name, r.Description, r.CreatedAt;

-- =====================================================
-- RBAC MANAGEMENT PROCEDURES
-- =====================================================

DELIMITER $$

-- Procedure: Assign Role to User
CREATE PROCEDURE AssignRoleToUser(
    IN p_UserId INT,
    IN p_RoleId INT,
    IN p_AssignedBy INT,
    IN p_ExpiresAt DATETIME
)
BEGIN
    DECLARE EXIT HANDLER FOR SQLEXCEPTION
    BEGIN
        ROLLBACK;
        RESIGNAL;
    END;
    
    START TRANSACTION;
    
    -- Deactivate existing role assignment if it exists
    UPDATE UserRoles 
    SET IsActive = 0 
    WHERE UserId = p_UserId AND RoleId = p_RoleId;
    
    -- Insert new role assignment
    INSERT INTO UserRoles (UserId, RoleId, AssignedBy, ExpiresAt, IsActive)
    VALUES (p_UserId, p_RoleId, p_AssignedBy, p_ExpiresAt, 1);
    
    -- Update user's default role if they don't have one
    UPDATE Users 
    SET DefaultRoleId = p_RoleId 
    WHERE Id = p_UserId AND DefaultRoleId IS NULL;
    
    COMMIT;
END$$

-- Procedure: Remove Role from User
CREATE PROCEDURE RemoveRoleFromUser(
    IN p_UserId INT,
    IN p_RoleId INT
)
BEGIN
    UPDATE UserRoles 
    SET IsActive = 0 
    WHERE UserId = p_UserId AND RoleId = p_RoleId;
END$$

-- Procedure: Check User Permission
CREATE PROCEDURE CheckUserPermission(
    IN p_UserId INT,
    IN p_PermissionName VARCHAR(100),
    OUT p_HasPermission BOOLEAN
)
BEGIN
    DECLARE permission_count INT DEFAULT 0;
    
    SELECT COUNT(*) INTO permission_count
    FROM UserRolePermissions
    WHERE UserId = p_UserId 
    AND PermissionName = p_PermissionName
    AND RoleActive = 1;
    
    SET p_HasPermission = (permission_count > 0);
END$$

DELIMITER ;

-- =====================================================
-- INITIAL SETUP COMPLETE
-- =====================================================