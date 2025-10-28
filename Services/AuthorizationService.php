<?php
class AuthorizationService {
    private $db;
    private $authService;

    public function __construct(Database $db, AuthenticationService $authService) {
        $this->db = $db;
        $this->authService = $authService;
    }

    public function hasPermission($userId, $requiredRole) {
        try {
            $userRoles = $this->authService->getUserRoles($userId);
            return in_array($requiredRole, $userRoles);
        } catch (Exception $e) {
            error_log("Permission check failed for user {$userId}: " . $e->getMessage());
            return false;
        }
    }

    public function enforceRole($requiredRole) {
        $session = $this->getCurrentSession();
        if (!$session || !$this->hasPermission($session['user_id'], $requiredRole)) {
            throw new Exception("Access denied");
        }
    }

    private function getCurrentSession() {
        if (!isset($_COOKIE['session_token'])) {
            return null;
        }
        
        try {
            return $this->authService->verifySession($_COOKIE['session_token']);
        } catch (Exception $e) {
            return null;
        }
    }

    public function assignRole($userId, $roleName) {
        try {
            $stmt = $this->db->prepare(
                "INSERT INTO UserRoles (UserID, RoleID)
                 SELECT ?, RoleID FROM Roles WHERE RoleName = ?"
            );
            return $stmt->execute([$userId, $roleName]);
        } catch (Exception $e) {
            error_log("Role assignment failed for user {$userId}: " . $e->getMessage());
            throw new Exception("Failed to assign role");
        }
    }

    public function removeRole($userId, $roleName) {
        try {
            $stmt = $this->db->prepare(
                "DELETE ur FROM UserRoles ur
                 JOIN Roles r ON ur.RoleID = r.RoleID
                 WHERE ur.UserID = ? AND r.RoleName = ?"
            );
            return $stmt->execute([$userId, $roleName]);
        } catch (Exception $e) {
            error_log("Role removal failed for user {$userId}: " . $e->getMessage());
            throw new Exception("Failed to remove role");
        }
    }
}
?>