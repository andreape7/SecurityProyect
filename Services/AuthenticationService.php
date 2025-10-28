<?php
class AuthenticationService {
    private $db;
    private const MAX_LOGIN_ATTEMPTS = 5;
    private const LOCKOUT_DURATION = 900; // 15 minutes in seconds

    public function __construct(Database $db) {
        $this->db = $db;
    }

    public function authenticate($username, $password) {
        try {
            // Check if account is locked
            if ($this->isAccountLocked($username)) {
                throw new Exception("Account is temporarily locked. Please try again later.");
            }

            $user = $this->getUserByUsername($username);
            if (!$user) {
                // Use constant time comparison even for non-existent users
                password_verify($password, password_hash('dummy', PASSWORD_ARGON2ID));
                throw new Exception("Invalid credentials");
            }

            if (!password_verify($password, $user['PasswordHash'])) {
                $this->incrementFailedAttempts($username);
                throw new Exception("Invalid credentials");
            }

            // Reset failed attempts on successful login
            $this->resetFailedAttempts($username);
            
            // Create new session
            $sessionToken = $this->createSession($user['UserID']);
            
            return [
                'user_id' => $user['UserID'],
                'session_token' => $sessionToken,
                'roles' => $this->getUserRoles($user['UserID'])
            ];
        } catch (Exception $e) {
            error_log("Authentication error for user {$username}: " . $e->getMessage());
            throw new Exception("Authentication failed");
        }
    }

    private function isAccountLocked($username) {
        $stmt = $this->db->prepare(
            "SELECT FailedLoginAttempts, LastLogin FROM Users WHERE Username = ?"
        );
        $stmt->execute([$username]);
        $user = $stmt->fetch();

        if (!$user) return false;

        if ($user['FailedLoginAttempts'] >= self::MAX_LOGIN_ATTEMPTS) {
            $lockoutTime = strtotime($user['LastLogin']) + self::LOCKOUT_DURATION;
            if (time() < $lockoutTime) {
                return true;
            }
            // Reset attempts if lockout period has passed
            $this->resetFailedAttempts($username);
        }
        return false;
    }

    private function incrementFailedAttempts($username) {
        $stmt = $this->db->prepare(
            "UPDATE Users SET 
            FailedLoginAttempts = FailedLoginAttempts + 1,
            LastLogin = CURRENT_TIMESTAMP
            WHERE Username = ?"
        );
        $stmt->execute([$username]);
    }

    private function resetFailedAttempts($username) {
        $stmt = $this->db->prepare(
            "UPDATE Users SET FailedLoginAttempts = 0 WHERE Username = ?"
        );
        $stmt->execute([$username]);
    }

    private function createSession($userId) {
        $sessionId = bin2hex(random_bytes(32));
        $token = bin2hex(random_bytes(32));
        $hashedToken = password_hash($token, PASSWORD_ARGON2ID);
        
        $stmt = $this->db->prepare(
            "INSERT INTO UserSessions (SessionID, UserID, Token, ExpiresAt) 
             VALUES (?, ?, ?, DATE_ADD(NOW(), INTERVAL 24 HOUR))"
        );
        $stmt->execute([$sessionId, $userId, $hashedToken]);
        
        return $token;
    }

    public function verifySession($sessionToken) {
        $stmt = $this->db->prepare(
            "SELECT us.*, u.Username 
             FROM UserSessions us
             JOIN Users u ON us.UserID = u.UserID
             WHERE us.ExpiresAt > NOW()"
        );
        $stmt->execute();
        
        while ($session = $stmt->fetch()) {
            if (password_verify($sessionToken, $session['Token'])) {
                return [
                    'user_id' => $session['UserID'],
                    'username' => $session['Username']
                ];
            }
        }
        
        throw new Exception("Invalid or expired session");
    }

    public function getUserRoles($userId) {
        $stmt = $this->db->prepare(
            "SELECT r.RoleName 
             FROM UserRoles ur
             JOIN Roles r ON ur.RoleID = r.RoleID
             WHERE ur.UserID = ?"
        );
        $stmt->execute([$userId]);
        return $stmt->fetchAll(PDO::FETCH_COLUMN);
    }
}
?>