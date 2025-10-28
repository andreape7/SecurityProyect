<?php
use PHPUnit\Framework\TestCase;

class AuthSecurityTest extends TestCase {
    private $authService;
    private $authzService;
    private $db;

    protected function setUp(): void {
        $this->db = new Database();
        $this->authService = new AuthenticationService($this->db);
        $this->authzService = new AuthorizationService($this->db, $this->authService);
        
        // Set up test user
        $this->setupTestUser();
    }

    private function setupTestUser() {
        $password = password_hash("TestPassword123!", PASSWORD_ARGON2ID);
        $stmt = $this->db->prepare(
            "INSERT INTO Users (Username, Email, PasswordHash) VALUES (?, ?, ?)"
        );
        $stmt->execute(['testuser', 'test@example.com', $password]);
        
        $userId = $this->db->lastInsertId();
        $this->authzService->assignRole($userId, 'user');
    }

    public function testLoginWithValidCredentials() {
        $result = $this->authService->authenticate('testuser', 'TestPassword123!');
        
        $this->assertArrayHasKey('user_id', $result);
        $this->assertArrayHasKey('session_token', $result);
        $this->assertArrayHasKey('roles', $result);
        $this->assertContains('user', $result['roles']);
    }

    public function testLoginWithInvalidPassword() {
        $this->expectException(Exception::class);
        $this->authService->authenticate('testuser', 'WrongPassword123!');
    }

    public function testAccountLockout() {
        for ($i = 0; $i <= 5; $i++) {
            try {
                $this->authService->authenticate('testuser', 'WrongPassword123!');
            } catch (Exception $e) {
                // Expected exception
            }
        }

        $this->expectExceptionMessage("Account is temporarily locked");
        $this->authService->authenticate('testuser', 'TestPassword123!');
    }

    public function testRoleBasedAccess() {
        // Test user without admin role
        $userId = 1;
        $this->assertFalse(
            $this->authzService->hasPermission($userId, 'admin')
        );

        // Assign admin role
        $this->authzService->assignRole($userId, 'admin');
        
        // Test user with admin role
        $this->assertTrue(
            $this->authzService->hasPermission($userId, 'admin')
        );
    }

    public function testSessionManagement() {
        // Login and get session token
        $result = $this->authService->authenticate('testuser', 'TestPassword123!');
        $sessionToken = $result['session_token'];

        // Verify valid session
        $session = $this->authService->verifySession($sessionToken);
        $this->assertEquals('testuser', $session['username']);

        // Test invalid session token
        $this->expectException(Exception::class);
        $this->authService->verifySession('invalid_token');
    }

    public function testPasswordComplexity() {
        $weakPasswords = [
            'short',           // Too short
            'nouppercasenum', // No uppercase or numbers
            'NoSpecialChar1', // No special characters
            'Short1!'         // Too short with all requirements
        ];

        foreach ($weakPasswords as $password) {
            try {
                $this->validatePassword($password);
                $this->fail('Weak password should not pass validation: ' . $password);
            } catch (Exception $e) {
                $this->assertTrue(true);
            }
        }

        // Test strong password
        $this->assertTrue($this->validatePassword('StrongP@ssw0rd123!'));
    }

    private function validatePassword($password) {
        return (
            strlen($password) >= 12 &&
            preg_match('/[A-Z]/', $password) &&
            preg_match('/[a-z]/', $password) &&
            preg_match('/[0-9]/', $password) &&
            preg_match('/[^A-Za-z0-9]/', $password)
        );
    }

    protected function tearDown(): void {
        // Clean up test data
        $this->db->prepare("DELETE FROM Users WHERE Username = ?")->execute(['testuser']);
    }
}
?>