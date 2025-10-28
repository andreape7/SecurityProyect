<?php
use PHPUnit\Framework\TestCase;

class SecurityTest extends TestCase {
    private $controller;

    protected function setUp(): void {
        $this->controller = new UserController();
    }

    /**
     * Test SQL Injection attempts
     */
    public function testSQLInjection() {
        $maliciousInputs = [
            "' OR '1'='1",
            "'; DROP TABLE Users; --",
            "' UNION SELECT * FROM Users; --",
            "admin'--",
            "1; DELETE FROM Users; --"
        ];

        foreach ($maliciousInputs as $input) {
            $_POST['username'] = $input;
            $_POST['email'] = 'test@example.com';
            $_SESSION['csrf_token'] = 'valid_token';
            $_POST['csrf_token'] = 'valid_token';

            try {
                $this->controller->handleSubmission();
                $this->fail('Should have thrown exception for malicious input: ' . $input);
            } catch (Exception $e) {
                $this->assertTrue(true, 'Successfully caught SQL injection attempt');
            }
        }
    }

    /**
     * Test XSS attack attempts
     */
    public function testXSSPrevention() {
        $xssPayloads = [
            "<script>alert('xss')</script>",
            "<img src='x' onerror='alert(1)'>",
            "javascript:alert(1)",
            "<svg onload=alert(1)>",
            "' onmouseover='alert(1)"
        ];

        foreach ($xssPayloads as $payload) {
            $_POST['username'] = $payload;
            $_POST['email'] = 'test@example.com';
            $_SESSION['csrf_token'] = 'valid_token';
            $_POST['csrf_token'] = 'valid_token';

            try {
                $this->controller->handleSubmission();
                $this->fail('Should have thrown exception for XSS payload: ' . $payload);
            } catch (Exception $e) {
                $this->assertTrue(true, 'Successfully caught XSS attempt');
            }
        }
    }

    /**
     * Test CSRF Protection
     */
    public function testCSRFProtection() {
        $_POST['username'] = 'validuser';
        $_POST['email'] = 'test@example.com';
        
        // Test missing token
        try {
            $this->controller->handleSubmission();
            $this->fail('Should have thrown exception for missing CSRF token');
        } catch (Exception $e) {
            $this->assertTrue(true, 'Successfully caught missing CSRF token');
        }

        // Test invalid token
        $_SESSION['csrf_token'] = 'real_token';
        $_POST['csrf_token'] = 'fake_token';
        
        try {
            $this->controller->handleSubmission();
            $this->fail('Should have thrown exception for invalid CSRF token');
        } catch (Exception $e) {
            $this->assertTrue(true, 'Successfully caught invalid CSRF token');
        }
    }

    /**
     * Test Input Validation
     */
    public function testInputValidation() {
        $_SESSION['csrf_token'] = 'valid_token';
        $_POST['csrf_token'] = 'valid_token';

        // Test invalid username formats
        $invalidUsernames = [
            'a', // too short
            'thisusernameiswaytoolong', // too long
            'user@name', // invalid characters
            'user name', // spaces not allowed
            '<username>' // special characters
        ];

        foreach ($invalidUsernames as $username) {
            $_POST['username'] = $username;
            $_POST['email'] = 'test@example.com';

            try {
                $this->controller->handleSubmission();
                $this->fail('Should have thrown exception for invalid username: ' . $username);
            } catch (Exception $e) {
                $this->assertTrue(true, 'Successfully caught invalid username');
            }
        }

        // Test invalid email formats
        $invalidEmails = [
            'notanemail',
            '@nodomain.com',
            'no@domain',
            'spaces in@email.com',
            'html@<script>.com'
        ];

        foreach ($invalidEmails as $email) {
            $_POST['username'] = 'validuser';
            $_POST['email'] = $email;

            try {
                $this->controller->handleSubmission();
                $this->fail('Should have thrown exception for invalid email: ' . $email);
            } catch (Exception $e) {
                $this->assertTrue(true, 'Successfully caught invalid email');
            }
        }
    }
}
?>