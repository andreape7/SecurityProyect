<?php
class InputValidator {
    /**
     * Validate and sanitize username
     * @param string $username
     * @return string|false
     */
    public static function validateUsername($username) {
        $username = trim($username);
        
        // Length check
        if (strlen($username) < 3 || strlen($username) > 20) {
            return false;
        }
        
        // Character validation
        if (!preg_match('/^[a-zA-Z0-9_-]{3,20}$/', $username)) {
            return false;
        }
        
        return self::sanitize($username);
    }
    
    /**
     * Validate and sanitize email
     * @param string $email
     * @return string|false
     */
    public static function validateEmail($email) {
        $email = trim($email);
        
        // Basic format check
        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            return false;
        }
        
        // Length check
        if (strlen($email) > 100) {
            return false;
        }
        
        return self::sanitize($email);
    }
    
    /**
     * Sanitize input data
     * @param string $input
     * @return string
     */
    private static function sanitize($input) {
        // Remove any HTML tags
        $input = strip_tags($input);
        
        // Convert special characters to HTML entities
        $input = htmlspecialchars($input, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        
        // Remove any potentially dangerous characters
        $input = preg_replace('/[^a-zA-Z0-9@._+-]/', '', $input);
        
        return $input;
    }
    
    /**
     * Validate CSRF token
     * @param string $token
     * @return bool
     */
    public static function validateCSRFToken($token) {
        if (empty($_SESSION['csrf_token']) || empty($token)) {
            return false;
        }
        
        return hash_equals($_SESSION['csrf_token'], $token);
    }
}
?>