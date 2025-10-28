<?php
require_once __DIR__ . '/../Models/Database.php';

class UserController {
    private $db;

    public function __construct() {
        $this->db = new Database();
    }

    public function handleSubmission() {
        // Verify CSRF token
        if (!$this->verifyCsrfToken()) {
            throw new Exception("Invalid CSRF token");
        }

        // Validate and sanitize input
        $username = $this->validateUsername($_POST['username'] ?? '');
        $email = $this->validateEmail($_POST['email'] ?? '');

        if ($username && $email) {
            // Insert into database using prepared statement
            return $this->db->insertUser($username, $email);
        }

        return false;
    }

    private function validateUsername($username) {
        if (empty($username)) {
            throw new Exception("Username is required");
        }

        // Check length
        if (strlen($username) < 3 || strlen($username) > 20) {
            throw new Exception("Username must be between 3 and 20 characters");
        }

        // Check format using regex
        if (!preg_match('/^[a-zA-Z0-9_-]{3,20}$/', $username)) {
            throw new Exception("Username contains invalid characters");
        }

        return $username;
    }

    private function validateEmail($email) {
        if (empty($email)) {
            throw new Exception("Email is required");
        }

        // Validate email format
        $email = filter_var($email, FILTER_VALIDATE_EMAIL);
        if (!$email) {
            throw new Exception("Invalid email format");
        }

        return $email;
    }

    private function verifyCsrfToken() {
        if (!isset($_POST['csrf_token']) || !isset($_SESSION['csrf_token'])) {
            return false;
        }

        return hash_equals($_SESSION['csrf_token'], $_POST['csrf_token']);
    }
}
?>