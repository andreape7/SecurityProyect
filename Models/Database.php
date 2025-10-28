<?php
class Database {
    private $pdo;

    public function __construct() {
        try {
            // Use environment variables for sensitive data
            $host = getenv('DB_HOST') ?: 'localhost';
            $dbname = getenv('DB_NAME') ?: 'safevault';
            $username = getenv('DB_USER') ?: 'user';
            $password = getenv('DB_PASS') ?: 'password';

            // Set PDO options for security
            $options = [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES => false, // Use real prepared statements
            ];

            $this->pdo = new PDO(
                "mysql:host=$host;dbname=$dbname;charset=utf8mb4",
                $username,
                $password,
                $options
            );
        } catch (PDOException $e) {
            // Log error securely without exposing details
            error_log("Database connection error: " . $e->getMessage());
            throw new Exception("Database connection failed");
        }
    }

    public function insertUser($username, $email) {
        try {
            $stmt = $this->pdo->prepare(
                "INSERT INTO Users (Username, Email) VALUES (:username, :email)"
            );
            
            return $stmt->execute([
                ':username' => $this->sanitizeInput($username),
                ':email' => $this->sanitizeInput($email)
            ]);
        } catch (PDOException $e) {
            error_log("Database insert error: " . $e->getMessage());
            throw new Exception("Failed to create user");
        }
    }

    private function sanitizeInput($input) {
        // Remove any illegal characters
        $input = filter_var($input, FILTER_SANITIZE_STRING);
        // Convert special characters to HTML entities
        return htmlspecialchars($input, ENT_QUOTES, 'UTF-8');
    }
}
?>