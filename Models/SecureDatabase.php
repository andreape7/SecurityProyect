<?php
class SecureDatabase {
    private $pdo;
    private $preparedStatements = [];
    private const MAX_RETRY_ATTEMPTS = 3;
    private const RETRY_DELAY_MS = 100;

    public function __construct() {
        try {
            $this->initializeConnection();
            $this->configureConnection();
        } catch (PDOException $e) {
            $this->handleError('Database connection failed', $e);
        }
    }

    private function initializeConnection() {
        $host = $this->getRequiredEnv('DB_HOST');
        $dbname = $this->getRequiredEnv('DB_NAME');
        $username = $this->getRequiredEnv('DB_USER');
        $password = $this->getRequiredEnv('DB_PASS');

        $dsn = "mysql:host={$host};dbname={$dbname};charset=utf8mb4";
        
        $options = [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
            PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
            PDO::ATTR_PERSISTENT => false
        ];

        $this->pdo = new PDO($dsn, $username, $password, $options);
    }

    private function configureConnection() {
        // Set secure SQL modes
        $this->pdo->exec("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'");
        
        // Disable potentially dangerous functions
        $this->pdo->exec("SET SESSION GLOBAL general_log = 'OFF'");
        $this->pdo->exec("SET SESSION GLOBAL slow_query_log = 'OFF'");
    }

    private function getRequiredEnv($name) {
        $value = getenv($name);
        if ($value === false) {
            throw new RuntimeException("Required environment variable {$name} is not set");
        }
        return $value;
    }

    public function prepare($query) {
        $hash = md5($query);
        if (!isset($this->preparedStatements[$hash])) {
            $this->preparedStatements[$hash] = $this->pdo->prepare($query);
        }
        return $this->preparedStatements[$hash];
    }

    public function executeWithRetry($stmt, $params = [], $attempts = 0) {
        try {
            if (!$stmt->execute($params)) {
                throw new PDOException("Statement execution failed");
            }
            return $stmt;
        } catch (PDOException $e) {
            if ($this->isRetryable($e) && $attempts < self::MAX_RETRY_ATTEMPTS) {
                usleep(self::RETRY_DELAY_MS * 1000 * ($attempts + 1));
                return $this->executeWithRetry($stmt, $params, $attempts + 1);
            }
            throw $e;
        }
    }

    private function isRetryable(PDOException $e) {
        $retryCodes = [
            1205, // Lock wait timeout exceeded
            1213, // Deadlock found
            1040, // Too many connections
            1317  // Query interrupted
        ];
        return in_array($e->errorInfo[1], $retryCodes);
    }

    public function insert($table, array $data) {
        $fields = array_keys($data);
        $placeholders = array_fill(0, count($fields), '?');
        
        $query = sprintf(
            "INSERT INTO %s (%s) VALUES (%s)",
            $this->escapeIdentifier($table),
            implode(', ', array_map([$this, 'escapeIdentifier'], $fields)),
            implode(', ', $placeholders)
        );
        
        $stmt = $this->prepare($query);
        $this->executeWithRetry($stmt, array_values($data));
        return $this->pdo->lastInsertId();
    }

    public function select($table, array $conditions = [], array $fields = ['*']) {
        $query = sprintf(
            "SELECT %s FROM %s",
            implode(', ', array_map([$this, 'escapeIdentifier'], $fields)),
            $this->escapeIdentifier($table)
        );
        
        if (!empty($conditions)) {
            $where = [];
            $params = [];
            foreach ($conditions as $field => $value) {
                $where[] = $this->escapeIdentifier($field) . ' = ?';
                $params[] = $value;
            }
            $query .= ' WHERE ' . implode(' AND ', $where);
            
            $stmt = $this->prepare($query);
            $this->executeWithRetry($stmt, $params);
        } else {
            $stmt = $this->prepare($query);
            $this->executeWithRetry($stmt);
        }
        
        return $stmt->fetchAll();
    }

    private function escapeIdentifier($identifier) {
        return '`' . str_replace('`', '``', $identifier) . '`';
    }

    private function handleError($message, $exception) {
        error_log(sprintf(
            "Database error: %s\nMessage: %s\nTrace: %s",
            $message,
            $exception->getMessage(),
            $exception->getTraceAsString()
        ));
        throw new RuntimeException($message, 0, $exception);
    }

    public function beginTransaction() {
        return $this->pdo->beginTransaction();
    }

    public function commit() {
        return $this->pdo->commit();
    }

    public function rollBack() {
        return $this->pdo->rollBack();
    }
}
?>