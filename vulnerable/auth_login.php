<?php
/**
 * Vulnerable Mode Login Handler
 * Demonstrates:
 *  - A05:2025 SQL Injection (string concatenation in SQL query)
 *  - A04:2025 Cryptographic Failures (checks plaintext password column)
 *  - A07:2025 Authentication Failures (no rate limiting, no session_regenerate_id)
 *  - A09:2025 Security Logging Failures (failed logins not logged)
 */

function handle_vulnerable_login(string $username, string $password): array
{
    $db = get_db();

    try {
        // Deliberately vulnerable query for A05 SQL Injection testing on localhost lab
        $sql = "SELECT * FROM users WHERE username = '" . $username . "' AND password_plain = '" . $password . "' AND is_active = 1 LIMIT 1";
        $stmt = $db->query($sql);
        $user = $stmt ? $stmt->fetch() : false;

        if ($user) {
            // Deliberately omits session_regenerate_id(true) (A07)
            $_SESSION['user_id']   = (int)$user['id'];
            $_SESSION['username']  = $user['username'];
            $_SESSION['full_name'] = $user['full_name'];
            $_SESSION['role']      = $user['role'];
            $_SESSION['email']     = $user['email'];
            $_SESSION['login_at']  = date('Y-m-d H:i:s');

            return ['ok' => true, 'user' => $user];
        }

        return ['ok' => false, 'error' => 'Username atau password tidak sesuai.'];
    } catch (PDOException $e) {
        // Deliberately exposes verbose SQL error in Vulnerable Mode (A10 / A02)
        return ['ok' => false, 'error' => 'Database Error: ' . $e->getMessage()];
    }
}
