<?php
/**
 * Secure Mode Login Handler
 * Mitigations:
 *  - A05:2025 PDO Prepared Statements with parameter binding
 *  - A04:2025 password_verify() against bcrypt password_hash
 *  - A06/A07:2025 Rate limiting / account lockout via login_attempts
 *  - A07:2025 session_regenerate_id(true) upon authentication
 *  - A09:2025 Audit logging of successful & failed logins + brute-force alerts
 *  - A10:2025 Safe exception handling without leaking internal DB errors
 */

function handle_secure_login(string $username, string $password): array
{
    $db = get_db();
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    $maxAttempts = (int)get_lab_setting('rate_limit_max_attempts', '5');
    $windowMinutes = (int)get_lab_setting('rate_limit_window_minutes', '15');

    try {
        // 1. Check rate limit / lockout (A06 & A07)
        $checkStmt = $db->prepare(
            "SELECT COUNT(*) FROM login_attempts
             WHERE (username = :username OR ip_address = :ip)
               AND success = 0
               AND attempted_at >= (NOW() - INTERVAL :win MINUTE)"
        );
        $checkStmt->bindValue(':username', $username, PDO::PARAM_STR);
        $checkStmt->bindValue(':ip', $ip, PDO::PARAM_STR);
        $checkStmt->bindValue(':win', $windowMinutes, PDO::PARAM_INT);
        $checkStmt->execute();
        $recentFailures = (int)$checkStmt->fetchColumn();

        if ($recentFailures >= $maxAttempts) {
            log_security_event(
                'LOGIN_RATE_LIMITED',
                'HIGH',
                'A07:2025',
                "Percobaan login diblokir karena melebihi batas ({$recentFailures}/{$maxAttempts}) dalam {$windowMinutes} menit.",
                true,
                $username
            );
            return [
                'ok' => false,
                'error' => "Terlalu banyak percobaan login gagal. Silakan tunggu {$windowMinutes} menit sebelum mencoba kembali."
            ];
        }

        // 2. Prepared statement lookup (A05)
        $stmt = $db->prepare('SELECT id, username, password_hash, full_name, email, role, is_active FROM users WHERE username = :username LIMIT 1');
        $stmt->execute([':username' => $username]);
        $user = $stmt->fetch();

        // 3. Verify bcrypt hash (A04)
        $valid = ($user && (int)$user['is_active'] === 1 && password_verify($password, $user['password_hash']));

        // Record attempt
        $ins = $db->prepare('INSERT INTO login_attempts (username, ip_address, success) VALUES (:u, :ip, :s)');
        $ins->execute([':u' => $username, ':ip' => $ip, ':s' => $valid ? 1 : 0]);

        if ($valid) {
            // 4. Regenerate Session ID to prevent Session Fixation (A07)
            session_regenerate_id(true);
            $_SESSION['user_id']    = (int)$user['id'];
            $_SESSION['username']   = $user['username'];
            $_SESSION['full_name']  = $user['full_name'];
            $_SESSION['role']       = $user['role'];
            $_SESSION['email']      = $user['email'];
            $_SESSION['login_at']   = date('Y-m-d H:i:s');
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));

            log_security_event('LOGIN_SUCCESS', 'INFO', 'A07:2025', 'Autentikasi berhasil.', false, $user['username']);
            return ['ok' => true, 'user' => $user];
        }

        $isAlert = ($recentFailures + 1) >= 3;
        log_security_event(
            'LOGIN_FAILED',
            $isAlert ? 'WARNING' : 'INFO',
            'A07:2025',
            'Percobaan login gagal untuk akun yang diminta.',
            $isAlert,
            $username
        );

        return ['ok' => false, 'error' => 'Username atau password tidak sesuai.'];
    } catch (Throwable $e) {
        log_security_event('LOGIN_SYSTEM_ERROR', 'HIGH', 'A10:2025', 'Kesalahan internal pada proses autentikasi.', true, $username);
        return ['ok' => false, 'error' => 'Terjadi gangguan pada layanan autentikasi. Silakan coba lagi.'];
    }
}
