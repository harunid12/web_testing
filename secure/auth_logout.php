<?php
/**
 * Secure Mode Logout Handler (A07:2025 & A09:2025)
 * Fully clears session data, invalidates session cookie, and destroys server session.
 */
function handle_secure_logout(): void
{
    $user = current_user();
    if ($user) {
        log_security_event('LOGOUT', 'INFO', 'A07:2025', 'Pengguna keluar dari sesi secara aman.', false, $user['username']);
    }

    $_SESSION = [];

    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            $params['secure'],
            $params['httponly']
        );
    }

    session_destroy();
}
