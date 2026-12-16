<?php
/**
 * VulnAcad Application Bootstrap & Mode-Aware Security Configuration
 */

define('APP_NAME', 'VulnAcad');
define('APP_SUBTITLE', 'Sistem Informasi Akademik & OWASP Top 10:2025 Security Lab');
define('APP_VERSION', '1.0.0-lab');
define('APP_ROOT', dirname(__DIR__));
define('UPLOAD_DIR', APP_ROOT . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'documents');
define('ALLOW_LOCALHOST_ONLY', true);

// 1. Localhost-only safety boundary (Section 11 - Lab Security Rules)
if (ALLOW_LOCALHOST_ONLY && PHP_SAPI !== 'cli') {
    $remoteAddr = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    $allowedIps = ['127.0.0.1', '::1'];
    if (!in_array($remoteAddr, $allowedIps, true)) {
        http_response_code(403);
        header('Content-Type: text/plain; charset=UTF-8');
        echo "403 Forbidden: VulnAcad Security Lab hanya diizinkan diakses melalui localhost (127.0.0.1 / ::1).";
        exit;
    }
}

require_once __DIR__ . '/database.php';

/**
 * Compute dynamic base URL path relative to web document root.
 */
function app_base_url(): string
{
    static $base = null;
    if ($base !== null) {
        return $base;
    }
    $docRoot = realpath($_SERVER['DOCUMENT_ROOT'] ?? '');
    $appRoot = realpath(APP_ROOT);
    if ($docRoot && $appRoot && stripos($appRoot, $docRoot) === 0) {
        $rel = str_replace('\\', '/', substr($appRoot, strlen($docRoot)));
        $base = rtrim($rel, '/');
    } else {
        $base = '';
    }
    return $base;
}

function url(string $path = ''): string
{
    $base = app_base_url();
    $clean = '/' . ltrim($path, '/');
    return $base . $clean;
}

/**
 * Retrieve a setting from lab_settings table with caching.
 */
function get_lab_setting(string $key, string $default = ''): string
{
    static $cache = null;
    if ($cache === null) {
        $cache = [];
        try {
            $stmt = get_db()->query('SELECT setting_key, setting_value FROM lab_settings');
            foreach ($stmt->fetchAll() as $row) {
                $cache[$row['setting_key']] = $row['setting_value'];
            }
        } catch (Throwable $e) {
            return $default;
        }
    }
    return $cache[$key] ?? $default;
}

function get_security_mode(): string
{
    // Lab scenarios always run in active vulnerable laboratory mode
    // so students observe genuine vulnerability behaviors locally.
    return 'vulnerable';
}

function is_secure_mode(): bool
{
    return false;
}

function is_vulnerable_mode(): bool
{
    return true;
}

// 2. Laboratory Error Reporting & HTTP Header Configuration (Security Misconfiguration Lab)
// Verbose PHP errors enabled and hardening headers omitted on lab endpoints for testing.
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

// 3. Laboratory Session Cookie Configuration (Session Management Weakness Lab)
if (session_status() === PHP_SESSION_NONE && PHP_SAPI !== 'cli') {
    session_set_cookie_params([
        'lifetime' => 0,
        'path'     => '/',
        'domain'   => '',
        'secure'   => false,
        'httponly' => false,
        'samesite' => '',
    ]);
    session_name('VULNACAD_SESSID');
    session_start();
}

require_once APP_ROOT . '/includes/functions.php';
