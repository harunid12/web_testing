<?php
/**
 * VulnAcad Database Configuration (PDO)
 * Default credentials match local XAMPP / Laragon MySQL setup.
 */

define('DB_HOST', getenv('VULNACAD_DB_HOST') ?: '127.0.0.1');
define('DB_PORT', getenv('VULNACAD_DB_PORT') ?: '3306');
define('DB_NAME', getenv('VULNACAD_DB_NAME') ?: 'web_lemah');
define('DB_USER', getenv('VULNACAD_DB_USER') ?: 'root');
define('DB_PASS', getenv('VULNACAD_DB_PASS') !== false ? getenv('VULNACAD_DB_PASS') : '');

/**
 * Returns a shared PDO instance.
 */
function get_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', DB_HOST, DB_PORT, DB_NAME);
    $options = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ];

    try {
        $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        return $pdo;
    } catch (PDOException $e) {
        http_response_code(500);
        echo '<!DOCTYPE html><html lang="id"><head><meta charset="UTF-8"><title>Database Connection Error - VulnAcad</title>';
        echo '<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"></head><body class="bg-light p-5">';
        echo '<div class="container"><div class="card shadow-sm border-danger"><div class="card-body">';
        echo '<h4 class="text-danger mb-3">Koneksi Database VulnAcad Gagal</h4>';
        echo '<p>Pastikan layanan MySQL pada XAMPP/Laragon sedang berjalan dan file <code>database/database.sql</code> sudah diimpor ke database <code>web_lemah</code>.</p>';
        echo '<p class="text-muted small mb-0">Konfigurasi saat ini: Host <code>' . htmlspecialchars(DB_HOST) . '</code>, Database <code>' . htmlspecialchars(DB_NAME) . '</code>, User <code>' . htmlspecialchars(DB_USER) . '</code>.</p>';
        echo '</div></div></div></body></html>';
        exit;
    }
}
