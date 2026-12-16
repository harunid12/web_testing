<?php
/**
 * Shared Utility, Auth, RBAC, CSRF, Logging, and OWASP Catalog Helpers
 */

function e(?string $value): string
{
    return htmlspecialchars((string)$value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

/**
 * Mode-aware output helper for A05 XSS comparison.
 * In Vulnerable Mode returns raw content; in Secure Mode applies HTML encoding.
 */
function render_user_content(?string $value): string
{
    if (is_secure_mode()) {
        return e($value);
    }
    return (string)$value;
}

function redirect(string $path): void
{
    header('Location: ' . url($path));
    exit;
}

function set_flash(string $type, string $message): void
{
    $_SESSION['flash'] = ['type' => $type, 'message' => $message];
}

function get_flash(): ?array
{
    if (!isset($_SESSION['flash'])) {
        return null;
    }
    $flash = $_SESSION['flash'];
    unset($_SESSION['flash']);
    return $flash;
}

function current_user(): ?array
{
    if (empty($_SESSION['user_id'])) {
        return null;
    }
    return [
        'id'        => (int)$_SESSION['user_id'],
        'username'  => $_SESSION['username'] ?? '',
        'full_name' => $_SESSION['full_name'] ?? '',
        'role'      => $_SESSION['role'] ?? 'mahasiswa',
        'email'     => $_SESSION['email'] ?? '',
    ];
}

function is_logged_in(): bool
{
    return !empty($_SESSION['user_id']);
}

function require_login(): void
{
    if (!is_logged_in()) {
        set_flash('warning', 'Silakan masuk terlebih dahulu untuk mengakses halaman ini.');
        redirect('auth/login.php');
    }
}

/**
 * Mode-aware RBAC check (A01:2025 Broken Access Control).
 * In Secure Mode, strictly enforces role on the server and logs unauthorized attempts.
 * In Vulnerable Mode, when $enforceInVulnerable is false, allows direct URL access
 * to demonstrate Broken Access Control when menus are merely hidden.
 */
function require_role(array $allowedRoles, bool $enforceInVulnerable = false): void
{
    require_login();
    $user = current_user();
    $hasAccess = in_array($user['role'], $allowedRoles, true);

    if (!$hasAccess) {
        if (is_secure_mode() || $enforceInVulnerable) {
            log_security_event(
                'UNAUTHORIZED_ACCESS',
                'HIGH',
                'A01:2025',
                'Percobaan akses halaman terlarang oleh role ' . $user['role'] . ' ke ' . ($_SERVER['REQUEST_URI'] ?? ''),
                true
            );
            http_response_code(403);
            set_flash('danger', 'Akses ditolak (403). Anda tidak memiliki hak akses untuk halaman atau tindakan tersebut.');
            redirect('index.php');
        }
        // In Vulnerable Mode, server skips role check (A01 demonstration)
    }
}

/**
 * CSRF Token Helpers (active in Secure Mode)
 */
function csrf_token(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function csrf_field(): string
{
    return '<input type="hidden" name="csrf_token" value="' . e(csrf_token()) . '">';
}

function verify_csrf(): bool
{
    if (is_vulnerable_mode()) {
        return true;
    }
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $token)) {
        log_security_event('CSRF_VALIDATION_FAILED', 'HIGH', 'A01:2025', 'Token CSRF tidak valid atau hilang.', true);
        return false;
    }
    return true;
}

/**
 * Strict CSRF verification for Lab Administration & Configuration endpoints
 * (separated from vulnerable student lab scenarios).
 */
function verify_admin_csrf(): bool
{
    $token = $_POST['csrf_token'] ?? '';
    if (!is_string($token) || empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $token)) {
        log_security_event('ADMIN_CSRF_FAILED', 'HIGH', 'A01:2025', 'Token CSRF administrasi lab tidak valid.', true, null, true);
        return false;
    }
    return true;
}

/**
 * Mode-aware Security Logging (A09:2025 Security Logging & Alerting Failures).
 * In Vulnerable Mode, logging is skipped unless $force is true.
 * Never logs passwords, tokens, or secrets.
 */
function log_security_event(
    string $eventType,
    string $severity = 'INFO',
    ?string $owaspCode = null,
    string $details = '',
    bool $isAlert = false,
    ?string $overrideUsername = null,
    bool $force = false
): void {
    if (is_vulnerable_mode() && !$force) {
        return;
    }

    try {
        $user = current_user();
        $stmt = get_db()->prepare(
            'INSERT INTO security_logs (user_id, username, event_type, severity, owasp_code, ip_address, user_agent, endpoint, details, is_alert)
             VALUES (:user_id, :username, :event_type, :severity, :owasp_code, :ip, :ua, :endpoint, :details, :is_alert)'
        );
        $stmt->execute([
            ':user_id'    => $user['id'] ?? null,
            ':username'   => $overrideUsername ?? ($user['username'] ?? 'guest'),
            ':event_type' => $eventType,
            ':severity'   => $severity,
            ':owasp_code' => $owaspCode,
            ':ip'         => $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1',
            ':ua'         => substr($_SERVER['HTTP_USER_AGENT'] ?? 'CLI', 0, 250),
            ':endpoint'   => substr($_SERVER['REQUEST_URI'] ?? '', 0, 250),
            ':details'    => $details,
            ':is_alert'   => $isAlert ? 1 : 0,
        ]);
    } catch (Throwable $e) {
        // Silently ignore logging failures to avoid breaking user flow
    }
}

/**
 * Compute letter grade from numeric score (0-100)
 */
function calculate_grade(float $score): string
{
    if ($score >= 85) return 'A';
    if ($score >= 80) return 'A-';
    if ($score >= 75) return 'B+';
    if ($score >= 70) return 'B';
    if ($score >= 65) return 'B-';
    if ($score >= 60) return 'C+';
    if ($score >= 55) return 'C';
    if ($score >= 45) return 'D';
    return 'E';
}

/**
 * Get logged-in student's mahasiswa row (if role == mahasiswa)
 */
function get_current_mahasiswa(): ?array
{
    $user = current_user();
    if (!$user) return null;
    $stmt = get_db()->prepare('SELECT * FROM mahasiswa WHERE user_id = ? LIMIT 1');
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();
    return $row ?: null;
}

/**
 * Get logged-in lecturer's dosen row (if role == dosen)
 */
function get_current_dosen(): ?array
{
    $user = current_user();
    if (!$user) return null;
    $stmt = get_db()->prepare('SELECT * FROM dosen WHERE user_id = ? LIMIT 1');
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();
    return $row ?: null;
}

/**
 * Strong password validator used in Secure Mode (A07)
 */
function validate_strong_password(string $password): array
{
    $errors = [];
    if (strlen($password) < 8) {
        $errors[] = 'Password minimal 8 karakter.';
    }
    if (!preg_match('/[A-Z]/', $password)) {
        $errors[] = 'Password harus mengandung minimal 1 huruf besar.';
    }
    if (!preg_match('/[a-z]/', $password)) {
        $errors[] = 'Password harus mengandung minimal 1 huruf kecil.';
    }
    if (!preg_match('/[0-9]/', $password)) {
        $errors[] = 'Password harus mengandung minimal 1 angka.';
    }
    if (!preg_match('/[^A-Za-z0-9]/', $password)) {
        $errors[] = 'Password harus mengandung minimal 1 karakter simbol.';
    }
    return $errors;
}

/**
 * OWASP Top 10:2025 Catalog for Security Lab
 */
function get_owasp_catalog(): array
{
    return [
        [
            'code' => 'A01:2025',
            'name' => 'Broken Access Control',
            'short_desc' => 'Kegagalan penegakan batasan hak akses pada sisi server sehingga pengguna dapat mengakses data atau fungsi di luar otoritasnya.',
            'status' => 'Terimplementasi',
            'related_features' => 'Detail Mahasiswa, Halaman Admin, Penghapusan Data, Data Nilai',
            'test_url' => 'mahasiswa/detail.php?id=1',
            'lab_module' => 'Access Control & Ownership',
        ],
        [
            'code' => 'A02:2025',
            'name' => 'Security Misconfiguration',
            'short_desc' => 'Konfigurasi keamanan aplikasi atau server yang tidak aman seperti debug aktif, header keamanan kosong, atau informasi konfigurasi terbuka.',
            'status' => 'Terimplementasi',
            'related_features' => 'Lab Config Info, Directory Listing Sample, HTTP Security Headers',
            'test_url' => 'security-lab/misconfig-demo.php',
            'lab_module' => 'Configuration & Hardening',
        ],
        [
            'code' => 'A03:2025',
            'name' => 'Software Supply Chain Failures',
            'short_desc' => 'Risiko penggunaan komponen pihak ketiga tanpa inventaris versi, tanpa verifikasi integritas checksum, atau dari sumber yang tidak terverifikasi.',
            'status' => 'Terimplementasi',
            'related_features' => 'Manifest Komponen, Verifikasi Checksum SHA-256, Simulasi Modifikasi Komponen',
            'test_url' => 'security-lab/supply-chain.php',
            'lab_module' => 'Component Integrity & Manifest',
        ],
        [
            'code' => 'A04:2025',
            'name' => 'Cryptographic Failures',
            'short_desc' => 'Kegagalan melindungi data sensitif menggunakan mekanisme kriptografi yang tepat, seperti penyimpanan kata sandi tanpa hashing kuat.',
            'status' => 'Terimplementasi',
            'related_features' => 'Penyimpanan Password, Halaman Demonstrasi Data Sensitif, Ubah Password',
            'test_url' => 'security-lab/crypto-demo.php',
            'lab_module' => 'Password Hashing & Data Protection',
        ],
        [
            'code' => 'A05:2025',
            'name' => 'Injection',
            'short_desc' => 'Masukan pengguna yang tidak divalidasi atau dipisahkan dari perintah/query dapat memengaruhi eksekusi database, tampilan HTML, atau parser lokal.',
            'status' => 'Terimplementasi',
            'related_features' => 'Login, Pencarian Mahasiswa, Pencarian Nilai, Komentar/Profil, Simulator Diagnostik',
            'test_url' => 'security-lab/network-sim.php',
            'lab_module' => 'SQLi, XSS & Command Parser Sim',
        ],
        [
            'code' => 'A06:2025',
            'name' => 'Insecure Design',
            'short_desc' => 'Kelemahan arsitektur dan alur bisnis seperti tidak adanya pembatasan permintaan, validasi batas SKS, atau penguncian nilai final.',
            'status' => 'Terimplementasi',
            'related_features' => 'Pendaftaran KRS, Manajemen Nilai Dosen, Rate Limiting Login',
            'test_url' => 'mahasiswa/krs.php',
            'lab_module' => 'Business Logic & Rate Limiting',
        ],
        [
            'code' => 'A07:2025',
            'name' => 'Authentication Failures',
            'short_desc' => 'Kelemahan pada proses autentikasi dan manajemen sesi seperti tidak adanya regenerasi Session ID, lockout login, atau kebijakan password lemah.',
            'status' => 'Terimplementasi',
            'related_features' => 'Login, Logout, Manajemen Session, Ubah Password',
            'test_url' => 'profile.php',
            'lab_module' => 'Session & Credential Security',
        ],
        [
            'code' => 'A08:2025',
            'name' => 'Software or Data Integrity Failures',
            'short_desc' => 'Proses impor data atau unggah dokumen yang tidak memverifikasi keaslian tipe file, integritas checksum, maupun parameter server.',
            'status' => 'Terimplementasi',
            'related_features' => 'Impor CSV Mahasiswa, Upload & Download Dokumen',
            'test_url' => 'mahasiswa/dokumen.php',
            'lab_module' => 'File & Import Integrity',
        ],
        [
            'code' => 'A09:2025',
            'name' => 'Security Logging and Alerting Failures',
            'short_desc' => 'Ketiadaan pencatatan kejadian keamanan penting dan sistem peringatan dini untuk mendeteksi aktivitas mencurigakan.',
            'status' => 'Terimplementasi',
            'related_features' => 'Security Audit Logs, Deteksi Peringatan, Monitoring Aktivitas',
            'test_url' => 'security-lab/security-logs.php',
            'lab_module' => 'Audit Trail & Alerting',
        ],
        [
            'code' => 'A10:2025',
            'name' => 'Mishandling of Exceptional Conditions',
            'short_desc' => 'Penanganan kondisi galat yang membocorkan detail internal sistem, gagal melakukan rollback transaksi, atau gagal dalam kondisi terbuka (fail-open).',
            'status' => 'Terimplementasi',
            'related_features' => 'Simulator Transaksi & Exception Handling, Error Handling Database',
            'test_url' => 'security-lab/exception-demo.php',
            'lab_module' => 'Error Handling & Transactions',
        ],
    ];
}

/**
 * 10-Category Practical Vulnerability Lab Catalog for Student Penetration Testing
 */
function get_lab_modules_catalog(): array
{
    return [
        'sqli' => [
            'slug'        => 'sqli',
            'title'       => 'SQL Injection',
            'owasp'       => 'A05:2025',
            'severity'    => 'CRITICAL',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-database-exclamation',
            'endpoint'    => 'security-lab/lab.php?module=sqli',
            'related_app' => 'admin/mahasiswa.php, auth/login.php',
            'summary'     => 'Penggabungan input pengguna secara langsung ke dalam query SQL tanpa parameterized query memungkinkan manipulasi logika query dan pembacaan data tidak sah.',
        ],
        'xss' => [
            'slug'        => 'xss',
            'title'       => 'Cross-Site Scripting (XSS)',
            'owasp'       => 'A05:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-code-slash',
            'endpoint'    => 'security-lab/lab.php?module=xss',
            'related_app' => 'index.php, profile.php, mahasiswa/detail.php',
            'summary'     => 'Data masukan pengguna ditampilkan kembali ke halaman HTML tanpa output encoding (Reflected & Stored XSS), sehingga skrip sisi klien dapat dieksekusi di browser.',
        ],
        'bac' => [
            'slug'        => 'bac',
            'title'       => 'Broken Access Control',
            'owasp'       => 'A01:2025',
            'severity'    => 'CRITICAL',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-unlock',
            'endpoint'    => 'security-lab/lab.php?module=bac',
            'related_app' => 'mahasiswa/detail.php, mahasiswa/nilai.php, admin/mahasiswa_delete.php',
            'summary'     => 'Ketiadaan verifikasi kepemilikan objek (IDOR) dan validasi peran di sisi server memungkinkan pengguna mengakses data mahasiswa lain atau fungsi administratif.',
        ],
        'upload' => [
            'slug'        => 'upload',
            'title'       => 'File Upload Vulnerability',
            'owasp'       => 'A08:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-cloud-arrow-up',
            'endpoint'    => 'security-lab/lab.php?module=upload',
            'related_app' => 'mahasiswa/dokumen.php, vulnerable/upload_handler.php',
            'summary'     => 'Unggahan berkas mempercayai MIME type dari browser tanpa inspeksi konten (finfo), tanpa whitelist ekstensi ketat, dan tanpa verifikasi checksum integritas.',
        ],
        'php_shell_upload' => [
            'slug'        => 'php_shell_upload',
            'title'       => 'PHP Shell & File Upload',
            'owasp'       => 'A08/A05',
            'severity'    => 'CRITICAL',
            'status'      => 'Vulnerable (Isolated)',
            'icon'        => 'bi-file-earmark-code',
            'endpoint'    => 'security-lab/php-shell-upload.php',
            'related_app' => 'vulnerable/lab_shell_upload_handler.php',
            'summary'     => 'Pengujian Unrestricted File Upload (ekstensi, MIME, ukuran, nama file) beserta demonstrasi konsep PHP Web Shell & mitigasi eksekusi PHP di direktori upload.',
        ],
        'traversal' => [
            'slug'        => 'traversal',
            'title'       => 'Path Traversal',
            'owasp'       => 'A01:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-folder-symlink',
            'endpoint'    => 'security-lab/lab.php?module=traversal',
            'related_app' => 'uploads/sample-public/ (Sandbox Lab)',
            'summary'     => 'Parameter nama berkas digabungkan langsung ke path pembacaan file tanpa sanitasi karakter direktori (../), memungkinkan navigasi ke berkas internal di luar folder publik.',
        ],
        'cmdi' => [
            'slug'        => 'cmdi',
            'title'       => 'Command Injection & PHP OS Functions',
            'owasp'       => 'A05:2025',
            'severity'    => 'CRITICAL',
            'status'      => 'Vulnerable (Isolated)',
            'icon'        => 'bi-terminal',
            'endpoint'    => 'security-lab/network-sim.php',
            'related_app' => 'security-lab/network-sim.php',
            'summary'     => 'Analisis risiko fungsi PHP (exec, shell_exec, system, passthru) ketika input mengandung pemisah perintah (;, &&, |) dalam lingkungan pengujian terisolasi.',
        ],
        'misconfig' => [
            'slug'        => 'misconfig',
            'title'       => 'Security Misconfiguration',
            'owasp'       => 'A02:2025',
            'severity'    => 'MEDIUM',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-sliders',
            'endpoint'    => 'security-lab/misconfig-demo.php',
            'related_app' => 'security-lab/misconfig-demo.php, config/lab-config-sample.ini',
            'summary'     => 'Mode debug aktif (display_errors=1), HTTP security headers tidak diterapkan, directory listing terbuka, dan berkas konfigurasi sampel dapat diakses.',
        ],
        'auth' => [
            'slug'        => 'auth',
            'title'       => 'Authentication Weakness',
            'owasp'       => 'A07:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-key',
            'endpoint'    => 'security-lab/lab.php?module=auth',
            'related_app' => 'auth/login.php, profile.php, vulnerable/auth_login.php',
            'summary'     => 'Autentikasi tanpa rate limiting/account lockout, kebijakan password lemah, username enumeration, dan verifikasi kredensial plaintext.',
        ],
        'session' => [
            'slug'        => 'session',
            'title'       => 'Session Management Weakness',
            'owasp'       => 'A07:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-cookie',
            'endpoint'    => 'security-lab/lab.php?module=session',
            'related_app' => 'config/app.php, auth/logout.php, vulnerable/auth_login.php',
            'summary'     => 'Cookie sesi tanpa atribut HttpOnly, Secure, dan SameSite, tidak melakukan regenerasi Session ID saat login, dan sesi tidak dihancurkan sempurna.',
        ],
        'exposure' => [
            'slug'        => 'exposure',
            'title'       => 'Sensitive Information Exposure',
            'owasp'       => 'A04:2025',
            'severity'    => 'HIGH',
            'status'      => 'Vulnerable',
            'icon'        => 'bi-eye-slash',
            'endpoint'    => 'security-lab/crypto-demo.php',
            'related_app' => 'security-lab/crypto-demo.php, security-lab/exception-demo.php',
            'summary'     => 'Kebocoran data sensitif melalui penyimpanan password plaintext, stack trace/SQL error verbose, dan eksposur daftar akun tanpa pembatasan otorisasi.',
        ],
    ];
}
