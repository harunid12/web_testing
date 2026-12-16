<?php
/**
 * Security Misconfiguration Practical Lab (A02:2025)
 * Always exposes genuine lab misconfiguration behaviors for student observation:
 *  1. Verbose display_errors & omitted HTTP security headers
 *  2. Exposed lab diagnostics info endpoint
 *  3. Directory listing inside uploads/sample-public/
 *  4. Exposed sample config file (config/lab-config-sample.ini)
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$view = (string)($_GET['view'] ?? 'overview');
$sampleDir = realpath(APP_ROOT . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'sample-public');
$sampleConfigPath = realpath(APP_ROOT . DIRECTORY_SEPARATOR . 'config' . DIRECTORY_SEPARATOR . 'lab-config-sample.ini');

$mitigationCode = <<<'PHP'
// MITIGASI: Nonaktifkan display_errors di produksi & tambahkan HTTP Security Headers
ini_set('display_errors', '0');
ini_set('log_errors', '1');
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'");
header_remove('X-Powered-By');
// Pada Apache/.htaccess: Options -Indexes dan blokir akses ke file .ini/.env
PHP;

$pageTitle = 'Security Misconfiguration — Practical Lab';
include APP_ROOT . '/includes/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
    <div class="d-flex align-items-center gap-2 flex-wrap">
        <h5 class="fw-bold text-dark mb-0">Security Misconfiguration</h5>
        <span class="va-badge va-badge-medium">MEDIUM</span>
        <span class="small text-muted"><code>A02:2025</code></span>
    </div>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="btn btn-outline-primary btn-sm">
        <i class="bi bi-arrow-left me-1"></i> Daftar Lab
    </a>
</div>

<!-- Fokus Utama: Skenario & Hasil Respons -->
<div class="row g-4 mb-4">
    <div class="col-lg-4">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-sliders2"></i> Target Uji</div>
            <div class="list-group list-group-flush small">
                <a href="?view=overview" class="list-group-item list-group-item-action <?= $view === 'overview' ? 'active' : '' ?>">
                    1. Status Header &amp; Debug PHP
                </a>
                <a href="?view=lab-info" class="list-group-item list-group-item-action <?= $view === 'lab-info' ? 'active' : '' ?>">
                    2. Endpoint Diagnostik Lingkungan
                </a>
                <a href="?view=directory" class="list-group-item list-group-item-action <?= $view === 'directory' ? 'active' : '' ?>">
                    3. Directory Listing (<code>uploads/sample-public/</code>)
                </a>
                <a href="?view=config-file" class="list-group-item list-group-item-action <?= $view === 'config-file' ? 'active' : '' ?>">
                    4. Berkas Konfigurasi Sampel (<code>.ini</code>)
                </a>
            </div>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-terminal-fill"></i> Hasil Respons</div>

            <?php if ($view === 'overview'): ?>
                <table class="table table-sm align-middle mb-0">
                    <thead>
                        <tr><th>Pengaturan</th><th>Status Aktual</th><th>Keterangan</th></tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td><code>display_errors</code></td>
                            <td><span class="va-badge va-badge-critical"><?= ini_get('display_errors') ? 'ON (Terekspos)' : 'OFF' ?></span></td>
                            <td class="small text-muted">Pesan error PHP ditampilkan langsung ke browser.</td>
                        </tr>
                        <tr>
                            <td>HTTP Security Headers</td>
                            <td><span class="va-badge va-badge-critical">Tidak Diterapkan</span></td>
                            <td class="small text-muted">CSP, X-Frame-Options, dan X-Content-Type-Options tidak dikirim.</td>
                        </tr>
                        <tr>
                            <td>Directory Listing</td>
                            <td><span class="va-badge va-badge-high">Terbuka</span></td>
                            <td class="small text-muted">Isi direktori <code>uploads/sample-public/</code> dapat dienumerasi.</td>
                        </tr>
                        <tr>
                            <td>Berkas Konfigurasi Sampel</td>
                            <td><span class="va-badge va-badge-critical">Terekspos</span></td>
                            <td class="small text-muted"><code>config/lab-config-sample.ini</code> dapat dibaca langsung.</td>
                        </tr>
                    </tbody>
                </table>

            <?php elseif ($view === 'lab-info'): ?>
                <div class="alert alert-danger py-2 small mb-3">Informasi konfigurasi lingkungan server dan cookie sesi terekspos:</div>
                <div class="va-output-panel">
                    <div class="va-output-header"><span>LAB DIAGNOSTICS JSON</span><span>HTTP 200 OK</span></div>
                    <div class="va-output-body">
                        <pre><code class="language-json"><?= e(json_encode([
                            'app_name'        => APP_NAME,
                            'app_version'     => APP_VERSION,
                            'php_version'     => PHP_VERSION,
                            'server_software' => $_SERVER['SERVER_SOFTWARE'] ?? 'PHP Built-in / Local',
                            'display_errors'  => ini_get('display_errors'),
                            'database_name'   => DB_NAME,
                            'database_host'   => DB_HOST,
                            'session_cookie'  => session_get_cookie_params(),
                        ], JSON_PRETTY_PRINT)) ?></code></pre>
                    </div>
                </div>

            <?php elseif ($view === 'directory'): ?>
                <div class="alert alert-warning py-2 small mb-3">Index of <code>/uploads/sample-public/</code> (Directory Listing Terbuka):</div>
                <ul class="list-group small">
                    <?php
                    if ($sampleDir && is_dir($sampleDir)) {
                        foreach (scandir($sampleDir) as $f) {
                            if ($f === '.' || $f === '..') continue;
                            $fp = $sampleDir . DIRECTORY_SEPARATOR . $f;
                            $isDir = is_dir($fp);
                            echo '<li class="list-group-item d-flex justify-content-between align-items-center">';
                            echo '<span><i class="bi ' . ($isDir ? 'bi-folder-fill text-warning' : 'bi-file-earmark-text text-info') . ' me-2"></i>' . e($f) . ($isDir ? '/' : '') . '</span>';
                            echo '<span class="text-muted font-monospace">' . ($isDir ? 'DIR' : filesize($fp) . ' bytes') . '</span>';
                            echo '</li>';
                        }
                    }
                    ?>
                </ul>

            <?php elseif ($view === 'config-file'): ?>
                <div class="alert alert-danger py-2 small mb-3">Berkas <code>config/lab-config-sample.ini</code> berhasil dibaca langsung:</div>
                <div class="va-output-panel">
                    <div class="va-output-header"><span>config/lab-config-sample.ini</span><span>EXPOSED</span></div>
                    <div class="va-output-body">
                        <pre><code class="language-none"><?= e($sampleConfigPath ? file_get_contents($sampleConfigPath) : 'File simulasi tidak ditemukan.') ?></code></pre>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<!-- Penjelasan & Mitigasi Terlipat Rapi -->
<details class="va-details">
    <summary><span><i class="bi bi-shield-check text-success me-2"></i>Penjelasan, Dampak &amp; Rekomendasi Mitigasi</span></summary>
    <div class="va-details-body small text-secondary">
        <p class="mb-3" style="line-height:1.65;">
            Konfigurasi default/debug (<code>display_errors=1</code>, header keamanan kosong, directory listing terbuka, dan berkas <code>.ini</code> terekspos) membocorkan detail lingkungan server serta menghilangkan proteksi browser terhadap Clickjacking dan XSS.
        </p>
        <div class="va-code-block">
            <pre><code class="language-php"><?= e($mitigationCode) ?></code></pre>
        </div>
    </div>
</details>

<?php include APP_ROOT . '/includes/footer.php'; ?>
