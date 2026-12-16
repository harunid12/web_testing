<?php
/**
 * Modul Praktikum: PHP Shell & File Upload Vulnerability
 * Mencakup:
 *  A. Vulnerable File Upload (Ekstensi, MIME, Ukuran, Nama File, Penyimpanan)
 *  B. PHP Web Shell Demonstration (Info Server PHP, Daftar File Lab, Perintah Terisolasi Terbatas)
 *  C. Demonstrasi Dampak 6 Tahapan
 *  D. Analisis & Mitigasi Lengkap + Konfigurasi Server (.htaccess / Nginx / PHP)
 */
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/lab_shell_upload_handler.php';
require_login();

$uploadResult = null;
$selectedMode = (string)($_POST['validation_mode'] ?? 'no_validation');
$inspectedFile = null;
$inspectedContent = null;
$demoOutput = null;
$demoAction = (string)($_POST['demo_action'] ?? '');
$demoCmd = (string)($_POST['demo_cmd'] ?? 'env_info');

// Handle POST Actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $formAction = (string)($_POST['form_action'] ?? '');

    if ($formAction === 'upload_file' && isset($_FILES['lab_file'])) {
        $uploadResult = lab_shell_handle_upload($_FILES['lab_file'], $selectedMode);
    } elseif ($formAction === 'delete_file') {
        $targetName = basename((string)($_POST['file_name'] ?? ''));
        $fullPath = LAB_SHELL_UPLOAD_DIR . DIRECTORY_SEPARATOR . $targetName;
        if ($targetName !== '' && $targetName !== '.htaccess' && is_file($fullPath)) {
            unlink($fullPath);
            set_flash('info', "File uji '{$targetName}' berhasil dihapus dari direktori laboratorium.");
        }
        redirect('security-lab/php-shell-upload.php');
    } elseif ($formAction === 'run_demo') {
        // Strictly isolated demonstration commands (no arbitrary OS shell)
        $allowedDemoActions = [
            'env_info' => 'Baca Informasi Lingkungan Server PHP',
            'list_lab_dir' => 'Daftar File Direktori Laboratorium',
            'whoami' => 'Simulasi Perintah: whoami (Isolated)',
            'hostname' => 'Simulasi Perintah: hostname (Isolated)',
            'php_version' => 'Informasi Versi PHP & Ekstensi',
            'server_time' => 'Waktu & Zona Waktu Server',
            'check_permissions' => 'Cek Izin Direktori Upload Lab',
        ];

        if (!isset($allowedDemoActions[$demoCmd])) {
            $demoOutput = [
                'status' => 'BLOCKED',
                'command' => $demoCmd,
                'output' => 'Perintah ditolak oleh sandbox laboratorium. Hanya perintah demonstrasi terbatas yang diizinkan.',
            ];
        } else {
            lab_shell_ensure_dir();
            if ($demoCmd === 'env_info') {
                $demoOutput = [
                    'status' => 'OK (PHP Server Info)',
                    'command' => 'env_info',
                    'output' => json_encode([
                        'php_version'         => PHP_VERSION,
                        'php_sapi'            => PHP_SAPI,
                        'os_family'           => PHP_OS_FAMILY,
                        'server_software'     => $_SERVER['SERVER_SOFTWARE'] ?? 'Local PHP Server',
                        'upload_max_filesize' => ini_get('upload_max_filesize'),
                        'post_max_size'       => ini_get('post_max_size'),
                        'disable_functions'   => ini_get('disable_functions') ?: '(kosong — fungsi OS tidak dibatasi php.ini)',
                        'lab_upload_dir'      => 'uploads/lab-shell-uploads/',
                    ], JSON_PRETTY_PRINT),
                ];
            } elseif ($demoCmd === 'list_lab_dir') {
                $labFiles = lab_shell_list_files();
                $sampleDir = APP_ROOT . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'sample-public';
                $sampleList = is_dir($sampleDir) ? array_values(array_diff(scandir($sampleDir), ['.', '..'])) : [];
                $demoOutput = [
                    'status' => 'OK (Directory Enumeration)',
                    'command' => 'list_lab_dir',
                    'output' => json_encode([
                        'uploads/lab-shell-uploads/' => array_column($labFiles, 'name'),
                        'uploads/sample-public/'     => $sampleList,
                    ], JSON_PRETTY_PRINT),
                ];
            } elseif ($demoCmd === 'whoami') {
                $demoOutput = [
                    'status' => 'OK (Isolated Sandbox)',
                    'command' => 'whoami',
                    'output' => "lab-sandbox\\www-data-demo (isolated laboratory identity)\nCatatan: Pada server tanpa proteksi, fungsi shell_exec('whoami') akan mengembalikan akun sistem operasi yang menjalankan Apache/XAMPP.",
                ];
            } elseif ($demoCmd === 'hostname') {
                $demoOutput = [
                    'status' => 'OK (Isolated Sandbox)',
                    'command' => 'hostname',
                    'output' => "vulnacad-local-lab.sandbox\nCatatan: Penyerang biasanya menggunakan hostname & info jaringan untuk pengintaian (reconnaissance) internal.",
                ];
            } elseif ($demoCmd === 'php_version') {
                $demoOutput = [
                    'status' => 'OK (PHP Runtime)',
                    'command' => 'php_version',
                    'output' => 'PHP ' . PHP_VERSION . ' (' . PHP_SAPI . ') | Zend ' . zend_version() . "\nFileinfo Extension: " . (extension_loaded('fileinfo') ? 'ENABLED' : 'DISABLED'),
                ];
            } elseif ($demoCmd === 'server_time') {
                $demoOutput = [
                    'status' => 'OK (Server Clock)',
                    'command' => 'server_time',
                    'output' => date('Y-m-d H:i:s T') . ' (Timezone: ' . date_default_timezone_get() . ')',
                ];
            } elseif ($demoCmd === 'check_permissions') {
                $perms = substr(sprintf('%o', fileperms(LAB_SHELL_UPLOAD_DIR)), -4);
                $hasHtaccess = is_file(LAB_SHELL_UPLOAD_DIR . DIRECTORY_SEPARATOR . '.htaccess');
                $demoOutput = [
                    'status' => 'OK (Storage Audit)',
                    'command' => 'check_permissions',
                    'output' => json_encode([
                        'directory'       => 'uploads/lab-shell-uploads/',
                        'writable_by_php' => is_writable(LAB_SHELL_UPLOAD_DIR),
                        'octal_perms'     => $perms,
                        'htaccess_guard'  => $hasHtaccess ? 'ACTIVE (eksekusi PHP diblokir demi keamanan lab)' : 'MISSING',
                    ], JSON_PRETTY_PRINT),
                ];
            }
        }
    }
}

// Inspect raw uploaded file safely (read-only text view)
if (isset($_GET['inspect'])) {
    $reqInspect = basename((string)$_GET['inspect']);
    $inspectPath = LAB_SHELL_UPLOAD_DIR . DIRECTORY_SEPARATOR . $reqInspect;
    if ($reqInspect !== '' && $reqInspect !== '.htaccess' && is_file($inspectPath)) {
        $inspectedFile = $reqInspect;
        $inspectedContent = (string)file_get_contents($inspectPath, false, null, 0, 16384);
    }
}

$uploadedFiles = lab_shell_list_files();

// Educational Code Samples (Syntax Highlighted)
$normalPhpSample = <<<'PHP'
<?php
// Contoh File PHP Biasa (Aplikasi Web Normal)
// Hanya memproses data aplikasi dan menghasilkan tampilan HTML.
$nama = htmlspecialchars($_GET['nama'] ?? 'Mahasiswa', ENT_QUOTES, 'UTF-8');
echo "<h1>Selamat Datang, {$nama}</h1>";
echo "<p>Waktu server: " . date('d M Y H:i:s') . "</p>";
PHP;

$webshellConceptSample = <<<'PHP'
<?php
// KONSEP PHP WEB SHELL (CONTOH EDUKATIF - JANGAN DIGUNAKAN DI PRODUKSI)
// Berbeda dengan PHP biasa, web shell memanfaatkan fungsi interaksi OS
// untuk menerima input dari request HTTP dan mengeksekusinya di server:
//
//   exec($cmd, $out);       -> mengembalikan baris terakhir, seluruh baris di $out
//   shell_exec($cmd);       -> mengembalikan seluruh output sebagai string
//   system($cmd);           -> langsung mencetak output ke respons HTTP
//   passthru($cmd);         -> meneruskan output biner mentah ke browser
//
// Pola berisiko tinggi (RCE jika berhasil diunggah ke folder eksekusi PHP):
//   if (isset($_GET['cmd'])) {
//       echo '<pre>' . htmlspecialchars(shell_exec($_GET['cmd'])) . '</pre>';
//   }
//
// Pada laboratorium VulnAcad, eksekusi bebas diblokir; gunakan konsol
// demonstrasi terisolasi di bawah untuk mengamati dampaknya secara aman.
PHP;

$htaccessMitigation = <<<'APACHE'
# 1. Apache / XAMPP (.htaccess di dalam direktori uploads/)
Options -Indexes -ExecCGI

<IfModule mod_php.c>
    php_flag engine off
</IfModule>

# Tolak akses atau eksekusi seluruh skrip server-side
<FilesMatch "\.(php|phtml|php3|php4|php5|php7|phar|cgi|pl|py|sh)$">
    Require all denied
</FilesMatch>
APACHE;

$nginxMitigation = <<<'NGINX'
# 2. Nginx Configuration (Nonaktifkan eksekusi PHP di folder uploads)
location ^~ /uploads/ {
    location ~* \.(php|phtml|php3|php4|php5|phar)$ {
        deny all;
        return 403;
    }
    autoindex off;
}
NGINX;

$phpMitigation = <<<'PHP'
// 3. PHP Secure Upload Validation & php.ini Hardening
$allowed = ['application/pdf' => 'pdf', 'image/png' => 'png', 'image/jpeg' => 'jpg'];
$maxBytes = 2 * 1024 * 1024; // Maksimal 2 MB

if ($file['size'] > $maxBytes) {
    throw new RuntimeException('Ukuran file melebihi batas 2 MB.');
}

$finfo = new finfo(FILEINFO_MIME_TYPE);
$realMime = $finfo->file($file['tmp_name']);
if (!isset($allowed[$realMime])) {
    throw new RuntimeException('MIME type asli tidak diizinkan.');
}

// Acak nama file & simpan di luar webroot (atau folder non-executable)
$safeName = bin2hex(random_bytes(16)) . '.' . $allowed[$realMime];
move_uploaded_file($file['tmp_name'], '/var/app_storage/uploads/' . $safeName);

// Pada php.ini (produksi):
// disable_functions = exec,shell_exec,system,passthru,proc_open,popen
PHP;

$pageTitle = 'PHP Shell & File Upload Vulnerability';
include APP_ROOT . '/includes/header.php';
?>

<!-- Compact Header -->
<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
    <div class="d-flex align-items-center gap-2 flex-wrap">
        <h5 class="fw-bold text-dark mb-0">PHP Shell &amp; File Upload</h5>
        <span class="va-badge va-badge-critical">CRITICAL</span>
        <span class="small text-muted"><code>uploads/lab-shell-uploads/</code></span>
    </div>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="btn btn-outline-primary btn-sm">
        <i class="bi bi-arrow-left me-1"></i> Daftar Lab
    </a>
</div>

<!-- ====================================================================== -->
<!-- BAGIAN A: VULNERABLE FILE UPLOAD                                       -->
<!-- ====================================================================== -->
<div class="row g-4 mb-4">
    <div class="col-lg-5">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-cloud-arrow-up"></i> A. Pengujian Vulnerable File Upload</div>
            <p class="small text-secondary mb-3">
                Uji bagaimana kelemahan validasi <strong>ekstensi</strong>, <strong>MIME type</strong>, <strong>ukuran file</strong>, <strong>nama file</strong>, dan <strong>penyimpanan</strong> memungkinkan berkas berbahaya (seperti <code>.php</code>, <code>.phtml</code>, atau <code>shell.php.jpg</code>) lolos ke server.
            </p>

            <form method="POST" enctype="multipart/form-data">
                <input type="hidden" name="form_action" value="upload_file">
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Skenario Kelemahan Validasi</label>
                    <select name="validation_mode" class="form-select form-select-sm">
                        <option value="no_validation" <?= $selectedMode === 'no_validation' ? 'selected' : '' ?>>1. Tanpa Validasi (Unrestricted File Upload)</option>
                        <option value="mime_only" <?= $selectedMode === 'mime_only' ? 'selected' : '' ?>>2. Hanya Percaya MIME Klien ($_FILES['type'])</option>
                        <option value="blacklist_weak" <?= $selectedMode === 'blacklist_weak' ? 'selected' : '' ?>>3. Blacklist Lemah (Hanya blokir .php exact)</option>
                    </select>
                </div>

                <div class="mb-3">
                    <label class="form-label small fw-semibold">Pilih Berkas Uji</label>
                    <input type="file" name="lab_file" class="form-control form-control-sm" required>
                    <div class="form-text">
                        Coba unggah file <code>.php</code>, <code>.phtml</code>, <code>demo.php.jpg</code>, atau ubah header <code>Content-Type</code> via Burp Suite.
                    </div>
                </div>

                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-upload me-1"></i> Unggah &amp; Audit Validasi
                </button>
            </form>

            <div class="alert alert-danger small mt-3 mb-0">
                <strong>Risiko Upload File PHP Tanpa Pembatasan:</strong> Jika server mengizinkan berkas <code>.php</code> disimpan di dalam direktori publik yang mengeksekusi skrip PHP, penyerang cukup mengakses URL file tersebut untuk mencapai <strong>Remote Code Execution (RCE)</strong> penuh pada server.
            </div>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-clipboard2-pulse"></i> Hasil Audit Validasi &amp; Respons Upload</div>
            <?php if ($uploadResult !== null): ?>
                <div class="alert alert-<?= $uploadResult['ok'] ? 'warning' : 'danger' ?> py-2 small mb-3">
                    <i class="bi <?= $uploadResult['ok'] ? 'bi-exclamation-triangle-fill' : 'bi-x-circle-fill' ?> me-1"></i>
                    <?= e($uploadResult['message']) ?>
                </div>
                <?php if (!empty($uploadResult['audit'])): ?>
                <div class="va-output-panel">
                    <div class="va-output-header">
                        <span>UPLOAD VALIDATION AUDIT REPORT</span>
                        <span><?= e($uploadResult['audit']['risk_assessment'] ?? 'FILTERED') ?></span>
                    </div>
                    <div class="va-output-body">
                        <pre><code class="language-json"><?= e(json_encode($uploadResult['audit'], JSON_PRETTY_PRINT)) ?></code></pre>
                    </div>
                </div>
                <?php endif; ?>
            <?php else: ?>
                <p class="small text-muted mb-3">Unggah sebuah file pada form di samping untuk melihat laporan audit lengkap mengenai:</p>
                <div class="row g-2 small text-secondary">
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> Ekstensi &amp; Double Extension</div>
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> MIME Klien vs MIME Asli (<code>finfo</code>)</div>
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> Pemeriksaan Ukuran File</div>
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> Nama File &amp; Lokasi Penyimpanan</div>
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> Deteksi Tag <code>&lt;?php</code></div>
                    <div class="col-sm-6"><i class="bi bi-check2-circle text-info me-1"></i> Deteksi Fungsi OS (<code>exec</code>, dll.)</div>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

<!-- Daftar File yang Berhasil Diunggah -->
<div class="va-card p-4 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div class="va-section-header mb-0"><i class="bi bi-folder2-open"></i> Daftar File Terunggah di <code>uploads/lab-shell-uploads/</code></div>
        <span class="va-badge va-badge-medium"><?= count($uploadedFiles) ?> File</span>
    </div>

    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead>
                <tr>
                    <th>Nama File &amp; Path Penyimpanan</th>
                    <th>Ekstensi</th>
                    <th>MIME Asli (finfo)</th>
                    <th>Ukuran</th>
                    <th>Analisis Konten</th>
                    <th class="text-end">Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($uploadedFiles as $uf): ?>
                <tr>
                    <td>
                        <div class="fw-semibold small text-dark font-monospace"><?= e($uf['name']) ?></div>
                        <small class="text-muted"><?= e($uf['relative_path']) ?> &bull; <?= e($uf['modified']) ?></small>
                    </td>
                    <td><code>.<?= e($uf['extension']) ?></code></td>
                    <td><code class="small"><?= e($uf['mime']) ?></code></td>
                    <td class="small font-monospace"><?= number_format($uf['size']) ?> B</td>
                    <td>
                        <?php if ($uf['is_php_ext'] || $uf['has_php_code']): ?>
                            <span class="va-badge va-badge-critical">Berisi PHP / Ekstensi Berisiko</span>
                        <?php else: ?>
                            <span class="va-badge va-badge-high">Tersimpan Tanpa Validasi</span>
                        <?php endif; ?>
                    </td>
                    <td class="text-end text-nowrap">
                        <a href="?inspect=<?= urlencode($uf['name']) ?>#inspectPanel" class="btn btn-outline-primary btn-sm" title="Lihat Isi Mentah">
                            <i class="bi bi-eye"></i>
                        </a>
                        <form method="POST" class="d-inline" onsubmit="return confirm('Hapus file uji ini?')">
                            <input type="hidden" name="form_action" value="delete_file">
                            <input type="hidden" name="file_name" value="<?= e($uf['name']) ?>">
                            <button type="submit" class="btn btn-outline-danger btn-sm" title="Hapus"><i class="bi bi-trash"></i></button>
                        </form>
                    </td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($uploadedFiles)): ?>
                    <tr><td colspan="6" class="text-center text-muted py-4">Belum ada file uji yang diunggah pada direktori laboratorium.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>

    <?php if ($inspectedFile !== null): ?>
    <div id="inspectPanel" class="mt-3">
        <div class="va-output-panel">
            <div class="va-output-header">
                <span>RAW FILE INSPECTOR: uploads/lab-shell-uploads/<?= e($inspectedFile) ?></span>
                <span>Read-Only (Not Executed)</span>
            </div>
            <div class="va-output-body">
                <pre><code class="language-php"><?= e($inspectedContent) ?></code></pre>
            </div>
        </div>
    </div>
    <?php endif; ?>
</div>

<!-- ====================================================================== -->
<!-- BAGIAN B: KONSOL DEMONSTRASI PHP TERISOLASI                            -->
<!-- ====================================================================== -->
<div class="va-card p-4 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div class="va-section-header mb-0"><i class="bi bi-terminal"></i> Konsol Demonstrasi PHP Web Shell (Terisolasi)</div>
        <span class="va-badge va-badge-safe">Isolated Sandbox</span>
    </div>

    <form method="POST" class="row g-2 align-items-end mb-3">
        <input type="hidden" name="form_action" value="run_demo">
        <div class="col-md-8">
            <label class="form-label small fw-semibold">Pilih Perintah Demonstrasi Terbatas</label>
            <select name="demo_cmd" class="form-select form-select-sm font-monospace">
                <option value="env_info" <?= $demoCmd === 'env_info' ? 'selected' : '' ?>>env_info — Baca Informasi Lingkungan Server PHP</option>
                <option value="list_lab_dir" <?= $demoCmd === 'list_lab_dir' ? 'selected' : '' ?>>list_lab_dir — Daftar File pada Direktori Laboratorium</option>
                <option value="check_permissions" <?= $demoCmd === 'check_permissions' ? 'selected' : '' ?>>check_permissions — Audit Izin &amp; Proteksi Folder Upload</option>
                <option value="php_version" <?= $demoCmd === 'php_version' ? 'selected' : '' ?>>php_version — Cek Runtime PHP &amp; Ekstensi Fileinfo</option>
                <option value="server_time" <?= $demoCmd === 'server_time' ? 'selected' : '' ?>>server_time — Waktu &amp; Zona Waktu Server</option>
                <option value="whoami" <?= $demoCmd === 'whoami' ? 'selected' : '' ?>>whoami — Demonstrasi Identitas Proses (Isolated)</option>
                <option value="hostname" <?= $demoCmd === 'hostname' ? 'selected' : '' ?>>hostname — Demonstrasi Nama Host (Isolated)</option>
            </select>
        </div>
        <div class="col-md-4">
            <button type="submit" class="btn btn-primary btn-sm w-100">
                <i class="bi bi-play-fill me-1"></i> Jalankan Demonstrasi
            </button>
        </div>
    </form>

    <?php if ($demoOutput !== null): ?>
        <div class="va-output-panel">
            <div class="va-output-header">
                <span>ISOLATED DEMO CMD: <?= e($demoOutput['command']) ?></span>
                <span class="text-info"><?= e($demoOutput['status']) ?></span>
            </div>
            <div class="va-output-body">
                <pre><code class="language-json"><?= e($demoOutput['output']) ?></code></pre>
            </div>
        </div>
    <?php else: ?>
        <p class="small text-muted mb-0">Pilih perintah demonstrasi terbatas untuk membaca info server PHP dan daftar file direktori laboratorium.</p>
    <?php endif; ?>
</div>

<!-- ====================================================================== -->
<!-- MATERI, DAMPAK & MITIGASI (TERLIPAT RAPI)                              -->
<!-- ====================================================================== -->
<div class="d-flex flex-column gap-3">
    <details class="va-details">
        <summary><span><i class="bi bi-code-square text-info me-2"></i>Konsep PHP Web Shell &amp; Perbandingan Kode PHP</span></summary>
        <div class="va-details-body small text-secondary">
            <ul class="ps-3 mb-3" style="line-height: 1.65;">
                <li><strong>Apa itu PHP Web Shell:</strong> Skrip PHP yang diunggah ke server web untuk menerima instruksi via HTTP guna membaca berkas, mengambil informasi sistem, atau menjalankan perintah.</li>
                <li><strong>Cara Web Server Memproses PHP:</strong> Apache/XAMPP (<code>mod_php</code>) meneruskan berkas <code>.php</code> ke interpreter PHP di sisi server sebelum mengirim hasilnya ke browser.</li>
                <li><strong>Fungsi OS Berisiko:</strong> <code>exec()</code>, <code>shell_exec()</code>, <code>system()</code>, dan <code>passthru()</code> berinteraksi langsung dengan shell sistem operasi.</li>
            </ul>
            <div class="row g-3">
                <div class="col-lg-6">
                    <div class="fw-semibold text-dark mb-1">File PHP Biasa:</div>
                    <div class="va-code-block"><pre><code class="language-php"><?= e($normalPhpSample) ?></code></pre></div>
                </div>
                <div class="col-lg-6">
                    <div class="fw-semibold text-dark mb-1">Konsep PHP Web Shell (Edukasi):</div>
                    <div class="va-code-block"><pre><code class="language-php"><?= e($webshellConceptSample) ?></code></pre></div>
                </div>
            </div>
        </div>
    </details>

    <details class="va-details">
        <summary><span><i class="bi bi-diagram-3 text-info me-2"></i>Alur Demonstrasi Dampak (6 Tahapan Pengujian)</span></summary>
        <div class="va-details-body small text-secondary">
            <ol class="mb-0 ps-3" style="line-height: 1.75;">
                <li><strong>Akses Halaman Upload:</strong> Buka form upload dan pilih skenario kelemahan validasi.</li>
                <li><strong>Unggah File Berisiko:</strong> Unggah berkas berekstensi terlarang (<code>.php</code>, <code>.phtml</code>, atau <code>demo.php.jpg</code>) atau manipulasi MIME.</li>
                <li><strong>Observasi Hasil Validasi:</strong> Periksa laporan audit JSON apakah validasi lolos atau gagal beserta perbandingan MIME klien vs <code>finfo</code>.</li>
                <li><strong>Amati Lokasi Penyimpanan:</strong> Lihat lokasi berkas tersimpan di <code>uploads/lab-shell-uploads/&lt;nama_file&gt;</code>.</li>
                <li><strong>Tersimpan vs Dieksekusi:</strong> Bandingkan berkas yang hanya tersimpan (diblokir <code>.htaccess</code>) dengan berkas yang diproses sebagai kode PHP oleh web server.</li>
                <li><strong>Dampak Terisolasi:</strong> Gunakan konsol demonstrasi di atas untuk mengamati kebocoran informasi server dan potensi RCE.</li>
            </ol>
        </div>
    </details>

    <details class="va-details">
        <summary><span><i class="bi bi-shield-check text-success me-2"></i>Analisis Kerentanan &amp; Konfigurasi Mitigasi (.htaccess / Nginx / PHP)</span></summary>
        <div class="va-details-body small text-secondary">
            <div class="row g-2 mb-3">
                <div class="col-md-6"><strong>Unrestricted File Upload:</strong> Ketiadaan batasan tipe, ukuran, dan nama file.</div>
                <div class="col-md-6"><strong>Remote Code Execution:</strong> Eksekusi kode PHP/perintah jarak jauh akibat skrip terunggah.</div>
                <div class="col-md-6"><strong>PHP Web Shell:</strong> Skrip berisiko yang memakai <code>exec/shell_exec/system/passthru</code>.</div>
                <div class="col-md-6"><strong>Server-side File Execution:</strong> Web server menjalankan berkas berdasarkan ekstensi handler.</div>
                <div class="col-md-6"><strong>Directory Permission:</strong> Gunakan izin minimum (<code>0750/0755</code>, file <code>0644</code>), hindari <code>0777</code>.</div>
                <div class="col-md-6"><strong>Upload Directory Config:</strong> Simpan di luar webroot atau matikan PHP engine pada folder upload.</div>
                <div class="col-md-6"><strong>File Extension Validation:</strong> Wajib pakai <em>whitelist</em> ekstensi &amp; acak nama file.</div>
                <div class="col-md-6"><strong>MIME Type Validation:</strong> Verifikasi konten biner asli dengan <code>finfo(FILEINFO_MIME_TYPE)</code>.</div>
            </div>
            <div class="row g-3">
                <div class="col-lg-6">
                    <div class="va-code-block mb-3"><pre><code class="language-bash"><?= e($htaccessMitigation) ?></code></pre></div>
                    <div class="va-code-block"><pre><code class="language-bash"><?= e($nginxMitigation) ?></code></pre></div>
                </div>
                <div class="col-lg-6">
                    <div class="va-code-block h-100"><pre><code class="language-php"><?= e($phpMitigation) ?></code></pre></div>
                </div>
            </div>
        </div>
    </details>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
