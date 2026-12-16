<?php
/**
 * Lab Administration & Configuration (Admin & Dosen Only)
 * Separated from vulnerable student lab endpoints: enforces strict RBAC + Admin CSRF.
 */
require_once __DIR__ . '/../config/app.php';
require_role(['admin', 'dosen'], true);

$db = get_db();
$user = current_user();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_admin_csrf()) {
        set_flash('danger', 'Token CSRF administrasi lab tidak valid.');
        redirect('security-lab/settings.php');
    }

    $action = (string)($_POST['action'] ?? 'save_config');

    if ($action === 'reset_comments') {
        $db->exec('DELETE FROM komentar WHERE context_type = "dashboard"');
        log_security_event('LAB_COMMENTS_RESET', 'INFO', 'A05:2025', "Komentar uji XSS dashboard dibersihkan oleh {$user['username']}.", false, $user['username'], true);
        set_flash('success', 'Data komentar papan diskusi (uji Stored XSS) berhasil dibersihkan.');
        redirect('security-lab/settings.php');
    }

    $maxAttempts = max(3, min(20, (int)($_POST['rate_limit_max_attempts'] ?? 5)));
    $windowMin   = max(1, min(60, (int)($_POST['rate_limit_window_minutes'] ?? 15)));
    $maxSks      = max(12, min(30, (int)($_POST['max_sks_limit'] ?? 24)));

    $updates = [
        'security_mode'             => 'vulnerable',
        'rate_limit_max_attempts'   => (string)$maxAttempts,
        'rate_limit_window_minutes' => (string)$windowMin,
        'max_sks_limit'             => (string)$maxSks,
    ];

    $stmt = $db->prepare(
        'INSERT INTO lab_settings (setting_key, setting_value, updated_by)
         VALUES (?, ?, ?)
         ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value), updated_by = VALUES(updated_by)'
    );
    foreach ($updates as $k => $v) {
        $stmt->execute([$k, $v, $user['id']]);
    }

    log_security_event(
        'LAB_CONFIG_UPDATED',
        'INFO',
        'A02:2025',
        "Parameter konfigurasi laboratorium diperbarui oleh {$user['username']}.",
        false,
        $user['username'],
        true
    );

    set_flash('success', 'Konfigurasi parameter laboratorium berhasil disimpan.');
    redirect('security-lab/settings.php');
}

$rateMax = get_lab_setting('rate_limit_max_attempts', '5');
$rateWin = get_lab_setting('rate_limit_window_minutes', '15');
$maxSks  = get_lab_setting('max_sks_limit', '24');

$pageTitle = 'Konfigurasi Laboratorium (Admin & Dosen)';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="va-card p-4 mb-4">
            <div class="va-section-header"><i class="bi bi-gear"></i> Parameter Referensi Praktikum</div>
            <p class="small text-muted mb-3">
                Halaman ini terpisah dari endpoint rentan praktikum dan dilindungi oleh verifikasi peran <strong>Admin/Dosen</strong> serta <strong>CSRF Token</strong> ketat. Seluruh modul pengujian mahasiswa berjalan dalam kondisi <strong>Vulnerable Lab Aktif</strong> tanpa mode simulasi statis.
            </p>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="save_config">
                <div class="row g-3 mb-4">
                    <div class="col-md-4">
                        <label class="form-label small fw-semibold">Ref. Batas Login Gagal</label>
                        <input type="number" name="rate_limit_max_attempts" min="3" max="20" class="form-control form-control-sm" value="<?= e($rateMax) ?>">
                    </div>
                    <div class="col-md-4">
                        <label class="form-label small fw-semibold">Ref. Lockout (Menit)</label>
                        <input type="number" name="rate_limit_window_minutes" min="1" max="60" class="form-control form-control-sm" value="<?= e($rateWin) ?>">
                    </div>
                    <div class="col-md-4">
                        <label class="form-label small fw-semibold">Batas Standar SKS</label>
                        <input type="number" name="max_sks_limit" min="12" max="30" class="form-control form-control-sm" value="<?= e($maxSks) ?>">
                    </div>
                </div>
                <button type="submit" class="btn btn-primary btn-sm">
                    <i class="bi bi-save me-1"></i> Simpan Konfigurasi
                </button>
            </form>
        </div>

        <div class="va-card p-4">
            <div class="va-section-header"><i class="bi bi-arrow-counterclockwise"></i> Pemeliharaan Data Praktikum</div>
            <p class="small text-muted mb-3">
                Bersihkan payload Stored XSS yang tersimpan di papan komentar dashboard setelah sesi praktikum selesai.
            </p>
            <form method="POST" onsubmit="return confirm('Hapus seluruh komentar uji pada papan dashboard?')">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="reset_comments">
                <button type="submit" class="btn btn-outline-danger btn-sm">
                    <i class="bi bi-trash me-1"></i> Bersihkan Komentar Uji XSS
                </button>
            </form>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="va-card p-4">
            <div class="va-section-header"><i class="bi bi-shield-lock text-success"></i> Batas Keamanan Lingkungan Lab</div>
            <ul class="small text-secondary mb-0 ps-3" style="line-height: 1.7;">
                <li class="mb-2">Akses dibatasi khusus <code>127.0.0.1</code> dan <code>::1</code> (localhost only) pada <code>config/app.php</code>.</li>
                <li class="mb-2">Pengelolaan konfigurasi lab dipisahkan dari skenario rentan dengan RBAC dan CSRF token ketat.</li>
                <li class="mb-2">Modul Command Injection berjalan pada sandbox terisolasi non-destruktif tanpa shell OS bebas atau backdoor.</li>
                <li class="mb-2">Modul Path Traversal dikungkung pada direktori <code>uploads/sample-public/</code> agar tidak mengakses berkas sistem host.</li>
                <li>File unggahan berekstensi skrip eksekusi dinetralisir secara otomatis di <code>UPLOAD_DIR</code>.</li>
            </ul>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
