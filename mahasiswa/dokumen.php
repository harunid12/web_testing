<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/upload_handler.php';
require_once APP_ROOT . '/secure/upload_handler.php';

require_login();

$db = get_db();
$user = current_user();
$mhs = get_current_mahasiswa();
$mhsId = $mhs ? (int)$mhs['id'] : 1;

// Handle document download safely inside UPLOAD_DIR
if (isset($_GET['download'])) {
    $docId = (int)$_GET['download'];
    $stmt = $db->prepare('SELECT * FROM dokumen WHERE id = ? LIMIT 1');
    $stmt->execute([$docId]);
    $doc = $stmt->fetch();

    if (!$doc) {
        http_response_code(404);
        set_flash('warning', 'Dokumen tidak ditemukan.');
        redirect('mahasiswa/dokumen.php');
    }

    if (is_secure_mode() && $user['role'] === 'mahasiswa' && (int)$doc['mahasiswa_id'] !== $mhsId) {
        log_security_event('UNAUTHORIZED_DOC_DOWNLOAD', 'HIGH', 'A01:2025', "Mahasiswa mencoba mengunduh dokumen ID {$docId} milik mahasiswa lain.", true);
        http_response_code(403);
        set_flash('danger', 'Akses ditolak (403). Anda hanya dapat mengunduh dokumen milik Anda sendiri.');
        redirect('mahasiswa/dokumen.php');
    }

    // Strict path confinement to UPLOAD_DIR (Lab Safety Rule)
    $safeBase = realpath(UPLOAD_DIR);
    $fullPath = $safeBase ? realpath($safeBase . DIRECTORY_SEPARATOR . basename($doc['stored_name'])) : false;
    if (!$fullPath || strpos($fullPath, $safeBase) !== 0 || !is_file($fullPath)) {
        set_flash('danger', 'Berkas fisik tidak ditemukan di direktori laboratorium.');
        redirect('mahasiswa/dokumen.php');
    }

    // In Secure Mode, verify SHA-256 integrity before serving
    if (is_secure_mode() && !empty($doc['sha256_hash'])) {
        $liveHash = hash_file('sha256', $fullPath);
        if (!hash_equals($doc['sha256_hash'], $liveHash)) {
            log_security_event('DOCUMENT_INTEGRITY_MISMATCH', 'CRITICAL', 'A08:2025', "Checksum dokumen ID {$docId} tidak cocok saat diunduh.", true);
            set_flash('danger', 'Peringatan integritas: Checksum file tidak cocok dengan catatan sistem.');
            redirect('mahasiswa/dokumen.php');
        }
    }

    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $doc['file_name']) . '"');
    header('Content-Length: ' . filesize($fullPath));
    readfile($fullPath);
    exit;
}

// Handle Upload
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['dokumen'])) {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('mahasiswa/dokumen.php');
    }

    $res = is_secure_mode()
        ? secure_upload_document($_FILES['dokumen'], $_POST, $mhsId, $user['id'])
        : vulnerable_upload_document($_FILES['dokumen'], $_POST, $mhsId, $user['id']);

    set_flash($res['ok'] ? 'success' : 'danger', $res['message']);
    redirect('mahasiswa/dokumen.php');
}

if ($user['role'] === 'mahasiswa') {
    $dStmt = $db->prepare('SELECT * FROM dokumen WHERE mahasiswa_id = ? ORDER BY uploaded_at DESC');
    $dStmt->execute([$mhsId]);
    $docs = $dStmt->fetchAll();
} else {
    $docs = $db->query('SELECT d.*, m.nama AS nama_mhs FROM dokumen d JOIN mahasiswa m ON m.id = d.mahasiswa_id ORDER BY d.uploaded_at DESC')->fetchAll();
}

$pageTitle = 'Upload & Manajemen Dokumen';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-4">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-cloud-arrow-up me-2 text-primary"></i>Unggah Dokumen Pendukung</h6>
            <form method="POST" enctype="multipart/form-data">
                <?= csrf_field() ?>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Judul Dokumen</label>
                    <input type="text" name="judul" class="form-control form-control-sm" placeholder="Contoh: Surat Keterangan Aktif" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Kategori</label>
                    <select name="kategori" class="form-select form-select-sm">
                        <option value="Dokumen Akademik">Dokumen Akademik</option>
                        <option value="Bukti Pembayaran">Bukti Pembayaran</option>
                        <option value="Surat Keterangan">Surat Keterangan</option>
                        <option value="Laporan Praktikum">Laporan Praktikum</option>
                    </select>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Pilih Berkas</label>
                    <input type="file" name="dokumen" class="form-control form-control-sm" required>
                    <?php if (is_secure_mode()): ?>
                        <div class="form-text">Hanya PDF, JPG, PNG, TXT (maks. 2 MB). Diverifikasi MIME &amp; SHA-256.</div>
                    <?php endif; ?>
                </div>
                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-upload me-1"></i> Unggah Dokumen
                </button>
            </form>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-folder2-open me-2 text-primary"></i>Daftar Dokumen Tersimpan</h6>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Judul &amp; Nama File</th>
                            <th>Kategori</th>
                            <th>MIME</th>
                            <th class="text-center">Integritas</th>
                            <th class="text-end">Unduh</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($docs as $d): ?>
                        <tr>
                            <td>
                                <div class="fw-semibold small"><?= e($d['judul']) ?></div>
                                <small class="text-muted"><?= e($d['file_name']) ?> (<?= number_format((int)$d['file_size'] / 1024, 1) ?> KB)</small>
                            </td>
                            <td class="small"><?= e($d['kategori']) ?></td>
                            <td><code class="small"><?= e($d['mime_type']) ?></code></td>
                            <td class="text-center">
                                <?php if ((int)$d['is_verified'] === 1): ?>
                                    <span class="badge bg-success" title="<?= e($d['sha256_hash']) ?>">SHA-256 OK</span>
                                <?php else: ?>
                                    <span class="badge bg-secondary">Unverified</span>
                                <?php endif; ?>
                            </td>
                            <td class="text-end">
                                <a href="<?= e(url('mahasiswa/dokumen.php?download=' . (int)$d['id'])) ?>" class="btn btn-outline-primary btn-sm">
                                    <i class="bi bi-download"></i>
                                </a>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php if (empty($docs)): ?>
                            <tr><td colspan="5" class="text-center text-muted py-4">Belum ada dokumen yang diunggah.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
