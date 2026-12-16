<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/import_handler.php';
require_once APP_ROOT . '/secure/import_handler.php';

require_role(['admin']);

$db = get_db();
$user = current_user();

// Provide sample CSV download with known SHA-256
if (isset($_GET['download_sample'])) {
    $csvContent = "nim,nama,email,program_studi,no_telp,alamat\n"
        . "2025010011,Fajar Nugroho,fajar.nugroho@student.vulnacad.local,Teknik Informatika,0813-4000-0011,Jl. Cempaka No. 5\n"
        . "2025010012,Gita Permata,gita.permata@student.vulnacad.local,Sistem Informasi,0813-4000-0012,Jl. Flamboyan No. 9\n";
    header('Content-Type: text/csv; charset=UTF-8');
    header('Content-Disposition: attachment; filename="sample_mahasiswa_vulnacad.csv"');
    echo $csvContent;
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['csv_file'])) {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('admin/import_mahasiswa.php');
    }

    $res = is_secure_mode()
        ? secure_import_mahasiswa($_FILES['csv_file'], $_POST, $user['id'])
        : vulnerable_import_mahasiswa($_FILES['csv_file'], $_POST, $user['id']);

    set_flash($res['ok'] ? 'success' : 'danger', $res['message']);
    redirect('admin/import_mahasiswa.php');
}

$sampleCsv = "nim,nama,email,program_studi,no_telp,alamat\n"
    . "2025010011,Fajar Nugroho,fajar.nugroho@student.vulnacad.local,Teknik Informatika,0813-4000-0011,Jl. Cempaka No. 5\n"
    . "2025010012,Gita Permata,gita.permata@student.vulnacad.local,Sistem Informasi,0813-4000-0012,Jl. Flamboyan No. 9\n";
$sampleSha256 = hash('sha256', $sampleCsv);

$history = $db->query(
    'SELECT h.*, u.username
     FROM import_history h
     JOIN users u ON u.id = h.uploaded_by
     ORDER BY h.created_at DESC LIMIT 15'
)->fetchAll();

$pageTitle = 'Impor Data Mahasiswa (CSV)';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-5">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-file-earmark-arrow-up me-2 text-primary"></i>Unggah File CSV Mahasiswa</h6>
            <form method="POST" enctype="multipart/form-data">
                <?= csrf_field() ?>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">File CSV</label>
                    <input type="file" name="csv_file" class="form-control form-control-sm" accept=".csv,text/csv" required>
                    <div class="form-text">Format kolom: <code>nim,nama,email,program_studi,no_telp,alamat</code></div>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">SHA-256 Checksum File <?= is_secure_mode() ? '(Wajib)' : '(Opsional)' ?></label>
                    <input type="text" name="expected_checksum" class="form-control form-control-sm font-monospace"
                           placeholder="64 karakter hex SHA-256">
                </div>
                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-upload me-1"></i> Proses Impor Data
                </button>
            </form>

            <hr class="my-3">
            <div class="small">
                <div class="fw-semibold mb-1">Template CSV Contoh:</div>
                <a href="<?= e(url('admin/import_mahasiswa.php?download_sample=1')) ?>" class="btn btn-outline-secondary btn-sm mb-2">
                    <i class="bi bi-download me-1"></i> Unduh sample_mahasiswa_vulnacad.csv
                </a>
                <div class="text-muted">SHA-256 Template:</div>
                <code class="d-block text-break bg-light p-2 rounded border mt-1"><?= e($sampleSha256) ?></code>
            </div>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-clock-history me-2 text-primary"></i>Riwayat Impor Data</h6>
            <div class="table-responsive">
                <table class="table table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Waktu</th>
                            <th>File</th>
                            <th class="text-center">Checksum</th>
                            <th class="text-center">Baris</th>
                            <th>Status</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($history as $h): ?>
                        <tr>
                            <td class="small"><?= e($h['created_at']) ?></td>
                            <td>
                                <div class="fw-semibold small"><?= e($h['file_name']) ?></div>
                                <small class="text-muted"><?= e($h['notes']) ?></small>
                            </td>
                            <td class="text-center">
                                <?php if ((int)$h['checksum_valid'] === 1): ?>
                                    <span class="badge bg-success">Valid</span>
                                <?php else: ?>
                                    <span class="badge bg-danger">Tidak Terverifikasi</span>
                                <?php endif; ?>
                            </td>
                            <td class="text-center small"><?= (int)$h['imported_rows'] ?>/<?= (int)$h['total_rows'] ?></td>
                            <td>
                                <span class="badge <?= $h['status'] === 'success' ? 'bg-primary' : 'bg-danger' ?>">
                                    <?= e($h['status']) ?>
                                </span>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php if (empty($history)): ?>
                            <tr><td colspan="5" class="text-center text-muted py-4">Belum ada riwayat impor.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
