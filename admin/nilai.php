<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/search_nilai.php';
require_once APP_ROOT . '/secure/search_nilai.php';

require_role(['admin']);

$db = get_db();

// Allow admin to unlock finalized grade
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['toggle_final_id'])) {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('admin/nilai.php');
    }
    $nid = (int)$_POST['toggle_final_id'];
    $newStatus = (int)($_POST['new_status'] ?? 0) === 1 ? 1 : 0;
    $db->prepare('UPDATE nilai SET status_final = ? WHERE id = ?')->execute([$newStatus, $nid]);
    log_security_event('GRADE_LOCK_CHANGED', 'INFO', 'A06:2025', "Administrator mengubah status finalisasi nilai ID {$nid} menjadi {$newStatus}.");
    set_flash('success', 'Status penguncian nilai berhasil diperbarui.');
    redirect('admin/nilai.php');
}

$q = trim((string)($_GET['q'] ?? ''));
$res = is_secure_mode() ? secure_search_nilai($q, null) : vulnerable_search_nilai($q, null);
$rows = $res['rows'];
$searchError = $res['error'];

$pageTitle = 'Seluruh Data Nilai Akademik';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-3">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-award me-2 text-primary"></i>Rekapitulasi Nilai Seluruh Mahasiswa</h6>
        <form method="GET" class="d-flex gap-2">
            <input type="text" name="q" class="form-control form-control-sm" placeholder="Cari mahasiswa, MK, grade..." value="<?= e($q) ?>">
            <button type="submit" class="btn btn-outline-primary btn-sm"><i class="bi bi-search"></i></button>
            <?php if ($q !== ''): ?><a href="<?= e(url('admin/nilai.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a><?php endif; ?>
        </form>
    </div>

    <?php if ($q !== ''): ?>
        <div class="alert alert-light border py-2 small mb-3">Hasil pencarian: <strong><?= render_user_content($q) ?></strong></div>
    <?php endif; ?>
    <?php if ($searchError): ?>
        <div class="alert alert-danger py-2 small"><?= e($searchError) ?></div>
    <?php endif; ?>

    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead>
                <tr>
                    <th>Mahasiswa</th>
                    <th>Mata Kuliah</th>
                    <th>Dosen</th>
                    <th class="text-center">Tugas</th>
                    <th class="text-center">UTS</th>
                    <th class="text-center">UAS</th>
                    <th class="text-center">Akhir</th>
                    <th class="text-center">Grade</th>
                    <th class="text-center">Status</th>
                    <th class="text-end">Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($rows as $r): ?>
                <tr>
                    <td>
                        <div class="fw-semibold small"><?= e($r['nama_mhs']) ?></div>
                        <small class="text-muted"><?= e($r['nim']) ?></small>
                    </td>
                    <td class="small"><?= e($r['kode_mk']) ?> &mdash; <?= e($r['nama_mk']) ?></td>
                    <td class="small"><?= e($r['nama_dosen'] ?: '-') ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_tugas'], 1) ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_uts'], 1) ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_uas'], 1) ?></td>
                    <td class="text-center fw-bold"><?= number_format((float)$r['nilai_akhir'], 2) ?></td>
                    <td class="text-center"><span class="badge bg-primary"><?= e($r['grade']) ?></span></td>
                    <td class="text-center">
                        <?php if ((int)$r['status_final'] === 1): ?>
                            <span class="badge bg-success">Final</span>
                        <?php else: ?>
                            <span class="badge bg-warning text-dark">Draft</span>
                        <?php endif; ?>
                    </td>
                    <td class="text-end">
                        <form method="POST" class="d-inline">
                            <?= csrf_field() ?>
                            <input type="hidden" name="toggle_final_id" value="<?= (int)$r['id'] ?>">
                            <input type="hidden" name="new_status" value="<?= (int)$r['status_final'] === 1 ? 0 : 1 ?>">
                            <button type="submit" class="btn btn-outline-secondary btn-sm">
                                <?= (int)$r['status_final'] === 1 ? 'Buka Kunci' : 'Finalisasi' ?>
                            </button>
                        </form>
                    </td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($rows)): ?>
                    <tr><td colspan="10" class="text-center text-muted py-4">Tidak ada data nilai ditemukan.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
