<?php
require_once __DIR__ . '/../config/app.php';
require_role(['dosen', 'admin']);

$db = get_db();
$dosen = get_current_dosen();
$dosenId = $dosen['id'] ?? 0;

$mkStmt = $db->prepare('SELECT * FROM mata_kuliah WHERE dosen_id = ? ORDER BY kode_mk ASC');
$mkStmt->execute([$dosenId]);
$myCourses = $mkStmt->fetchAll();

$totalMhs = (int)$db->query('SELECT COUNT(*) FROM mahasiswa')->fetchColumn();
$myNilaiCount = 0;
if ($dosenId > 0) {
    $cStmt = $db->prepare('SELECT COUNT(*) FROM nilai WHERE dosen_id = ?');
    $cStmt->execute([$dosenId]);
    $myNilaiCount = (int)$cStmt->fetchColumn();
}

$pageTitle = 'Portal Dosen';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-3 mb-4">
    <div class="col-md-4">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Mata Kuliah Diampu</div><div class="va-stat-value"><?= count($myCourses) ?></div></div>
            <div class="va-stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-journal-bookmark"></i></div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Total Mahasiswa</div><div class="va-stat-value"><?= $totalMhs ?></div></div>
            <div class="va-stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-people"></i></div>
        </div>
    </div>
    <div class="col-md-4">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Nilai Diinput</div><div class="va-stat-value"><?= $myNilaiCount ?></div></div>
            <div class="va-stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-clipboard-check"></i></div>
        </div>
    </div>
</div>

<div class="va-card p-4">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-book-half me-2 text-primary"></i>Mata Kuliah yang Diampu</h6>
        <a href="<?= e(url('dosen/nilai.php')) ?>" class="btn btn-primary btn-sm">
            <i class="bi bi-pencil-square me-1"></i> Kelola Nilai Mahasiswa
        </a>
    </div>
    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>Kode</th>
                    <th>Nama Mata Kuliah</th>
                    <th class="text-center">SKS</th>
                    <th class="text-center">Semester</th>
                    <th class="text-center">Kuota</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($myCourses as $mk): ?>
                <tr>
                    <td class="fw-semibold"><?= e($mk['kode_mk']) ?></td>
                    <td><?= e($mk['nama_mk']) ?></td>
                    <td class="text-center"><?= (int)$mk['sks'] ?></td>
                    <td class="text-center"><?= (int)$mk['semester'] ?></td>
                    <td class="text-center"><?= (int)$mk['kuota'] ?></td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($myCourses)): ?>
                    <tr><td colspan="5" class="text-center text-muted py-4">Belum ada mata kuliah yang ditugaskan.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
