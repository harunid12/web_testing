<?php
/**
 * Student Grades / Transcript Page
 * A01:2025 Broken Access Control:
 *  - Vulnerable Mode: allows changing ?mahasiswa_id= to view another student's grades.
 *  - Secure Mode: strictly enforces logged-in student's own mahasiswa_id.
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$user = current_user();
$ownMhs = get_current_mahasiswa();
$ownId = $ownMhs ? (int)$ownMhs['id'] : 0;

$requestedId = isset($_GET['mahasiswa_id']) ? (int)$_GET['mahasiswa_id'] : $ownId;

if (is_secure_mode() && $user['role'] === 'mahasiswa') {
    if ($requestedId !== $ownId) {
        log_security_event(
            'IDOR_NILAI_BLOCKED',
            'HIGH',
            'A01:2025',
            "Mahasiswa '{$user['username']}' mencoba melihat nilai mahasiswa_id={$requestedId}.",
            true
        );
        http_response_code(403);
        set_flash('danger', 'Akses ditolak (403). Anda hanya dapat melihat transkrip nilai milik Anda sendiri.');
        redirect('mahasiswa/nilai.php');
    }
    $targetId = $ownId;
} else {
    $targetId = $requestedId > 0 ? $requestedId : 1;
}

$mhsStmt = $db->prepare('SELECT * FROM mahasiswa WHERE id = ?');
$mhsStmt->execute([$targetId]);
$targetMhs = $mhsStmt->fetch();

$nilaiStmt = $db->prepare(
    'SELECT n.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen
     FROM nilai n
     JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
     LEFT JOIN dosen d ON d.id = n.dosen_id
     WHERE n.mahasiswa_id = ?
     ORDER BY mk.kode_mk ASC'
);
$nilaiStmt->execute([$targetId]);
$rows = $nilaiStmt->fetchAll();

$pageTitle = 'Transkrip & Nilai Mahasiswa';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center mb-3">
        <div>
            <h6 class="fw-bold mb-1"><i class="bi bi-clipboard-data me-2 text-primary"></i>Kartu Hasil Studi</h6>
            <?php if ($targetMhs): ?>
                <small class="text-muted"><?= e($targetMhs['nim']) ?> &mdash; <?= e($targetMhs['nama']) ?> (<?= e($targetMhs['program_studi']) ?>)</small>
            <?php endif; ?>
        </div>
        <span class="badge bg-primary">Total Mata Kuliah Dinilai: <?= count($rows) ?></span>
    </div>

    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>Kode MK</th>
                    <th>Mata Kuliah</th>
                    <th class="text-center">SKS</th>
                    <th class="text-center">Tugas</th>
                    <th class="text-center">UTS</th>
                    <th class="text-center">UAS</th>
                    <th class="text-center">Nilai Akhir</th>
                    <th class="text-center">Grade</th>
                    <th>Catatan Dosen</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($rows as $r): ?>
                <tr>
                    <td class="fw-semibold"><?= e($r['kode_mk']) ?></td>
                    <td>
                        <div><?= e($r['nama_mk']) ?></div>
                        <small class="text-muted"><?= e($r['nama_dosen'] ?: '-') ?></small>
                    </td>
                    <td class="text-center"><?= (int)$r['sks'] ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_tugas'], 1) ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_uts'], 1) ?></td>
                    <td class="text-center"><?= number_format((float)$r['nilai_uas'], 1) ?></td>
                    <td class="text-center fw-bold"><?= number_format((float)$r['nilai_akhir'], 2) ?></td>
                    <td class="text-center"><span class="badge bg-primary"><?= e($r['grade']) ?></span></td>
                    <td class="small text-muted"><?= e($r['catatan']) ?></td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($rows)): ?>
                    <tr><td colspan="9" class="text-center text-muted py-4">Belum ada nilai yang tercatat.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
