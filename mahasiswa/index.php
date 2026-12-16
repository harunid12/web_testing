<?php
require_once __DIR__ . '/../config/app.php';
require_role(['mahasiswa', 'admin']);

$db = get_db();
$mhs = get_current_mahasiswa();
$mhsId = $mhs['id'] ?? 1;

$krsStmt = $db->prepare(
    'SELECT COALESCE(SUM(mk.sks), 0) AS total_sks, COUNT(*) AS total_mk
     FROM krs k JOIN mata_kuliah mk ON mk.id = k.mata_kuliah_id
     WHERE k.mahasiswa_id = ?'
);
$krsStmt->execute([$mhsId]);
$krsStat = $krsStmt->fetch();

$nilaiStmt = $db->prepare('SELECT AVG(nilai_akhir) AS avg_score, COUNT(*) AS cnt FROM nilai WHERE mahasiswa_id = ?');
$nilaiStmt->execute([$mhsId]);
$nilaiStat = $nilaiStmt->fetch();

$dokStmt = $db->prepare('SELECT COUNT(*) FROM dokumen WHERE mahasiswa_id = ?');
$dokStmt->execute([$mhsId]);
$dokCount = (int)$dokStmt->fetchColumn();

$pageTitle = 'Portal Mahasiswa';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-3 mb-4">
    <div class="col-md-3">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Total SKS Diambil</div><div class="va-stat-value"><?= (int)$krsStat['total_sks'] ?></div></div>
            <div class="va-stat-icon bg-primary bg-opacity-10 text-primary"><i class="bi bi-card-checklist"></i></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Mata Kuliah KRS</div><div class="va-stat-value"><?= (int)$krsStat['total_mk'] ?></div></div>
            <div class="va-stat-icon bg-info bg-opacity-10 text-info"><i class="bi bi-journal-text"></i></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Rata-rata Nilai</div><div class="va-stat-value"><?= number_format((float)($nilaiStat['avg_score'] ?? 0), 1) ?></div></div>
            <div class="va-stat-icon bg-success bg-opacity-10 text-success"><i class="bi bi-award"></i></div>
        </div>
    </div>
    <div class="col-md-3">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Dokumen Terunggah</div><div class="va-stat-value"><?= $dokCount ?></div></div>
            <div class="va-stat-icon bg-warning bg-opacity-10 text-warning"><i class="bi bi-file-earmark-check"></i></div>
        </div>
    </div>
</div>

<?php if ($mhs): ?>
<div class="va-card p-4">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-person-vcard me-2 text-primary"></i>Biodata Akademik</h6>
        <div class="d-flex gap-2">
            <a href="<?= e(url('mahasiswa/detail.php?id=' . (int)$mhs['id'])) ?>" class="btn btn-outline-primary btn-sm">Lihat Detail Lengkap</a>
            <a href="<?= e(url('mahasiswa/krs.php')) ?>" class="btn btn-primary btn-sm">Pendaftaran KRS</a>
        </div>
    </div>
    <div class="row g-3 small">
        <div class="col-md-4"><span class="text-muted d-block">NIM</span><strong><?= e($mhs['nim']) ?></strong></div>
        <div class="col-md-4"><span class="text-muted d-block">Nama Lengkap</span><strong><?= e($mhs['nama']) ?></strong></div>
        <div class="col-md-4"><span class="text-muted d-block">Program Studi</span><strong><?= e($mhs['program_studi']) ?></strong></div>
        <div class="col-md-4"><span class="text-muted d-block">Email</span><?= e($mhs['email']) ?></div>
        <div class="col-md-4"><span class="text-muted d-block">Semester</span>Semester <?= (int)$mhs['semester'] ?></div>
        <div class="col-md-4"><span class="text-muted d-block">Status Akademik</span><span class="badge bg-success text-uppercase"><?= e($mhs['status_akademik']) ?></span></div>
    </div>
</div>
<?php endif; ?>

<?php include APP_ROOT . '/includes/footer.php'; ?>
