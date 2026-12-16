<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/krs_handler.php';
require_once APP_ROOT . '/secure/krs_handler.php';

require_role(['mahasiswa', 'admin']);

$db = get_db();
$mhs = get_current_mahasiswa();
$mhsId = $mhs ? (int)$mhs['id'] : 1;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('mahasiswa/krs.php');
    }

    if (($_POST['action'] ?? '') === 'drop') {
        $krsId = (int)($_POST['krs_id'] ?? 0);
        if (is_secure_mode()) {
            $del = $db->prepare('DELETE FROM krs WHERE id = ? AND mahasiswa_id = ?');
            $del->execute([$krsId, $mhsId]);
        } else {
            $del = $db->prepare('DELETE FROM krs WHERE id = ?');
            $del->execute([$krsId]);
        }
        log_security_event('KRS_DROPPED', 'INFO', 'A06:2025', "Mahasiswa membatalkan KRS ID {$krsId}.");
        set_flash('info', 'Mata kuliah dihapus dari KRS.');
        redirect('mahasiswa/krs.php');
    }

    $res = is_secure_mode()
        ? secure_register_krs($_POST, $mhsId)
        : vulnerable_register_krs($_POST, $mhsId);

    set_flash($res['ok'] ? 'success' : 'danger', $res['message']);
    redirect('mahasiswa/krs.php');
}

$courses = $db->query(
    'SELECT mk.*, d.nama AS nama_dosen
     FROM mata_kuliah mk LEFT JOIN dosen d ON d.id = mk.dosen_id
     ORDER BY mk.kode_mk ASC'
)->fetchAll();

$myKrsStmt = $db->prepare(
    'SELECT k.*, mk.kode_mk, mk.nama_mk, mk.sks
     FROM krs k JOIN mata_kuliah mk ON mk.id = k.mata_kuliah_id
     WHERE k.mahasiswa_id = ?
     ORDER BY k.created_at DESC'
);
$myKrsStmt->execute([$mhsId]);
$myKrs = $myKrsStmt->fetchAll();

$totalSks = 0;
foreach ($myKrs as $item) {
    $totalSks += (int)$item['sks'];
}

$pageTitle = 'Pendaftaran Mata Kuliah (KRS)';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-5">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-plus-circle me-2 text-primary"></i>Tambah Mata Kuliah ke KRS</h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="mahasiswa_id" value="<?= $mhsId ?>">
                <input type="hidden" name="status" value="terdaftar">
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Pilih Mata Kuliah</label>
                    <select name="mata_kuliah_id" class="form-select form-select-sm" required>
                        <option value="">-- Pilih Mata Kuliah --</option>
                        <?php foreach ($courses as $c): ?>
                            <option value="<?= (int)$c['id'] ?>">
                                <?= e($c['kode_mk']) ?> &mdash; <?= e($c['nama_mk']) ?> (<?= (int)$c['sks'] ?> SKS)
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-check2-circle me-1"></i> Daftarkan Mata Kuliah
                </button>
            </form>
            <div class="mt-3 p-3 bg-light rounded border small">
                <div>Total SKS Terdaftar: <strong><?= $totalSks ?> SKS</strong></div>
                <div class="text-muted">Batas standar semester: <?= (int)get_lab_setting('max_sks_limit', '24') ?> SKS</div>
            </div>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-card-checklist me-2 text-primary"></i>Kartu Rencana Studi Semester 2025/2026-1</h6>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Kode</th>
                            <th>Mata Kuliah</th>
                            <th class="text-center">SKS</th>
                            <th class="text-center">Status</th>
                            <th class="text-end">Aksi</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($myKrs as $k): ?>
                        <tr>
                            <td class="fw-semibold"><?= e($k['kode_mk']) ?></td>
                            <td><?= e($k['nama_mk']) ?></td>
                            <td class="text-center"><?= (int)$k['sks'] ?></td>
                            <td class="text-center">
                                <span class="badge <?= $k['status'] === 'disetujui' ? 'bg-success' : ($k['status'] === 'ditolak' ? 'bg-danger' : 'bg-warning text-dark') ?>">
                                    <?= e($k['status']) ?>
                                </span>
                            </td>
                            <td class="text-end">
                                <form method="POST" class="d-inline" onsubmit="return confirm('Batalkan mata kuliah ini?')">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="drop">
                                    <input type="hidden" name="krs_id" value="<?= (int)$k['id'] ?>">
                                    <button type="submit" class="btn btn-outline-danger btn-sm"><i class="bi bi-x-lg"></i></button>
                                </form>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php if (empty($myKrs)): ?>
                            <tr><td colspan="5" class="text-center text-muted py-4">Belum ada mata kuliah pada KRS.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
