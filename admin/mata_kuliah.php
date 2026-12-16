<?php
require_once __DIR__ . '/../config/app.php';
require_role(['admin']);

$db = get_db();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('admin/mata_kuliah.php');
    }

    $action = $_POST['action'] ?? 'save';
    if ($action === 'delete') {
        $delId = (int)($_POST['id'] ?? 0);
        if ($delId > 0) {
            $db->prepare('DELETE FROM mata_kuliah WHERE id = ?')->execute([$delId]);
            log_security_event('MK_DELETED', 'WARNING', 'A09:2025', "Mata kuliah ID {$delId} dihapus.", true);
            set_flash('success', 'Mata kuliah berhasil dihapus.');
        }
        redirect('admin/mata_kuliah.php');
    }

    $id      = (int)($_POST['id'] ?? 0);
    $kode    = strtoupper(trim((string)($_POST['kode_mk'] ?? '')));
    $nama    = trim((string)($_POST['nama_mk'] ?? ''));
    $sks     = max(1, min(6, (int)($_POST['sks'] ?? 3)));
    $sem     = max(1, min(8, (int)($_POST['semester'] ?? 1)));
    $kuota   = max(5, min(200, (int)($_POST['kuota'] ?? 40)));
    $dosenId = !empty($_POST['dosen_id']) ? (int)$_POST['dosen_id'] : null;
    $desk    = trim((string)($_POST['deskripsi'] ?? ''));

    if ($kode === '' || $nama === '') {
        set_flash('danger', 'Kode dan Nama Mata Kuliah wajib diisi.');
        redirect('admin/mata_kuliah.php');
    }

    try {
        if ($id > 0) {
            $stmt = $db->prepare('UPDATE mata_kuliah SET kode_mk = ?, nama_mk = ?, sks = ?, semester = ?, kuota = ?, dosen_id = ?, deskripsi = ? WHERE id = ?');
            $stmt->execute([$kode, $nama, $sks, $sem, $kuota, $dosenId, $desk, $id]);
            log_security_event('MK_UPDATED', 'INFO', 'A09:2025', "Mata kuliah {$kode} diperbarui.");
            set_flash('success', 'Mata kuliah berhasil diperbarui.');
        } else {
            $stmt = $db->prepare('INSERT INTO mata_kuliah (kode_mk, nama_mk, sks, semester, kuota, dosen_id, deskripsi) VALUES (?, ?, ?, ?, ?, ?, ?)');
            $stmt->execute([$kode, $nama, $sks, $sem, $kuota, $dosenId, $desk]);
            log_security_event('MK_CREATED', 'INFO', 'A09:2025', "Mata kuliah {$kode} ditambahkan.");
            set_flash('success', 'Mata kuliah baru berhasil ditambahkan.');
        }
    } catch (PDOException $e) {
        set_flash('danger', is_secure_mode() ? 'Gagal menyimpan mata kuliah (periksa kode MK duplikat).' : 'DB Error: ' . $e->getMessage());
    }
    redirect('admin/mata_kuliah.php');
}

$editRow = null;
if (isset($_GET['edit'])) {
    $st = $db->prepare('SELECT * FROM mata_kuliah WHERE id = ?');
    $st->execute([(int)$_GET['edit']]);
    $editRow = $st->fetch() ?: null;
}

$dosenList = $db->query('SELECT id, nama FROM dosen ORDER BY nama ASC')->fetchAll();
$mkList = $db->query(
    'SELECT mk.*, d.nama AS nama_dosen
     FROM mata_kuliah mk
     LEFT JOIN dosen d ON d.id = mk.dosen_id
     ORDER BY mk.kode_mk ASC'
)->fetchAll();

$pageTitle = 'Manajemen Mata Kuliah';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-4">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3"><i class="bi bi-journal-plus me-2 text-primary"></i><?= $editRow ? 'Edit Mata Kuliah' : 'Tambah Mata Kuliah' ?></h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="save">
                <input type="hidden" name="id" value="<?= (int)($editRow['id'] ?? 0) ?>">
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Kode Mata Kuliah</label>
                    <input type="text" name="kode_mk" class="form-control form-control-sm" value="<?= e($editRow['kode_mk'] ?? '') ?>" placeholder="Contoh: IF301" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Nama Mata Kuliah</label>
                    <input type="text" name="nama_mk" class="form-control form-control-sm" value="<?= e($editRow['nama_mk'] ?? '') ?>" required>
                </div>
                <div class="row g-2 mb-2">
                    <div class="col-4">
                        <label class="form-label small fw-semibold">SKS</label>
                        <input type="number" name="sks" min="1" max="6" class="form-control form-control-sm" value="<?= (int)($editRow['sks'] ?? 3) ?>">
                    </div>
                    <div class="col-4">
                        <label class="form-label small fw-semibold">Semester</label>
                        <input type="number" name="semester" min="1" max="8" class="form-control form-control-sm" value="<?= (int)($editRow['semester'] ?? 1) ?>">
                    </div>
                    <div class="col-4">
                        <label class="form-label small fw-semibold">Kuota</label>
                        <input type="number" name="kuota" min="5" max="200" class="form-control form-control-sm" value="<?= (int)($editRow['kuota'] ?? 40) ?>">
                    </div>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Dosen Pengampu</label>
                    <select name="dosen_id" class="form-select form-select-sm">
                        <option value="">-- Pilih Dosen --</option>
                        <?php foreach ($dosenList as $d): ?>
                            <option value="<?= (int)$d['id'] ?>" <?= ((int)($editRow['dosen_id'] ?? 0) === (int)$d['id']) ? 'selected' : '' ?>>
                                <?= e($d['nama']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Deskripsi</label>
                    <textarea name="deskripsi" class="form-control form-control-sm" rows="2"><?= e($editRow['deskripsi'] ?? '') ?></textarea>
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary btn-sm flex-fill"><i class="bi bi-save me-1"></i> Simpan</button>
                    <?php if ($editRow): ?><a href="<?= e(url('admin/mata_kuliah.php')) ?>" class="btn btn-outline-secondary btn-sm">Batal</a><?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3"><i class="bi bi-journal-bookmark me-2 text-primary"></i>Daftar Mata Kuliah (<?= count($mkList) ?>)</h6>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Kode</th>
                            <th>Nama Mata Kuliah</th>
                            <th class="text-center">SKS</th>
                            <th>Dosen Pengampu</th>
                            <th class="text-end">Aksi</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($mkList as $mk): ?>
                        <tr>
                            <td class="fw-semibold"><?= e($mk['kode_mk']) ?></td>
                            <td>
                                <div><?= e($mk['nama_mk']) ?></div>
                                <small class="text-muted">Sem. <?= (int)$mk['semester'] ?> &bull; Kuota <?= (int)$mk['kuota'] ?></small>
                            </td>
                            <td class="text-center"><span class="badge bg-primary bg-opacity-10 text-primary"><?= (int)$mk['sks'] ?></span></td>
                            <td class="small"><?= e($mk['nama_dosen'] ?: 'Belum ditentukan') ?></td>
                            <td class="text-end">
                                <a href="<?= e(url('admin/mata_kuliah.php?edit=' . (int)$mk['id'])) ?>" class="btn btn-outline-primary btn-sm"><i class="bi bi-pencil"></i></a>
                                <form method="POST" class="d-inline" onsubmit="return confirm('Hapus mata kuliah ini?')">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="delete">
                                    <input type="hidden" name="id" value="<?= (int)$mk['id'] ?>">
                                    <button type="submit" class="btn btn-outline-danger btn-sm"><i class="bi bi-trash"></i></button>
                                </form>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
