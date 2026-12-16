<?php
require_once __DIR__ . '/../config/app.php';
require_role(['admin']);

$db = get_db();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('admin/dosen.php');
    }

    $action = $_POST['action'] ?? 'save';
    if ($action === 'delete') {
        $delId = (int)($_POST['id'] ?? 0);
        if ($delId > 0) {
            $db->prepare('DELETE FROM dosen WHERE id = ?')->execute([$delId]);
            log_security_event('DOSEN_DELETED', 'WARNING', 'A09:2025', "Data dosen ID {$delId} dihapus.", true);
            set_flash('success', 'Data dosen berhasil dihapus.');
        }
        redirect('admin/dosen.php');
    }

    $id     = (int)($_POST['id'] ?? 0);
    $nidn   = trim((string)($_POST['nidn'] ?? ''));
    $nama   = trim((string)($_POST['nama'] ?? ''));
    $email  = trim((string)($_POST['email'] ?? ''));
    $dept   = trim((string)($_POST['departemen'] ?? ''));
    $telp   = trim((string)($_POST['no_telp'] ?? ''));
    $alamat = trim((string)($_POST['alamat'] ?? ''));

    if ($nidn === '' || $nama === '' || $email === '') {
        set_flash('danger', 'NIDN, Nama, dan Email wajib diisi.');
        redirect('admin/dosen.php');
    }

    try {
        if ($id > 0) {
            $stmt = $db->prepare('UPDATE dosen SET nidn = ?, nama = ?, email = ?, departemen = ?, no_telp = ?, alamat = ? WHERE id = ?');
            $stmt->execute([$nidn, $nama, $email, $dept, $telp, $alamat, $id]);
            log_security_event('DOSEN_UPDATED', 'INFO', 'A09:2025', "Data dosen ID {$id} diperbarui.");
            set_flash('success', 'Data dosen berhasil diperbarui.');
        } else {
            $stmt = $db->prepare('INSERT INTO dosen (nidn, nama, email, departemen, no_telp, alamat) VALUES (?, ?, ?, ?, ?, ?)');
            $stmt->execute([$nidn, $nama, $email, $dept, $telp, $alamat]);
            log_security_event('DOSEN_CREATED', 'INFO', 'A09:2025', "Dosen baru ditambahkan ({$nidn}).");
            set_flash('success', 'Dosen baru berhasil ditambahkan.');
        }
    } catch (PDOException $e) {
        set_flash('danger', is_secure_mode() ? 'Gagal menyimpan data dosen (periksa duplikasi NIDN).' : 'DB Error: ' . $e->getMessage());
    }
    redirect('admin/dosen.php');
}

$editRow = null;
if (isset($_GET['edit'])) {
    $st = $db->prepare('SELECT * FROM dosen WHERE id = ?');
    $st->execute([(int)$_GET['edit']]);
    $editRow = $st->fetch() ?: null;
}

$dosenList = $db->query('SELECT * FROM dosen ORDER BY id DESC')->fetchAll();

$pageTitle = 'Manajemen Dosen';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-4">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3"><i class="bi bi-person-plus-fill me-2 text-primary"></i><?= $editRow ? 'Edit Dosen' : 'Tambah Dosen' ?></h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="save">
                <input type="hidden" name="id" value="<?= (int)($editRow['id'] ?? 0) ?>">
                <div class="mb-2">
                    <label class="form-label small fw-semibold">NIDN</label>
                    <input type="text" name="nidn" class="form-control form-control-sm" value="<?= e($editRow['nidn'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Nama Lengkap &amp; Gelar</label>
                    <input type="text" name="nama" class="form-control form-control-sm" value="<?= e($editRow['nama'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Email</label>
                    <input type="email" name="email" class="form-control form-control-sm" value="<?= e($editRow['email'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Departemen</label>
                    <input type="text" name="departemen" class="form-control form-control-sm" value="<?= e($editRow['departemen'] ?? 'Teknik Informatika') ?>">
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">No. Telepon</label>
                    <input type="text" name="no_telp" class="form-control form-control-sm" value="<?= e($editRow['no_telp'] ?? '') ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Alamat</label>
                    <textarea name="alamat" class="form-control form-control-sm" rows="2"><?= e($editRow['alamat'] ?? '') ?></textarea>
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary btn-sm flex-fill"><i class="bi bi-save me-1"></i> Simpan</button>
                    <?php if ($editRow): ?><a href="<?= e(url('admin/dosen.php')) ?>" class="btn btn-outline-secondary btn-sm">Batal</a><?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3"><i class="bi bi-person-workspace me-2 text-primary"></i>Daftar Dosen (<?= count($dosenList) ?>)</h6>
            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>NIDN</th>
                            <th>Nama</th>
                            <th>Departemen</th>
                            <th>Telepon</th>
                            <th class="text-end">Aksi</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($dosenList as $d): ?>
                        <tr>
                            <td class="fw-semibold"><?= e($d['nidn']) ?></td>
                            <td>
                                <div><?= e($d['nama']) ?></div>
                                <small class="text-muted"><?= e($d['email']) ?></small>
                            </td>
                            <td><?= e($d['departemen']) ?></td>
                            <td><?= e($d['no_telp']) ?></td>
                            <td class="text-end">
                                <a href="<?= e(url('admin/dosen.php?edit=' . (int)$d['id'])) ?>" class="btn btn-outline-primary btn-sm"><i class="bi bi-pencil"></i></a>
                                <form method="POST" class="d-inline" onsubmit="return confirm('Hapus data dosen ini?')">
                                    <?= csrf_field() ?>
                                    <input type="hidden" name="action" value="delete">
                                    <input type="hidden" name="id" value="<?= (int)$d['id'] ?>">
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
