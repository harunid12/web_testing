<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/search_mahasiswa.php';
require_once APP_ROOT . '/secure/search_mahasiswa.php';

require_role(['admin']);

$db = get_db();

// Handle Add / Edit Mahasiswa
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('admin/mahasiswa.php');
    }

    $id     = (int)($_POST['id'] ?? 0);
    $nim    = trim((string)($_POST['nim'] ?? ''));
    $nama   = trim((string)($_POST['nama'] ?? ''));
    $email  = trim((string)($_POST['email'] ?? ''));
    $prodi  = trim((string)($_POST['program_studi'] ?? ''));
    $alamat = trim((string)($_POST['alamat'] ?? ''));
    $telp   = trim((string)($_POST['no_telp'] ?? ''));
    $sem    = max(1, min(14, (int)($_POST['semester'] ?? 1)));

    if ($nim === '' || $nama === '' || $email === '' || $prodi === '') {
        set_flash('danger', 'NIM, Nama, Email, dan Program Studi wajib diisi.');
        redirect('admin/mahasiswa.php');
    }

    try {
        if ($id > 0) {
            $stmt = $db->prepare('UPDATE mahasiswa SET nim = ?, nama = ?, email = ?, program_studi = ?, alamat = ?, no_telp = ?, semester = ? WHERE id = ?');
            $stmt->execute([$nim, $nama, $email, $prodi, $alamat, $telp, $sem, $id]);
            log_security_event('MAHASISWA_UPDATED', 'INFO', 'A09:2025', "Administrator memperbarui data mahasiswa ID {$id} ({$nim}).");
            set_flash('success', 'Data mahasiswa berhasil diperbarui.');
        } else {
            $stmt = $db->prepare('INSERT INTO mahasiswa (nim, nama, email, program_studi, alamat, no_telp, semester) VALUES (?, ?, ?, ?, ?, ?, ?)');
            $stmt->execute([$nim, $nama, $email, $prodi, $alamat, $telp, $sem]);
            log_security_event('MAHASISWA_CREATED', 'INFO', 'A09:2025', "Administrator menambahkan mahasiswa baru ({$nim} - {$nama}).");
            set_flash('success', 'Mahasiswa baru berhasil ditambahkan.');
        }
    } catch (PDOException $e) {
        if (is_secure_mode()) {
            log_security_event('MAHASISWA_SAVE_ERROR', 'WARNING', 'A10:2025', 'Gagal menyimpan data mahasiswa (kemungkinan duplikat NIM).');
            set_flash('danger', 'Gagal menyimpan data mahasiswa. Pastikan NIM belum terdaftar.');
        } else {
            set_flash('danger', 'Database Error: ' . $e->getMessage());
        }
    }
    redirect('admin/mahasiswa.php');
}

$editRow = null;
if (isset($_GET['edit'])) {
    $st = $db->prepare('SELECT * FROM mahasiswa WHERE id = ?');
    $st->execute([(int)$_GET['edit']]);
    $editRow = $st->fetch() ?: null;
}

$q = trim((string)($_GET['q'] ?? ''));
$searchRes = is_secure_mode() ? secure_search_mahasiswa($q) : vulnerable_search_mahasiswa($q);
$rows = $searchRes['rows'];
$searchError = $searchRes['error'];

$pageTitle = 'Manajemen Mahasiswa';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-4">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3">
                <i class="bi bi-person-plus me-2 text-primary"></i>
                <?= $editRow ? 'Edit Data Mahasiswa' : 'Tambah Mahasiswa Baru' ?>
            </h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="id" value="<?= (int)($editRow['id'] ?? 0) ?>">
                <div class="mb-2">
                    <label class="form-label small fw-semibold">NIM</label>
                    <input type="text" name="nim" class="form-control form-control-sm" value="<?= e($editRow['nim'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Nama Lengkap</label>
                    <input type="text" name="nama" class="form-control form-control-sm" value="<?= e($editRow['nama'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Email</label>
                    <input type="email" name="email" class="form-control form-control-sm" value="<?= e($editRow['email'] ?? '') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Program Studi</label>
                    <input type="text" name="program_studi" class="form-control form-control-sm" value="<?= e($editRow['program_studi'] ?? 'Teknik Informatika') ?>" required>
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Nomor Telepon</label>
                    <input type="text" name="no_telp" class="form-control form-control-sm" value="<?= e($editRow['no_telp'] ?? '') ?>">
                </div>
                <div class="mb-2">
                    <label class="form-label small fw-semibold">Semester</label>
                    <input type="number" name="semester" min="1" max="14" class="form-control form-control-sm" value="<?= (int)($editRow['semester'] ?? 1) ?>">
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Alamat</label>
                    <textarea name="alamat" class="form-control form-control-sm" rows="2"><?= e($editRow['alamat'] ?? '') ?></textarea>
                </div>
                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary btn-sm flex-fill">
                        <i class="bi bi-save me-1"></i> <?= $editRow ? 'Perbarui' : 'Simpan' ?>
                    </button>
                    <?php if ($editRow): ?>
                        <a href="<?= e(url('admin/mahasiswa.php')) ?>" class="btn btn-outline-secondary btn-sm">Batal</a>
                    <?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-3">
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                <h6 class="fw-bold mb-0"><i class="bi bi-table me-2 text-primary"></i>Daftar Mahasiswa (<?= count($rows) ?>)</h6>
                <form method="GET" class="d-flex gap-2">
                    <input type="text" name="q" class="form-control form-control-sm" placeholder="Cari NIM, nama, prodi..." value="<?= e($q) ?>">
                    <button type="submit" class="btn btn-outline-primary btn-sm"><i class="bi bi-search"></i></button>
                    <?php if ($q !== ''): ?>
                        <a href="<?= e(url('admin/mahasiswa.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a>
                    <?php endif; ?>
                </form>
            </div>

            <?php if ($q !== ''): ?>
                <div class="alert alert-light border py-2 small mb-3">
                    Menampilkan hasil pencarian untuk: <strong><?= render_user_content($q) ?></strong>
                </div>
            <?php endif; ?>

            <?php if ($searchError): ?>
                <div class="alert alert-danger py-2 small"><?= e($searchError) ?></div>
            <?php endif; ?>

            <div class="table-responsive">
                <table class="table table-hover table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>NIM</th>
                            <th>Nama</th>
                            <th>Program Studi</th>
                            <th>Telepon</th>
                            <th class="text-end">Aksi</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($rows as $m): ?>
                        <tr>
                            <td class="fw-semibold"><?= e($m['nim']) ?></td>
                            <td>
                                <div><?= e($m['nama']) ?></div>
                                <small class="text-muted"><?= e($m['email']) ?></small>
                            </td>
                            <td><?= e($m['program_studi']) ?></td>
                            <td><?= e($m['no_telp']) ?></td>
                            <td class="text-end">
                                <a href="<?= e(url('mahasiswa/detail.php?id=' . (int)$m['id'])) ?>" class="btn btn-outline-info btn-sm" title="Detail"><i class="bi bi-eye"></i></a>
                                <a href="<?= e(url('admin/mahasiswa.php?edit=' . (int)$m['id'])) ?>" class="btn btn-outline-primary btn-sm" title="Edit"><i class="bi bi-pencil"></i></a>
                                <?php if (is_secure_mode()): ?>
                                    <form method="POST" action="<?= e(url('admin/mahasiswa_delete.php')) ?>" class="d-inline" onsubmit="return confirm('Hapus data mahasiswa ini?')">
                                        <?= csrf_field() ?>
                                        <input type="hidden" name="id" value="<?= (int)$m['id'] ?>">
                                        <button type="submit" class="btn btn-outline-danger btn-sm" title="Hapus"><i class="bi bi-trash"></i></button>
                                    </form>
                                <?php else: ?>
                                    <a href="<?= e(url('admin/mahasiswa_delete.php?id=' . (int)$m['id'])) ?>" class="btn btn-outline-danger btn-sm" title="Hapus" onclick="return confirm('Hapus data mahasiswa ini?')"><i class="bi bi-trash"></i></a>
                                <?php endif; ?>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php if (empty($rows)): ?>
                            <tr><td colspan="5" class="text-center text-muted py-4">Tidak ada data mahasiswa ditemukan.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
