<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/search_nilai.php';
require_once APP_ROOT . '/secure/search_nilai.php';
require_once APP_ROOT . '/vulnerable/nilai_handler.php';
require_once APP_ROOT . '/secure/nilai_handler.php';

require_role(['dosen', 'admin']);

$db = get_db();
$user = current_user();
$dosen = get_current_dosen();
$dosenId = $dosen['id'] ?? null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('dosen/nilai.php');
    }

    $res = is_secure_mode()
        ? secure_save_nilai($_POST, $dosenId, $user['role'])
        : vulnerable_save_nilai($_POST, $dosenId);

    set_flash($res['ok'] ? 'success' : 'danger', $res['message']);
    redirect('dosen/nilai.php');
}

$editNilai = null;
if (isset($_GET['edit'])) {
    $st = $db->prepare('SELECT * FROM nilai WHERE id = ?');
    $st->execute([(int)$_GET['edit']]);
    $editNilai = $st->fetch() ?: null;
}

$mhsList = $db->query('SELECT id, nim, nama FROM mahasiswa ORDER BY nama ASC')->fetchAll();
if (is_secure_mode() && $user['role'] === 'dosen' && $dosenId) {
    $mkStmt = $db->prepare('SELECT id, kode_mk, nama_mk FROM mata_kuliah WHERE dosen_id = ? ORDER BY kode_mk ASC');
    $mkStmt->execute([$dosenId]);
    $mkList = $mkStmt->fetchAll();
} else {
    $mkList = $db->query('SELECT id, kode_mk, nama_mk FROM mata_kuliah ORDER BY kode_mk ASC')->fetchAll();
}

$q = trim((string)($_GET['q'] ?? ''));
$filterDosen = ($user['role'] === 'dosen') ? $dosenId : null;
$searchRes = is_secure_mode() ? secure_search_nilai($q, $filterDosen) : vulnerable_search_nilai($q, $filterDosen);
$rows = $searchRes['rows'];
$searchError = $searchRes['error'];

$pageTitle = 'Manajemen Nilai Dosen';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-4">
        <div class="va-card p-3">
            <h6 class="fw-bold mb-3">
                <i class="bi bi-pencil-square me-2 text-primary"></i>
                <?= $editNilai ? 'Edit Nilai Mahasiswa' : 'Input Nilai Baru' ?>
            </h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="nilai_id" value="<?= (int)($editNilai['id'] ?? 0) ?>">

                <div class="mb-2">
                    <label class="form-label small fw-semibold">Mahasiswa</label>
                    <select name="mahasiswa_id" class="form-select form-select-sm" <?= $editNilai ? 'disabled' : 'required' ?>>
                        <option value="">-- Pilih Mahasiswa --</option>
                        <?php foreach ($mhsList as $m): ?>
                            <option value="<?= (int)$m['id'] ?>" <?= ((int)($editNilai['mahasiswa_id'] ?? 0) === (int)$m['id']) ? 'selected' : '' ?>>
                                <?= e($m['nim']) ?> &mdash; <?= e($m['nama']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="mb-2">
                    <label class="form-label small fw-semibold">Mata Kuliah</label>
                    <select name="mata_kuliah_id" class="form-select form-select-sm" <?= $editNilai ? 'disabled' : 'required' ?>>
                        <option value="">-- Pilih Mata Kuliah --</option>
                        <?php foreach ($mkList as $mk): ?>
                            <option value="<?= (int)$mk['id'] ?>" <?= ((int)($editNilai['mata_kuliah_id'] ?? 0) === (int)$mk['id']) ? 'selected' : '' ?>>
                                <?= e($mk['kode_mk']) ?> &mdash; <?= e($mk['nama_mk']) ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="row g-2 mb-2">
                    <div class="col-4">
                        <label class="form-label small fw-semibold">Tugas (30%)</label>
                        <input type="number" step="0.01" name="nilai_tugas" class="form-control form-control-sm" value="<?= e($editNilai['nilai_tugas'] ?? '80') ?>" required>
                    </div>
                    <div class="col-4">
                        <label class="form-label small fw-semibold">UTS (30%)</label>
                        <input type="number" step="0.01" name="nilai_uts" class="form-control form-control-sm" value="<?= e($editNilai['nilai_uts'] ?? '80') ?>" required>
                    </div>
                    <div class="col-4">
                        <label class="form-label small fw-semibold">UAS (40%)</label>
                        <input type="number" step="0.01" name="nilai_uas" class="form-control form-control-sm" value="<?= e($editNilai['nilai_uas'] ?? '80') ?>" required>
                    </div>
                </div>

                <div class="mb-2">
                    <label class="form-label small fw-semibold">Catatan Evaluasi</label>
                    <textarea name="catatan" class="form-control form-control-sm" rows="2"><?= e($editNilai['catatan'] ?? '') ?></textarea>
                </div>

                <div class="form-check mb-3">
                    <input class="form-check-input" type="checkbox" name="status_final" value="1" id="statusFinal" <?= ((int)($editNilai['status_final'] ?? 0) === 1) ? 'checked' : '' ?>>
                    <label class="form-check-label small" for="statusFinal">Finalisasi Nilai (Kunci setelah disimpan)</label>
                </div>

                <div class="d-flex gap-2">
                    <button type="submit" class="btn btn-primary btn-sm flex-fill"><i class="bi bi-save me-1"></i> Simpan Nilai</button>
                    <?php if ($editNilai): ?><a href="<?= e(url('dosen/nilai.php')) ?>" class="btn btn-outline-secondary btn-sm">Batal</a><?php endif; ?>
                </div>
            </form>
        </div>
    </div>

    <div class="col-lg-8">
        <div class="va-card p-3">
            <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
                <h6 class="fw-bold mb-0"><i class="bi bi-list-ul me-2 text-primary"></i>Daftar Nilai (<?= count($rows) ?>)</h6>
                <form method="GET" class="d-flex gap-2">
                    <input type="text" name="q" class="form-control form-control-sm" placeholder="Cari mahasiswa, MK, grade..." value="<?= e($q) ?>">
                    <button type="submit" class="btn btn-outline-primary btn-sm"><i class="bi bi-search"></i></button>
                    <?php if ($q !== ''): ?><a href="<?= e(url('dosen/nilai.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a><?php endif; ?>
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
                                <a href="<?= e(url('dosen/nilai.php?edit=' . (int)$r['id'])) ?>" class="btn btn-outline-primary btn-sm"><i class="bi bi-pencil"></i></a>
                            </td>
                        </tr>
                        <?php endforeach; ?>
                        <?php if (empty($rows)): ?>
                            <tr><td colspan="6" class="text-center text-muted py-4">Belum ada data nilai.</td></tr>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
