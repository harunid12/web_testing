<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/search_mahasiswa.php';
require_once APP_ROOT . '/secure/search_mahasiswa.php';

require_role(['dosen', 'admin']);

$q = trim((string)($_GET['q'] ?? ''));
$res = is_secure_mode() ? secure_search_mahasiswa($q) : vulnerable_search_mahasiswa($q);
$rows = $res['rows'];
$searchError = $res['error'];

$pageTitle = 'Daftar Mahasiswa';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-people me-2 text-primary"></i>Direktori Mahasiswa</h6>
        <form method="GET" class="d-flex gap-2">
            <input type="text" name="q" class="form-control form-control-sm" placeholder="Cari NIM, nama, prodi..." value="<?= e($q) ?>">
            <button type="submit" class="btn btn-primary btn-sm"><i class="bi bi-search me-1"></i> Cari</button>
            <?php if ($q !== ''): ?><a href="<?= e(url('dosen/mahasiswa.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a><?php endif; ?>
        </form>
    </div>

    <?php if ($q !== ''): ?>
        <div class="alert alert-light border py-2 small mb-3">Hasil pencarian untuk: <strong><?= render_user_content($q) ?></strong></div>
    <?php endif; ?>
    <?php if ($searchError): ?>
        <div class="alert alert-danger py-2 small"><?= e($searchError) ?></div>
    <?php endif; ?>

    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>NIM</th>
                    <th>Nama Mahasiswa</th>
                    <th>Email</th>
                    <th>Program Studi</th>
                    <th class="text-center">Semester</th>
                    <th class="text-end">Detail</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($rows as $m): ?>
                <tr>
                    <td class="fw-semibold"><?= e($m['nim']) ?></td>
                    <td><?= e($m['nama']) ?></td>
                    <td class="small"><?= e($m['email']) ?></td>
                    <td><?= e($m['program_studi']) ?></td>
                    <td class="text-center"><?= (int)$m['semester'] ?></td>
                    <td class="text-end">
                        <a href="<?= e(url('mahasiswa/detail.php?id=' . (int)$m['id'])) ?>" class="btn btn-outline-primary btn-sm">
                            <i class="bi bi-eye me-1"></i> Detail
                        </a>
                    </td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($rows)): ?>
                    <tr><td colspan="6" class="text-center text-muted py-4">Tidak ada mahasiswa ditemukan.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
