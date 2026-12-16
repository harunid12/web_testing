<?php
require_once __DIR__ . '/../config/app.php';
// A01:2025 - In Vulnerable Mode, direct URL access by non-admin is not blocked on server.
// In Secure Mode, strictly enforced by require_role(['admin']).
require_role(['admin']);

$db = get_db();
$stats = [
    'mahasiswa' => (int)$db->query('SELECT COUNT(*) FROM mahasiswa')->fetchColumn(),
    'dosen'     => (int)$db->query('SELECT COUNT(*) FROM dosen')->fetchColumn(),
    'mk'        => (int)$db->query('SELECT COUNT(*) FROM mata_kuliah')->fetchColumn(),
    'nilai'     => (int)$db->query('SELECT COUNT(*) FROM nilai')->fetchColumn(),
    'dokumen'   => (int)$db->query('SELECT COUNT(*) FROM dokumen')->fetchColumn(),
    'alerts'    => (int)$db->query('SELECT COUNT(*) FROM security_logs WHERE is_alert = 1')->fetchColumn(),
];

$users = $db->query('SELECT id, username, full_name, email, role, is_active, created_at FROM users ORDER BY id ASC')->fetchAll();

$pageTitle = 'Panel Administrator';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-3 mb-4">
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Mahasiswa</div><div class="va-stat-value"><?= $stats['mahasiswa'] ?></div></div>
            <i class="bi bi-people fs-3 text-primary"></i>
        </div>
    </div>
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Dosen</div><div class="va-stat-value"><?= $stats['dosen'] ?></div></div>
            <i class="bi bi-person-workspace fs-3 text-info"></i>
        </div>
    </div>
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Mata Kuliah</div><div class="va-stat-value"><?= $stats['mk'] ?></div></div>
            <i class="bi bi-journal-bookmark fs-3 text-success"></i>
        </div>
    </div>
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Data Nilai</div><div class="va-stat-value"><?= $stats['nilai'] ?></div></div>
            <i class="bi bi-award fs-3 text-warning"></i>
        </div>
    </div>
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Dokumen</div><div class="va-stat-value"><?= $stats['dokumen'] ?></div></div>
            <i class="bi bi-folder2-open fs-3 text-secondary"></i>
        </div>
    </div>
    <div class="col-md-4 col-xl-2">
        <div class="va-stat-card">
            <div><div class="va-stat-label">Security Alerts</div><div class="va-stat-value text-danger"><?= $stats['alerts'] ?></div></div>
            <i class="bi bi-shield-exclamation fs-3 text-danger"></i>
        </div>
    </div>
</div>

<div class="va-card p-4">
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-people-fill me-2 text-primary"></i>Daftar Akun Pengguna Sistem</h6>
        <div class="d-flex gap-2">
            <a href="<?= e(url('admin/mahasiswa.php')) ?>" class="btn btn-primary btn-sm">Kelola Mahasiswa</a>
            <a href="<?= e(url('admin/dosen.php')) ?>" class="btn btn-outline-primary btn-sm">Kelola Dosen</a>
            <a href="<?= e(url('admin/mata_kuliah.php')) ?>" class="btn btn-outline-secondary btn-sm">Mata Kuliah</a>
        </div>
    </div>
    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Username</th>
                    <th>Nama Lengkap</th>
                    <th>Email</th>
                    <th>Role</th>
                    <th>Status</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($users as $u): ?>
                <tr>
                    <td><?= (int)$u['id'] ?></td>
                    <td class="fw-semibold"><?= e($u['username']) ?></td>
                    <td><?= e($u['full_name']) ?></td>
                    <td><?= e($u['email']) ?></td>
                    <td><span class="badge badge-role-<?= e($u['role']) ?> text-uppercase"><?= e($u['role']) ?></span></td>
                    <td><span class="badge <?= (int)$u['is_active'] === 1 ? 'bg-success' : 'bg-secondary' ?>"><?= (int)$u['is_active'] === 1 ? 'Aktif' : 'Nonaktif' ?></span></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
