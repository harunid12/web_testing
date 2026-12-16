<?php
/**
 * Sensitive Information Exposure & Cryptographic Failures Practical Lab (A04:2025)
 * Exposes plaintext credentials and full account table for live lab observation,
 * with complete 6-part structured learning sections.
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$filterRole = trim((string)($_GET['role'] ?? ''));

$sql = 'SELECT id, username, full_name, email, role, password_hash, password_plain FROM users';
$params = [];
if (in_array($filterRole, ['admin', 'dosen', 'mahasiswa'], true)) {
    $sql .= ' WHERE role = ?';
    $params[] = $filterRole;
}
$sql .= ' ORDER BY id ASC';
$stmt = $db->prepare($sql);
$stmt->execute($params);
$accounts = $stmt->fetchAll();

$mitigationCode = <<<'PHP'
// MITIGASI: Jangan pernah menyimpan atau menampilkan password plaintext.
// 1. Hash kata sandi saat registrasi / ubah password:
$hash = password_hash($plainPassword, PASSWORD_DEFAULT);

// 2. Verifikasi kata sandi saat login:
if (password_verify($inputPassword, $user['password_hash'])) {
    // Autentikasi valid
}

// 3. Hanya pilih kolom non-sensitif pada query & batasi sesuai otorisasi:
$stmt = $db->prepare('SELECT id, username, full_name, role FROM users WHERE id = ?');
PHP;

$pageTitle = 'Sensitive Information Exposure — Practical Lab';
include APP_ROOT . '/includes/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
    <div class="d-flex align-items-center gap-2 flex-wrap">
        <h5 class="fw-bold text-dark mb-0">Sensitive Information Exposure</h5>
        <span class="va-badge va-badge-high">HIGH</span>
        <span class="small text-muted"><code>A04:2025</code></span>
    </div>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="btn btn-outline-primary btn-sm">
        <i class="bi bi-arrow-left me-1"></i> Daftar Lab
    </a>
</div>

<!-- Fokus Utama: Filter & Tabel Eksposur Kredensial -->
<div class="va-card p-4 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div class="va-section-header mb-0"><i class="bi bi-eye-slash"></i> Data Kredensial Terekspos (Tabel Users)</div>
        <form method="GET" class="d-flex gap-2">
            <select name="role" class="form-select form-select-sm" style="width:auto;">
                <option value="">Semua Role</option>
                <option value="admin" <?= $filterRole === 'admin' ? 'selected' : '' ?>>Admin</option>
                <option value="dosen" <?= $filterRole === 'dosen' ? 'selected' : '' ?>>Dosen</option>
                <option value="mahasiswa" <?= $filterRole === 'mahasiswa' ? 'selected' : '' ?>>Mahasiswa</option>
            </select>
            <button type="submit" class="btn btn-primary btn-sm">Tampilkan</button>
        </form>
    </div>

    <div class="alert alert-danger py-2 small mb-3">
        <i class="bi bi-exclamation-triangle-fill me-1"></i>
        Seluruh akun laboratorium beserta kolom <code>password_plain</code> terekspos langsung tanpa pembatasan role maupun penyamaran kredensial.
    </div>

    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead>
                <tr>
                    <th>Username</th>
                    <th>Nama Lengkap</th>
                    <th>Role</th>
                    <th>Email</th>
                    <th>Password Plaintext (Rentan)</th>
                    <th>Bcrypt Hash (Referensi)</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($accounts as $acc): ?>
                <tr>
                    <td class="fw-semibold font-monospace"><?= e($acc['username']) ?></td>
                    <td><?= e($acc['full_name']) ?></td>
                    <td><span class="badge badge-role-<?= e($acc['role']) ?> text-uppercase"><?= e($acc['role']) ?></span></td>
                    <td class="small"><?= e($acc['email']) ?></td>
                    <td class="small font-monospace">
                        <span class="va-badge va-badge-critical me-1">PLAIN</span>
                        <code><?= e($acc['password_plain'] ?: '(kosong)') ?></code>
                    </td>
                    <td class="small font-monospace text-muted">
                        <?= e(substr((string)$acc['password_hash'], 0, 24)) ?>...
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<!-- Penjelasan & Mitigasi Terlipat Rapi -->
<details class="va-details">
    <summary><span><i class="bi bi-shield-check text-success me-2"></i>Penjelasan, Dampak &amp; Rekomendasi Mitigasi</span></summary>
    <div class="va-details-body small text-secondary">
        <p class="mb-3" style="line-height:1.65;">
            Menyimpan kata sandi dalam bentuk plaintext dan mengekspos tabel akun tanpa pembatasan peran membuat seluruh akun langsung terkompromi. Hapus kolom plaintext, gunakan <code>password_hash()</code> / <code>password_verify()</code>, dan batasi respons hanya pada data non-sensitif milik pengguna yang berwenang.
        </p>
        <div class="va-code-block">
            <pre><code class="language-php"><?= e($mitigationCode) ?></code></pre>
        </div>
    </div>
</details>

<?php include APP_ROOT . '/includes/footer.php'; ?>
