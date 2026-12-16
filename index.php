<?php
require_once __DIR__ . '/config/app.php';
require_login();

$db = get_db();
$user = current_user();

// Handle academic forum / dashboard comment submission (Stored XSS test surface)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['isi_komentar'])) {
    $isi = trim((string)$_POST['isi_komentar']);
    if ($isi !== '') {
        $stmt = $db->prepare('INSERT INTO komentar (user_id, context_type, context_id, isi_komentar) VALUES (?, "dashboard", 0, ?)');
        $stmt->execute([$user['id'], $isi]);
        set_flash('success', 'Catatan berhasil dipublikasikan.');
    }
    redirect('index.php');
}

$totalMahasiswa = (int)$db->query('SELECT COUNT(*) FROM mahasiswa')->fetchColumn();
$totalDosen     = (int)$db->query('SELECT COUNT(*) FROM dosen')->fetchColumn();
$totalMk        = (int)$db->query('SELECT COUNT(*) FROM mata_kuliah')->fetchColumn();
$totalNilai     = (int)$db->query('SELECT COUNT(*) FROM nilai')->fetchColumn();

$comments = $db->query(
    'SELECT k.*, u.full_name, u.role
     FROM komentar k
     JOIN users u ON u.id = k.user_id
     WHERE k.context_type = "dashboard"
     ORDER BY k.created_at DESC LIMIT 6'
)->fetchAll();

$recentNilai = $db->query(
    'SELECT n.updated_at, m.nama AS nama_mhs, mk.kode_mk, n.grade
     FROM nilai n
     JOIN mahasiswa m ON m.id = n.mahasiswa_id
     JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
     ORDER BY n.updated_at DESC LIMIT 5'
)->fetchAll();

$pageTitle = 'Dashboard';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-3 mb-4">
    <div class="col-6 col-md-3">
        <div class="va-stat-card">
            <div>
                <div class="va-stat-label">Mahasiswa</div>
                <div class="va-stat-value"><?= $totalMahasiswa ?></div>
            </div>
            <i class="bi bi-people text-info fs-4"></i>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="va-stat-card">
            <div>
                <div class="va-stat-label">Dosen</div>
                <div class="va-stat-value"><?= $totalDosen ?></div>
            </div>
            <i class="bi bi-person-workspace text-info fs-4"></i>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="va-stat-card">
            <div>
                <div class="va-stat-label">Mata Kuliah</div>
                <div class="va-stat-value"><?= $totalMk ?></div>
            </div>
            <i class="bi bi-journal-bookmark text-info fs-4"></i>
        </div>
    </div>
    <div class="col-6 col-md-3">
        <div class="va-stat-card">
            <div>
                <div class="va-stat-label">Data Nilai</div>
                <div class="va-stat-value"><?= $totalNilai ?></div>
            </div>
            <i class="bi bi-award text-info fs-4"></i>
        </div>
    </div>
</div>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="va-card p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-dark mb-0">Papan Pengumuman Akademik</h6>
                <span class="small text-muted">Stored XSS Surface</span>
            </div>
            <form method="POST" class="mb-3">
                <div class="input-group input-group-sm">
                    <input type="text" name="isi_komentar" class="form-control" placeholder="Tulis pengumuman atau payload uji..." required>
                    <button type="submit" class="btn btn-primary">Kirim</button>
                </div>
            </form>
            <div class="list-group list-group-flush">
                <?php foreach ($comments as $c): ?>
                    <div class="list-group-item px-0 py-2">
                        <div class="d-flex justify-content-between small mb-1">
                            <strong class="text-dark"><?= e($c['full_name']) ?></strong>
                            <span class="text-muted"><?= e($c['created_at']) ?></span>
                        </div>
                        <div class="small text-secondary"><?= render_user_content($c['isi_komentar']) ?></div>
                    </div>
                <?php endforeach; ?>
            </div>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="va-card p-4 mb-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-semibold text-dark mb-0">Target Lab Cepat</h6>
                <a href="<?= e(url('security-lab/index.php')) ?>" class="small text-info text-decoration-none">Lihat semua &rarr;</a>
            </div>
            <div class="list-group list-group-flush small">
                <a href="<?= e(url('security-lab/lab.php?module=sqli')) ?>" class="list-group-item list-group-item-action px-0 d-flex justify-content-between">
                    <span>SQL Injection</span><i class="bi bi-arrow-right text-muted"></i>
                </a>
                <a href="<?= e(url('security-lab/lab.php?module=xss')) ?>" class="list-group-item list-group-item-action px-0 d-flex justify-content-between">
                    <span>Cross-Site Scripting (XSS)</span><i class="bi bi-arrow-right text-muted"></i>
                </a>
                <a href="<?= e(url('security-lab/php-shell-upload.php')) ?>" class="list-group-item list-group-item-action px-0 d-flex justify-content-between">
                    <span>PHP Shell &amp; File Upload</span><i class="bi bi-arrow-right text-muted"></i>
                </a>
                <a href="<?= e(url('security-lab/network-sim.php')) ?>" class="list-group-item list-group-item-action px-0 d-flex justify-content-between">
                    <span>Command Injection</span><i class="bi bi-arrow-right text-muted"></i>
                </a>
                <a href="<?= e(url('security-lab/lab.php?module=bac')) ?>" class="list-group-item list-group-item-action px-0 d-flex justify-content-between">
                    <span>Broken Access Control (IDOR)</span><i class="bi bi-arrow-right text-muted"></i>
                </a>
            </div>
        </div>

        <div class="va-card p-4">
            <h6 class="fw-semibold text-dark mb-3">Nilai Terbaru</h6>
            <table class="table table-sm mb-0 small">
                <tbody>
                    <?php foreach ($recentNilai as $rn): ?>
                    <tr>
                        <td><?= e($rn['nama_mhs']) ?></td>
                        <td class="text-muted"><?= e($rn['kode_mk']) ?></td>
                        <td class="text-end fw-semibold text-info"><?= e($rn['grade']) ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
