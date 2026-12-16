<?php
/**
 * Student Detail Page
 * A01:2025 Broken Access Control (IDOR):
 *  - Vulnerable Mode: any logged-in user can view any student record by changing ?id=
 *  - Secure Mode: mahasiswa role may only view their own record (user_id match); admin/dosen permitted.
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$user = current_user();
$id = (int)($_GET['id'] ?? 0);

if ($id <= 0) {
    $own = get_current_mahasiswa();
    $id = $own ? (int)$own['id'] : 1;
}

$stmt = $db->prepare('SELECT * FROM mahasiswa WHERE id = ? LIMIT 1');
$stmt->execute([$id]);
$mhs = $stmt->fetch();

if (!$mhs) {
    set_flash('warning', 'Data mahasiswa tidak ditemukan.');
    redirect('index.php');
}

// A01 Ownership enforcement in Secure Mode
if (is_secure_mode() && $user['role'] === 'mahasiswa' && (int)$mhs['user_id'] !== $user['id']) {
    log_security_event(
        'IDOR_MAHASISWA_BLOCKED',
        'HIGH',
        'A01:2025',
        "Mahasiswa '{$user['username']}' mencoba mengakses detail mahasiswa ID {$id} milik pengguna lain.",
        true
    );
    http_response_code(403);
    set_flash('danger', 'Akses ditolak (403). Anda hanya diizinkan melihat detail data mahasiswa milik Anda sendiri.');
    redirect('mahasiswa/index.php');
}

// Handle student note comment (A05 Stored XSS)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['isi_komentar'])) {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('mahasiswa/detail.php?id=' . $id);
    }
    $isi = trim((string)$_POST['isi_komentar']);
    if ($isi !== '') {
        $ins = $db->prepare('INSERT INTO komentar (user_id, context_type, context_id, isi_komentar) VALUES (?, "mahasiswa", ?, ?)');
        $ins->execute([$user['id'], $id, $isi]);
        log_security_event('MAHASISWA_NOTE_ADDED', 'INFO', 'A05:2025', "Catatan ditambahkan pada detail mahasiswa ID {$id}.");
        set_flash('success', 'Catatan akademik berhasil ditambahkan.');
    }
    redirect('mahasiswa/detail.php?id=' . $id);
}

$notesStmt = $db->prepare(
    'SELECT k.*, u.full_name, u.role
     FROM komentar k JOIN users u ON u.id = k.user_id
     WHERE k.context_type = "mahasiswa" AND k.context_id = ?
     ORDER BY k.created_at DESC'
);
$notesStmt->execute([$id]);
$notes = $notesStmt->fetchAll();

$pageTitle = 'Detail Mahasiswa';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="va-card p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <h6 class="fw-bold mb-0"><i class="bi bi-person-badge me-2 text-primary"></i>Profil Akademik Mahasiswa</h6>
                <span class="badge bg-success text-uppercase"><?= e($mhs['status_akademik']) ?></span>
            </div>
            <table class="table table-borderless table-sm mb-0">
                <tr><th style="width:180px;">NIM</th><td><strong><?= e($mhs['nim']) ?></strong></td></tr>
                <tr><th>Nama Lengkap</th><td><?= e($mhs['nama']) ?></td></tr>
                <tr><th>Email</th><td><?= e($mhs['email']) ?></td></tr>
                <tr><th>Program Studi</th><td><?= e($mhs['program_studi']) ?></td></tr>
                <tr><th>Semester</th><td>Semester <?= (int)$mhs['semester'] ?></td></tr>
                <tr><th>Nomor Telepon</th><td><?= e($mhs['no_telp'] ?: '-') ?></td></tr>
                <tr><th>Alamat</th><td><?= e($mhs['alamat'] ?: '-') ?></td></tr>
            </table>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-chat-dots me-2 text-primary"></i>Catatan Bimbingan Akademik</h6>
            <form method="POST" class="mb-3">
                <?= csrf_field() ?>
                <textarea name="isi_komentar" class="form-control form-control-sm mb-2" rows="2" placeholder="Tambahkan catatan bimbingan..." required></textarea>
                <button type="submit" class="btn btn-primary btn-sm">Simpan Catatan</button>
            </form>
            <?php foreach ($notes as $n): ?>
                <div class="border-top pt-2 mt-2 small">
                    <div class="d-flex justify-content-between">
                        <strong><?= e($n['full_name']) ?></strong>
                        <span class="text-muted"><?= e($n['created_at']) ?></span>
                    </div>
                    <div class="text-secondary mt-1"><?= render_user_content($n['isi_komentar']) ?></div>
                </div>
            <?php endforeach; ?>
            <?php if (empty($notes)): ?>
                <p class="text-muted small mb-0">Belum ada catatan bimbingan.</p>
            <?php endif; ?>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
