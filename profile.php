<?php
require_once __DIR__ . '/config/app.php';
require_login();

$db = get_db();
$sessionUser = current_user();

// Handle profile update & password change
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('profile.php');
    }

    $action = $_POST['action'] ?? '';

    if ($action === 'update_profile') {
        $fullName = trim((string)($_POST['full_name'] ?? ''));
        $email    = trim((string)($_POST['email'] ?? ''));
        $bio      = trim((string)($_POST['bio'] ?? ''));

        if ($fullName === '' || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            set_flash('danger', 'Nama lengkap dan format email yang valid wajib diisi.');
        } else {
            $stmt = $db->prepare('UPDATE users SET full_name = ?, email = ?, bio = ? WHERE id = ?');
            $stmt->execute([$fullName, $email, $bio, $sessionUser['id']]);
            $_SESSION['full_name'] = $fullName;
            $_SESSION['email'] = $email;
            log_security_event('PROFILE_UPDATED', 'INFO', 'A05:2025', 'Pengguna memperbarui informasi profil.');
            set_flash('success', 'Profil berhasil diperbarui.');
        }
        redirect('profile.php');
    }

    if ($action === 'change_password') {
        $currentPass = (string)($_POST['current_password'] ?? '');
        $newPass     = (string)($_POST['new_password'] ?? '');
        $confirmPass = (string)($_POST['confirm_password'] ?? '');

        $stmt = $db->prepare('SELECT password_hash, password_plain FROM users WHERE id = ?');
        $stmt->execute([$sessionUser['id']]);
        $row = $stmt->fetch();

        if ($newPass !== $confirmPass) {
            set_flash('danger', 'Konfirmasi password baru tidak cocok.');
            redirect('profile.php');
        }

        if (is_secure_mode()) {
            // Secure Mode: verify current password via bcrypt, enforce strong password policy, clear password_plain
            if (!$row || !password_verify($currentPass, $row['password_hash'])) {
                log_security_event('PASSWORD_CHANGE_FAILED', 'WARNING', 'A07:2025', 'Password lama salah saat ubah password.', false);
                set_flash('danger', 'Password saat ini tidak sesuai.');
                redirect('profile.php');
            }
            $policyErrors = validate_strong_password($newPass);
            if (!empty($policyErrors)) {
                set_flash('danger', implode(' ', $policyErrors));
                redirect('profile.php');
            }
            $newHash = password_hash($newPass, PASSWORD_DEFAULT);
            $upd = $db->prepare('UPDATE users SET password_hash = ?, password_plain = NULL WHERE id = ?');
            $upd->execute([$newHash, $sessionUser['id']]);
            log_security_event('PASSWORD_CHANGED', 'INFO', 'A04:2025', 'Pengguna berhasil mengubah password menggunakan hashing kuat.');
            set_flash('success', 'Password berhasil diperbarui secara aman.');
        } else {
            // Vulnerable Mode: allows weak password, stores plaintext in password_plain (A04 & A07)
            if (strlen($newPass) < 1) {
                set_flash('danger', 'Password baru tidak boleh kosong.');
                redirect('profile.php');
            }
            $newHash = password_hash($newPass, PASSWORD_DEFAULT);
            $upd = $db->prepare('UPDATE users SET password_hash = ?, password_plain = ? WHERE id = ?');
            $upd->execute([$newHash, $newPass, $sessionUser['id']]);
            set_flash('success', 'Password berhasil diperbarui.');
        }
        redirect('profile.php');
    }
}

$stmt = $db->prepare('SELECT id, username, full_name, email, role, bio, created_at FROM users WHERE id = ?');
$stmt->execute([$sessionUser['id']]);
$profile = $stmt->fetch();

$pageTitle = 'Profil Pengguna';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="va-card p-4 mb-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-person-lines-fill me-2 text-primary"></i>Informasi Profil</h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="update_profile">
                <div class="row g-3">
                    <div class="col-md-6">
                        <label class="form-label small fw-semibold">Username</label>
                        <input type="text" class="form-control bg-light" value="<?= e($profile['username']) ?>" readonly>
                    </div>
                    <div class="col-md-6">
                        <label class="form-label small fw-semibold">Peran (Role)</label>
                        <input type="text" class="form-control bg-light text-uppercase" value="<?= e($profile['role']) ?>" readonly>
                    </div>
                    <div class="col-md-6">
                        <label class="form-label small fw-semibold">Nama Lengkap</label>
                        <input type="text" name="full_name" class="form-control" value="<?= e($profile['full_name']) ?>" required>
                    </div>
                    <div class="col-md-6">
                        <label class="form-label small fw-semibold">Email</label>
                        <input type="email" name="email" class="form-control" value="<?= e($profile['email']) ?>" required>
                    </div>
                    <div class="col-12">
                        <label class="form-label small fw-semibold">Bio / Catatan Profil</label>
                        <textarea name="bio" class="form-control" rows="3"><?= e($profile['bio']) ?></textarea>
                    </div>
                </div>
                <div class="mt-3">
                    <button type="submit" class="btn btn-primary btn-sm">
                        <i class="bi bi-save me-1"></i> Simpan Perubahan
                    </button>
                </div>
            </form>
        </div>

        <div class="va-card p-4">
            <h6 class="fw-bold mb-2"><i class="bi bi-card-text me-2 text-primary"></i>Pratinjau Bio Publik</h6>
            <div class="p-3 bg-light rounded border small">
                <?= render_user_content($profile['bio'] ?: 'Belum ada bio.') ?>
            </div>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-key me-2 text-primary"></i>Ubah Password</h6>
            <form method="POST">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="change_password">
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Password Saat Ini</label>
                    <input type="password" name="current_password" class="form-control" required>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Password Baru</label>
                    <input type="password" name="new_password" class="form-control" required>
                    <?php if (is_secure_mode()): ?>
                        <div class="form-text">Minimal 8 karakter, mencakup huruf besar, huruf kecil, angka, dan simbol.</div>
                    <?php endif; ?>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Konfirmasi Password Baru</label>
                    <input type="password" name="confirm_password" class="form-control" required>
                </div>
                <button type="submit" class="btn btn-dark btn-sm">
                    <i class="bi bi-shield-check me-1"></i> Perbarui Password
                </button>
            </form>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
