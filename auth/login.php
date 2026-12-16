<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/auth_login.php';

if (is_logged_in()) {
    redirect('index.php');
}

$error = '';
$username = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $username = trim((string)($_POST['username'] ?? ''));
    $password = (string)($_POST['password'] ?? '');

    if ($username === '' || $password === '') {
        $error = 'Username dan password wajib diisi.';
    } else {
        $result = handle_vulnerable_login($username, $password);

        if ($result['ok']) {
            $role = $result['user']['role'];
            set_flash('success', 'Selamat datang kembali, ' . $result['user']['full_name'] . '.');
            if ($role === 'admin') {
                redirect('admin/index.php');
            } elseif ($role === 'dosen') {
                redirect('dosen/index.php');
            } else {
                redirect('mahasiswa/index.php');
            }
        } else {
            $error = $result['error'] ?? 'Login gagal.';
        }
    }
}

$flash = get_flash();
?>
<!DOCTYPE html>
<html lang="id" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login — <?= e(APP_NAME) ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
</head>
<body class="va-login-bg">
    <div class="va-login-card">
        <div class="va-login-header">
            <div class="d-flex align-items-center justify-content-between mb-3">
                <div class="d-flex align-items-center gap-2">
                    <div class="va-brand-icon">
                        <i class="bi bi-shield-shaded"></i>
                    </div>
                    <div>
                        <h4 class="mb-0 fw-bold text-dark">VulnAcad</h4>
                        <small class="text-muted">Web Security Testing Laboratory</small>
                    </div>
                </div>
                <span class="va-badge va-badge-critical">
                    <span class="va-status-dot vulnerable" style="margin-right:2px;"></span> LAB ACTIVE
                </span>
            </div>
            <div class="small alert alert-danger py-2 px-3 mb-0">
                <i class="bi bi-exclamation-triangle me-1"></i>
                Vulnerable Web Application untuk praktikum lokal (<code>localhost</code> only).
            </div>
        </div>

        <div class="p-4">
            <?php if ($flash): ?>
                <div class="alert alert-<?= e($flash['type']) ?> py-2 small"><?= e($flash['message']) ?></div>
            <?php endif; ?>
            <?php if ($error !== ''): ?>
                <div class="alert alert-danger py-2 small font-monospace"><?= e($error) ?></div>
            <?php endif; ?>

            <form method="POST" action="" autocomplete="off">
                <div class="mb-3">
                    <label for="username" class="form-label fw-semibold small text-secondary">Username</label>
                    <div class="input-group">
                        <span class="input-group-text"><i class="bi bi-person"></i></span>
                        <input type="text" class="form-control" id="username" name="username"
                               value="<?= e($username) ?>" placeholder="Masukkan username" required>
                    </div>
                </div>
                <div class="mb-4">
                    <label for="password" class="form-label fw-semibold small text-secondary">Password</label>
                    <div class="input-group">
                        <span class="input-group-text"><i class="bi bi-lock"></i></span>
                        <input type="password" class="form-control" id="password" name="password"
                               placeholder="Masukkan password" required>
                    </div>
                </div>
                <button type="submit" class="btn btn-primary w-100 fw-semibold py-2">
                    <i class="bi bi-box-arrow-in-right me-1"></i> Masuk ke Laboratorium
                </button>
            </form>

            <hr class="my-4 border-secondary">
            <div class="small text-muted">
                <div class="fw-semibold text-dark mb-2">Akun Praktikum Lokal:</div>
                <div class="d-flex justify-content-between mb-1"><span>Administrator:</span><code>admin / AdminLab#2025</code></div>
                <div class="d-flex justify-content-between mb-1"><span>Dosen:</span><code>dosen1 / DosenLab#2025</code></div>
                <div class="d-flex justify-content-between"><span>Mahasiswa:</span><code>mhs1 / MhsLab#2025</code></div>
            </div>
        </div>
    </div>
</body>
</html>
