<?php
/**
 * Shared Top Header & Page Shell Start
 */
$pageTitle = $pageTitle ?? 'Dashboard';
$user = current_user();
$flash = get_flash();
?>
<!DOCTYPE html>
<html lang="id" data-bs-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= e($pageTitle) ?> — <?= e(APP_NAME) ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet">
    <link href="https://cdn.jsdelivr.net/npm/prismjs@1.29.0/themes/prism-tomorrow.min.css" rel="stylesheet">
    <link href="<?= e(url('assets/css/style.css')) ?>" rel="stylesheet">
</head>
<body>
<div class="va-wrapper">
    <?php include APP_ROOT . '/includes/sidebar.php'; ?>
    <div class="va-main">
        <header class="va-topbar">
            <div class="d-flex align-items-center gap-3">
                <button class="btn btn-outline-secondary btn-sm d-lg-none" id="sidebarToggle" type="button" aria-label="Toggle menu">
                    <i class="bi bi-list"></i>
                </button>
                <h6 class="mb-0 fw-semibold text-dark"><?= e($pageTitle) ?></h6>
            </div>
            <div class="d-flex align-items-center gap-3">
                <span class="small text-muted d-none d-sm-inline">
                    <span class="va-status-dot vulnerable"></span>Vulnerable Lab
                </span>
                <?php if ($user): ?>
                <div class="dropdown">
                    <button class="btn btn-light border btn-sm dropdown-toggle" type="button" data-bs-toggle="dropdown">
                        <i class="bi bi-person-circle me-1"></i> <?= e($user['username']) ?>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end shadow">
                        <li><a class="dropdown-item" href="<?= e(url('profile.php')) ?>"><i class="bi bi-person me-2"></i>Profil</a></li>
                        <?php if (in_array($user['role'], ['admin', 'dosen'], true)): ?>
                            <li><a class="dropdown-item" href="<?= e(url('security-lab/settings.php')) ?>"><i class="bi bi-gear me-2"></i>Konfigurasi Lab</a></li>
                        <?php endif; ?>
                        <li><hr class="dropdown-divider"></li>
                        <li><a class="dropdown-item text-danger" href="<?= e(url('auth/logout.php')) ?>"><i class="bi bi-box-arrow-right me-2"></i>Keluar</a></li>
                    </ul>
                </div>
                <?php endif; ?>
            </div>
        </header>

        <main class="va-content">
            <?php if ($flash): ?>
                <div class="alert alert-<?= e($flash['type']) ?> alert-dismissible fade show py-2 small" role="alert">
                    <?= e($flash['message']) ?>
                    <button type="button" class="btn-close btn-sm" data-bs-dismiss="alert" aria-label="Close"></button>
                </div>
            <?php endif; ?>
