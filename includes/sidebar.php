<?php
$user = current_user();
$role = $user['role'] ?? '';
$currentPath = $_SERVER['PHP_SELF'] ?? '';
$currentMod = (string)($_GET['module'] ?? '');

$isActive = static function (string $needle) use ($currentPath): string {
    return (strpos($currentPath, $needle) !== false) ? 'active' : '';
};

$isLabMod = static function (string $slug) use ($currentPath, $currentMod): string {
    return (strpos($currentPath, '/security-lab/lab.php') !== false && $currentMod === $slug) ? 'active' : '';
};

$inLabSection = (strpos($currentPath, '/security-lab/') !== false && strpos($currentPath, '/security-lab/index.php') === false);
?>
<aside class="va-sidebar" id="vaSidebar">
    <div class="va-brand">
        <div class="d-flex align-items-center gap-2">
            <div class="va-brand-icon" style="width:32px;height:32px;font-size:1rem;">
                <i class="bi bi-shield-shaded"></i>
            </div>
            <div>
                <div class="va-brand-title" style="font-size:1rem;">VulnAcad</div>
                <div class="va-brand-sub" style="font-size:0.62rem;">Web Security Lab</div>
            </div>
        </div>
    </div>

    <div class="va-nav-section">Utama</div>
    <a href="<?= e(url('index.php')) ?>" class="va-nav-link <?= $isActive('/index.php') && strpos($currentPath, 'security-lab') === false && strpos($currentPath, 'admin/') === false && strpos($currentPath, 'dosen/') === false && strpos($currentPath, 'mahasiswa/') === false ? 'active' : '' ?>">
        <i class="bi bi-house"></i> Dashboard
    </a>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/index.php') ?>">
        <i class="bi bi-bug"></i> Semua Lab (11)
    </a>
    <a href="<?= e(url('security-lab/php-shell-upload.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/php-shell-upload.php') ?>">
        <i class="bi bi-file-earmark-code"></i> PHP Shell &amp; File Upload
    </a>

    <!-- Collapsible Vulnerability Modules -->
    <div class="va-nav-section">Target Pengujian</div>
    <button class="va-nav-link va-nav-toggle" type="button" data-bs-toggle="collapse" data-bs-target="#navVulnList" aria-expanded="<?= $inLabSection ? 'true' : 'false' ?>">
        <i class="bi bi-shield-exclamation"></i> Modul Vulnerability
        <i class="bi bi-chevron-down ms-auto" style="font-size:0.7rem;"></i>
    </button>
    <div class="collapse <?= $inLabSection ? 'show' : '' ?> va-nav-sub" id="navVulnList">
        <a href="<?= e(url('security-lab/lab.php?module=sqli')) ?>" class="va-nav-link <?= $isLabMod('sqli') ?>">SQL Injection</a>
        <a href="<?= e(url('security-lab/lab.php?module=xss')) ?>" class="va-nav-link <?= $isLabMod('xss') ?>">Cross-Site Scripting</a>
        <a href="<?= e(url('security-lab/lab.php?module=bac')) ?>" class="va-nav-link <?= $isLabMod('bac') ?>">Broken Access Control</a>
        <a href="<?= e(url('security-lab/lab.php?module=upload')) ?>" class="va-nav-link <?= $isLabMod('upload') ?>">File Upload Vuln</a>
        <a href="<?= e(url('security-lab/lab.php?module=traversal')) ?>" class="va-nav-link <?= $isLabMod('traversal') ?>">Path Traversal</a>
        <a href="<?= e(url('security-lab/network-sim.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/network-sim.php') ?>">Command Injection</a>
        <a href="<?= e(url('security-lab/misconfig-demo.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/misconfig-demo.php') ?>">Security Misconfig</a>
        <a href="<?= e(url('security-lab/lab.php?module=auth')) ?>" class="va-nav-link <?= $isLabMod('auth') ?>">Auth Weakness</a>
        <a href="<?= e(url('security-lab/lab.php?module=session')) ?>" class="va-nav-link <?= $isLabMod('session') ?>">Session Weakness</a>
        <a href="<?= e(url('security-lab/crypto-demo.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/crypto-demo.php') ?>">Sensitive Exposure</a>
    </div>

    <!-- Portal Akademik (Target Aplikasi Nyata) -->
    <div class="va-nav-section">Aplikasi Akademik</div>
    <?php if ($role === 'admin'): ?>
        <a href="<?= e(url('admin/mahasiswa.php')) ?>" class="va-nav-link <?= $isActive('/admin/mahasiswa.php') ?>">
            <i class="bi bi-people"></i> Mahasiswa
        </a>
        <a href="<?= e(url('admin/nilai.php')) ?>" class="va-nav-link <?= $isActive('/admin/nilai.php') ?>">
            <i class="bi bi-award"></i> Data Nilai
        </a>
        <a href="<?= e(url('admin/import_mahasiswa.php')) ?>" class="va-nav-link <?= $isActive('/admin/import_mahasiswa.php') ?>">
            <i class="bi bi-upload"></i> Impor CSV
        </a>
        <a href="<?= e(url('admin/index.php')) ?>" class="va-nav-link <?= $isActive('/admin/index.php') ?>">
            <i class="bi bi-building"></i> Panel Admin
        </a>
    <?php elseif ($role === 'dosen'): ?>
        <a href="<?= e(url('dosen/mahasiswa.php')) ?>" class="va-nav-link <?= $isActive('/dosen/mahasiswa.php') ?>">
            <i class="bi bi-people"></i> Mahasiswa
        </a>
        <a href="<?= e(url('dosen/nilai.php')) ?>" class="va-nav-link <?= $isActive('/dosen/nilai.php') ?>">
            <i class="bi bi-pencil-square"></i> Nilai
        </a>
    <?php elseif ($role === 'mahasiswa'): ?>
        <a href="<?= e(url('mahasiswa/krs.php')) ?>" class="va-nav-link <?= $isActive('/mahasiswa/krs.php') ?>">
            <i class="bi bi-card-checklist"></i> KRS
        </a>
        <a href="<?= e(url('mahasiswa/nilai.php')) ?>" class="va-nav-link <?= $isActive('/mahasiswa/nilai.php') ?>">
            <i class="bi bi-clipboard-data"></i> Transkrip Nilai
        </a>
        <a href="<?= e(url('mahasiswa/dokumen.php')) ?>" class="va-nav-link <?= $isActive('/mahasiswa/dokumen.php') ?>">
            <i class="bi bi-cloud-arrow-up"></i> Dokumen
        </a>
    <?php endif; ?>

    <!-- Referensi Terlipat -->
    <button class="va-nav-link va-nav-toggle mt-1" type="button" data-bs-toggle="collapse" data-bs-target="#navRefList" aria-expanded="false">
        <i class="bi bi-folder2"></i> Lainnya
        <i class="bi bi-chevron-down ms-auto" style="font-size:0.7rem;"></i>
    </button>
    <div class="collapse va-nav-sub" id="navRefList">
        <a href="<?= e(url('security-lab/vulnerability-testing.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/vulnerability-testing.php') ?>">Matriks Progres</a>
        <a href="<?= e(url('security-lab/security-logs.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/security-logs.php') ?>">Security Logs</a>
        <a href="<?= e(url('security-lab/supply-chain.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/supply-chain.php') ?>">Supply Chain (A03)</a>
        <a href="<?= e(url('security-lab/exception-demo.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/exception-demo.php') ?>">Exception Lab (A10)</a>
        <a href="<?= e(url('security-lab/documentation.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/documentation.php') ?>">Dokumentasi</a>
        <?php if (in_array($role, ['admin', 'dosen'], true)): ?>
            <a href="<?= e(url('security-lab/settings.php')) ?>" class="va-nav-link <?= $isActive('/security-lab/settings.php') ?>">Konfigurasi Lab</a>
        <?php endif; ?>
    </div>
</aside>
