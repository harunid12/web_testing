<?php
require_once __DIR__ . '/../config/app.php';
require_login();

$catalog = get_owasp_catalog();

$pageTitle = 'OWASP Top 10:2025 Overview';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-4 mb-4">
    <h6 class="fw-bold mb-2"><i class="bi bi-shield-shaded me-2 text-primary"></i>Kerangka Pembelajaran OWASP Top 10:2025</h6>
    <p class="small text-muted mb-0">
        Setiap kategori OWASP Top 10:2025 di bawah ini diimplementasikan secara nyata pada aplikasi laboratorium lokal <strong>VulnAcad</strong> agar mahasiswa dapat melakukan pengujian langsung, mengamati dampaknya, dan mempelajari langkah mitigasi.
    </p>
</div>

<div class="row g-3">
    <?php foreach ($catalog as $item): ?>
    <div class="col-md-6">
        <div class="va-card p-3 h-100">
            <div class="d-flex justify-content-between align-items-start mb-2">
                <div>
                    <span class="badge bg-primary me-1"><?= e($item['code']) ?></span>
                    <strong class="text-dark"><?= e($item['name']) ?></strong>
                </div>
                <span class="badge bg-success bg-opacity-10 text-success"><?= e($item['status']) ?></span>
            </div>
            <p class="small text-secondary mb-2"><?= e($item['short_desc']) ?></p>
            <div class="small text-muted mb-3">
                <i class="bi bi-link-45deg me-1"></i><strong>Fitur Terkait:</strong> <?= e($item['related_features']) ?>
            </div>
            <a href="<?= e(url($item['test_url'])) ?>" class="btn btn-outline-primary btn-sm">
                <i class="bi bi-box-arrow-up-right me-1"></i> Buka Fitur Terkait
            </a>
        </div>
    </div>
    <?php endforeach; ?>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
