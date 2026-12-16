<?php
require_once __DIR__ . '/../config/app.php';
require_login();

$labModules = get_lab_modules_catalog();

$pageTitle = 'Daftar Lab Vulnerability';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div>
            <h6 class="fw-semibold text-dark mb-0">Modul Pengujian Keamanan Web (<?= count($labModules) ?> Target)</h6>
            <small class="text-muted">Pilih target untuk langsung melakukan pengujian vulnerability secara lokal.</small>
        </div>
        <a href="<?= e(url('security-lab/vulnerability-testing.php')) ?>" class="btn btn-outline-primary btn-sm">
            Matriks Progres
        </a>
    </div>

    <div class="table-responsive">
        <table class="table table-hover align-middle mb-0">
            <thead>
                <tr>
                    <th>Modul Vulnerability</th>
                    <th>OWASP</th>
                    <th>Risiko</th>
                    <th>Endpoint Terkait</th>
                    <th class="text-end">Aksi</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($labModules as $mod):
                    $sevBadge = $mod['severity'] === 'CRITICAL' ? 'va-badge-critical' : ($mod['severity'] === 'HIGH' ? 'va-badge-high' : 'va-badge-medium');
                ?>
                <tr>
                    <td>
                        <div class="fw-semibold text-dark small">
                            <i class="bi <?= e($mod['icon']) ?> me-2 text-info"></i><?= e($mod['title']) ?>
                        </div>
                        <div class="text-muted" style="font-size:0.76rem;"><?= e($mod['summary']) ?></div>
                    </td>
                    <td class="small text-nowrap"><code><?= e($mod['owasp']) ?></code></td>
                    <td><span class="va-badge <?= $sevBadge ?>"><?= e($mod['severity']) ?></span></td>
                    <td class="small text-muted"><?= e($mod['related_app']) ?></td>
                    <td class="text-end">
                        <a href="<?= e(url($mod['endpoint'])) ?>" class="btn btn-primary btn-sm text-nowrap">
                            Buka Lab
                        </a>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
