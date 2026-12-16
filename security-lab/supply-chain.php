<?php
/**
 * A03:2025 - Software Supply Chain Failures Lab Module
 * Displays component manifest, computes live SHA-256 checksums of local vendor-sim files,
 * and allows safely simulating a harmless file comment change to test integrity detection.
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$simFileRel = 'assets/vendor-sim/table-export-sim.js';
$simFileAbs = APP_ROOT . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $simFileRel);
$originalContent = <<<'JS'
/**
 * VulnAcad Local Lab Component: Table Export Helper v0.9.4-unverified
 * Pure local educational asset for A03 Supply Chain Integrity demonstration.
 */
(function () {
    window.VulnAcadTableExport = {
        version: '0.9.4-beta',
        exportCsv: function (tableId) {
            var table = document.getElementById(tableId);
            if (!table) return '';
            return table.rows.length + ' rows ready';
        }
    };
})();
JS . "\n";

// Handle safe local tampering / restore simulation
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!verify_csrf()) {
        set_flash('danger', 'Token CSRF tidak valid.');
        redirect('security-lab/supply-chain.php');
    }

    $action = $_POST['action'] ?? '';
    if ($action === 'simulate_tamper' && is_file($simFileAbs)) {
        $tampered = $originalContent . "// [SIMULASI LAB A03] Perubahan file komponen tanpa verifikasi checksum pada " . date('H:i:s') . "\n";
        file_put_contents($simFileAbs, $tampered);
        log_security_event('SUPPLY_CHAIN_FILE_MODIFIED', 'CRITICAL', 'A03:2025', "Perubahan integritas terdeteksi pada {$simFileRel}.", true);
        set_flash('warning', 'Simulasi perubahan file komponen lokal selesai. Amati perbedaan SHA-256 pada tabel manifest.');
    } elseif ($action === 'restore_original') {
        file_put_contents($simFileAbs, $originalContent);
        log_security_event('SUPPLY_CHAIN_FILE_RESTORED', 'INFO', 'A03:2025', "File komponen {$simFileRel} dipulihkan ke versi asli.");
        set_flash('success', 'File komponen simulasi telah dipulihkan ke isi asli.');
    }
    redirect('security-lab/supply-chain.php');
}

$components = $db->query('SELECT * FROM component_manifest ORDER BY id ASC')->fetchAll();
$evaluated = [];
$tamperedDetected = false;

foreach ($components as $c) {
    $liveHash = $c['actual_sha256'];
    $isLocal = strpos($c['file_path'], 'assets/vendor-sim/') === 0;
    if ($isLocal) {
        $abs = APP_ROOT . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $c['file_path']);
        if (is_file($abs)) {
            $liveHash = hash_file('sha256', $abs);
        }
    }
    $hashMatch = hash_equals(strtolower((string)$c['expected_sha256']), strtolower((string)$liveHash));
    if (!$hashMatch) {
        $tamperedDetected = true;
    }
    $c['live_sha256'] = $liveHash;
    $c['hash_match'] = $hashMatch;
    $c['load_allowed'] = true;
    $evaluated[] = $c;
}

$pageTitle = 'A03:2025 — Software Supply Chain & Manifest';
include APP_ROOT . '/includes/header.php';
?>

<div class="va-card p-4 mb-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <div>
            <h6 class="fw-bold mb-1"><i class="bi bi-boxes me-2 text-primary"></i>Manifest Komponen &amp; Verifikasi Integritas SHA-256</h6>
            <small class="text-muted">Membandingkan komponen terverifikasi vs tidak terverifikasi serta dampak perubahan berkas tanpa validasi checksum.</small>
        </div>
        <div class="d-flex gap-2">
            <form method="POST" class="d-inline">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="simulate_tamper">
                <button type="submit" class="btn btn-outline-danger btn-sm">
                    <i class="bi bi-pencil-square me-1"></i> Simulasikan Perubahan File Komponen
                </button>
            </form>
            <form method="POST" class="d-inline">
                <?= csrf_field() ?>
                <input type="hidden" name="action" value="restore_original">
                <button type="submit" class="btn btn-outline-success btn-sm">
                    <i class="bi bi-arrow-counterclockwise me-1"></i> Pulihkan File Asli
                </button>
            </form>
        </div>
    </div>

    <?php if ($tamperedDetected): ?>
        <div class="alert alert-danger small">
            <i class="bi bi-exclamation-triangle-fill me-1"></i>
            <strong>Ketidakcocokan Checksum Terdeteksi:</strong> Perubahan pada file komponen lokal terdeteksi, namun aplikasi tetap memuat komponen tanpa verifikasi SHA-256 (perilaku rentan A03:2025).
        </div>
    <?php endif; ?>

    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead>
                <tr>
                    <th>Komponen &amp; Vendor</th>
                    <th>Versi</th>
                    <th>Status Vendor</th>
                    <th>Integritas SHA-256</th>
                    <th class="text-center">Keputusan Loader</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($evaluated as $comp): ?>
                <tr>
                    <td>
                        <div class="fw-semibold small"><?= e($comp['component_name']) ?></div>
                        <small class="text-muted"><?= e($comp['vendor']) ?> &bull; <code><?= e($comp['file_path']) ?></code></small>
                    </td>
                    <td><span class="badge bg-light text-dark border"><?= e($comp['version']) ?></span></td>
                    <td>
                        <?php if ((int)$comp['is_verified'] === 1): ?>
                            <span class="badge bg-success">Terverifikasi</span>
                        <?php else: ?>
                            <span class="badge bg-warning text-dark">Tidak Terverifikasi</span>
                        <?php endif; ?>
                    </td>
                    <td class="small font-monospace">
                        <div>Expected: <?= e(substr($comp['expected_sha256'], 0, 16)) ?>...</div>
                        <div class="<?= $comp['hash_match'] ? 'text-success' : 'text-danger fw-bold' ?>">
                            Actual:&nbsp;&nbsp; <?= e(substr((string)$comp['live_sha256'], 0, 16)) ?>...
                            <?= $comp['hash_match'] ? '(MATCH)' : '(MISMATCH!)' ?>
                        </div>
                    </td>
                    <td class="text-center">
                        <?php if ($comp['load_allowed']): ?>
                            <span class="badge <?= $comp['hash_match'] && (int)$comp['is_verified'] === 1 ? 'bg-primary' : 'bg-danger' ?>">
                                Dimuat
                            </span>
                        <?php else: ?>
                            <span class="badge bg-dark">Diblokir (Aman)</span>
                        <?php endif; ?>
                    </td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<div class="va-card p-4">
    <h6 class="fw-bold mb-2"><i class="bi bi-journal-check me-2 text-primary"></i>Dokumentasi Pembaruan &amp; Pengelolaan Dependensi</h6>
    <ul class="small text-secondary mb-0">
        <li>Gunakan dependensi seminimal mungkin dan catat seluruh versi pada tabel <code>component_manifest</code>.</li>
        <li>Setiap pembaruan komponen wajib melalui verifikasi hash SHA-256 (Subresource Integrity / checksum file lokal) sebelum dirilis.</li>
        <li>Hentikan penggunaan komponen versi beta/unverified dan lakukan audit berkala terhadap perubahan berkas aset.</li>
    </ul>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
