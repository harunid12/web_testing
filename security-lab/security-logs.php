<?php
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$severity = trim((string)($_GET['severity'] ?? ''));
$onlyAlerts = isset($_GET['alerts']) && $_GET['alerts'] === '1';

$sql = 'SELECT * FROM security_logs WHERE 1=1';
$params = [];
if (in_array($severity, ['INFO', 'WARNING', 'HIGH', 'CRITICAL'], true)) {
    $sql .= ' AND severity = :sev';
    $params[':sev'] = $severity;
}
if ($onlyAlerts) {
    $sql .= ' AND is_alert = 1';
}
$sql .= ' ORDER BY created_at DESC LIMIT 100';

$stmt = $db->prepare($sql);
$stmt->execute($params);
$logs = $stmt->fetchAll();

$recentAlerts = (int)$db->query('SELECT COUNT(*) FROM security_logs WHERE is_alert = 1 AND created_at >= (NOW() - INTERVAL 24 HOUR)')->fetchColumn();

$pageTitle = 'Security Logs & Alerting Monitor';
include APP_ROOT . '/includes/header.php';
?>

<?php if ($recentAlerts > 0): ?>
<div class="alert alert-danger d-flex align-items-center justify-content-between shadow-sm">
    <div>
        <i class="bi bi-bell-fill me-2"></i>
        <strong>Peringatan Keamanan Terdeteksi:</strong> Terdapat <strong><?= $recentAlerts ?></strong> aktivitas mencurigakan dalam 24 jam terakhir.
    </div>
    <a href="<?= e(url('security-lab/security-logs.php?alerts=1')) ?>" class="btn btn-danger btn-sm">Tampilkan Alert Saja</a>
</div>
<?php endif; ?>

<div class="alert alert-warning small">
    <i class="bi bi-info-circle me-1"></i>
    Pada lingkungan <strong>Vulnerable Lab</strong>, sebagian besar kejadian keamanan pada skenario mahasiswa (login gagal, akses tanpa izin, perubahan data) sengaja tidak dicatat untuk mendemonstrasikan <strong>A09:2025 Security Logging and Alerting Failures</strong>, sementara aksi administrasi konfigurasi lab tetap dicatat pada audit log di bawah ini.
</div>

<div class="va-card p-4">
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
        <h6 class="fw-bold mb-0"><i class="bi bi-activity me-2 text-primary"></i>Audit Log Aktivitas Keamanan (100 Terbaru)</h6>
        <form method="GET" class="d-flex flex-wrap gap-2 align-items-center">
            <select name="severity" class="form-select form-select-sm" style="width:auto;">
                <option value="">Semua Severity</option>
                <option value="INFO" <?= $severity === 'INFO' ? 'selected' : '' ?>>INFO</option>
                <option value="WARNING" <?= $severity === 'WARNING' ? 'selected' : '' ?>>WARNING</option>
                <option value="HIGH" <?= $severity === 'HIGH' ? 'selected' : '' ?>>HIGH</option>
                <option value="CRITICAL" <?= $severity === 'CRITICAL' ? 'selected' : '' ?>>CRITICAL</option>
            </select>
            <div class="form-check form-check-inline mb-0">
                <input class="form-check-input" type="checkbox" name="alerts" value="1" id="onlyAlerts" <?= $onlyAlerts ? 'checked' : '' ?>>
                <label class="form-check-label small" for="onlyAlerts">Alert Saja</label>
            </div>
            <button type="submit" class="btn btn-primary btn-sm">Filter</button>
            <a href="<?= e(url('security-lab/security-logs.php')) ?>" class="btn btn-outline-secondary btn-sm">Reset</a>
        </form>
    </div>

    <div class="table-responsive">
        <table class="table table-hover table-sm align-middle mb-0">
            <thead>
                <tr>
                    <th>Waktu</th>
                    <th>Severity</th>
                    <th>OWASP</th>
                    <th>Event</th>
                    <th>Pengguna</th>
                    <th>IP &amp; Endpoint</th>
                    <th>Detail</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($logs as $l):
                    $sevBadge = match ($l['severity']) {
                        'CRITICAL' => 'bg-danger',
                        'HIGH'     => 'bg-danger bg-opacity-75',
                        'WARNING'  => 'bg-warning text-dark',
                        default    => 'bg-info text-dark',
                    };
                ?>
                <tr class="<?= (int)$l['is_alert'] === 1 ? 'table-danger bg-opacity-10' : '' ?>">
                    <td class="small text-nowrap"><?= e($l['created_at']) ?></td>
                    <td>
                        <span class="badge <?= $sevBadge ?>"><?= e($l['severity']) ?></span>
                        <?php if ((int)$l['is_alert'] === 1): ?>
                            <span class="badge bg-dark ms-1">ALERT</span>
                        <?php endif; ?>
                    </td>
                    <td class="small"><?= e($l['owasp_code'] ?: '-') ?></td>
                    <td class="fw-semibold small"><?= e($l['event_type']) ?></td>
                    <td class="small"><?= e($l['username'] ?: 'guest') ?></td>
                    <td class="small">
                        <div><code><?= e($l['ip_address']) ?></code></div>
                        <small class="text-muted"><?= e($l['endpoint']) ?></small>
                    </td>
                    <td class="small"><?= e($l['details']) ?></td>
                </tr>
                <?php endforeach; ?>
                <?php if (empty($logs)): ?>
                    <tr><td colspan="7" class="text-center text-muted py-4">Belum ada catatan log untuk filter ini.</td></tr>
                <?php endif; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
