<?php
/**
 * Command Injection & PHP OS Functions Practical Lab (Isolated Environment)
 * Covers: exec(), shell_exec(), system(), passthru()
 * Uses a strictly isolated, non-destructive demonstration environment
 * (no arbitrary OS shell, no persistent backdoor, no remote host access).
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$hostInput = '';
$selectedFunc = 'shell_exec';
$constructedCmd = null;
$resultLines = [];
$injectionDetected = false;
$funcMeta = [
    'exec' => [
        'signature' => 'exec(string $command, array &$output = null, int &$result_code = null): string|false',
        'behavior'  => 'Menjalankan perintah dan mengembalikan baris terakhir output; seluruh baris disimpan pada parameter array $output.',
    ],
    'shell_exec' => [
        'signature' => 'shell_exec(string $command): string|false|null',
        'behavior'  => 'Menjalankan perintah melalui shell dan mengembalikan seluruh output sebagai satu string penuh.',
    ],
    'system' => [
        'signature' => 'system(string $command, int &$result_code = null): string|false',
        'behavior'  => 'Menjalankan perintah dan langsung mencetak output ke response HTTP/stdout sambil mengembalikan baris terakhir.',
    ],
    'passthru' => [
        'signature' => 'passthru(string $command, int &$result_code = null): ?bool',
        'behavior'  => 'Menjalankan perintah dan meneruskan output mentah (termasuk data biner) langsung ke browser/output buffer.',
    ],
];

// Isolated non-destructive demonstration command table
$demoNodes = [
    'portal-local' => 'Reply from 127.0.0.1: bytes=32 time=1ms TTL=128 [portal-local ONLINE]',
    'db-local'     => 'Reply from 127.0.0.1: bytes=32 time=2ms TTL=128 [db-local ONLINE]',
    '127.0.0.1'    => 'Reply from 127.0.0.1: bytes=32 time<1ms TTL=128 [localhost ONLINE]',
];

$safeDemoCommands = [
    'whoami'   => 'lab-sandbox\\vulnacad-demo-user (isolated)',
    'hostname' => 'vulnacad-lab-sandbox.local',
    'date'     => date('Y-m-d H:i:s T'),
    'id'       => 'uid=1001(lab-demo) gid=1001(lab-sandbox) groups=1001(lab-sandbox)',
    'status'   => 'Sandbox Diagnostics Node: HEALTHY | Scope: localhost-only',
    'version'  => 'PHP ' . PHP_VERSION . ' | VulnAcad Isolated Lab v' . APP_VERSION,
    'dir'      => "pengumuman.txt\nbackup_catatan_lab.txt\ninternal_lab_config.txt",
    'ls'       => "pengumuman.txt  backup_catatan_lab.txt  internal_lab_config.txt",
];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $hostInput = trim((string)($_POST['target_host'] ?? ''));
    $reqFunc = (string)($_POST['php_func'] ?? 'shell_exec');
    $selectedFunc = array_key_exists($reqFunc, $funcMeta) ? $reqFunc : 'shell_exec';

    if ($hostInput !== '') {
        // Show the exact unsafe command string that would be passed to the chosen PHP function
        $constructedCmd = $selectedFunc . '("ping -n 1 ' . $hostInput . '");';

        // Isolated delimiter parser demonstrating how command separators (; && || |) inject secondary commands
        $segments = preg_split('/\s*(?:;|&&|\|\||\|)\s*/', $hostInput);
        $primary = trim((string)($segments[0] ?? ''));

        $resultLines[] = '[ISOLATED LAB] Target utama: ping -n 1 ' . $primary;
        $resultLines[] = $demoNodes[$primary] ?? ('Ping request could not find host "' . $primary . '" in isolated lab catalog.');

        if (count($segments) > 1) {
            $injectionDetected = true;
            for ($i = 1; $i < count($segments); $i++) {
                $token = trim((string)$segments[$i]);
                if ($token === '') {
                    continue;
                }
                $key = strtolower(strtok($token, " \t"));
                if (isset($safeDemoCommands[$key])) {
                    $resultLines[] = '';
                    $resultLines[] = '[INJECTED DEMO CMD #' . $i . ': ' . $token . ']';
                    $resultLines[] = $safeDemoCommands[$key];
                } else {
                    $resultLines[] = '';
                    $resultLines[] = '[INJECTED TOKEN #' . $i . ': ' . $token . ']';
                    $resultLines[] = 'Perintah non-katalog diblokir oleh sandbox lab (gunakan perintah demonstrasi aman: whoami, hostname, date, id, status, version, ls).';
                }
            }
        }
    }
}

$mitigationCode = <<<'PHP'
// MITIGASI: Hindari shell execution dengan input mentah.
// 1. Gunakan allowlist ketat untuk nilai target.
$allowedTargets = ['portal-local' => '127.0.0.1', 'db-local' => '127.0.0.1'];
if (!isset($allowedTargets[$input])) {
    http_response_code(400);
    exit('Target tidak valid.');
}

// 2. Jika terpaksa memanggil utilitas sistem, validasi format & gunakan escapeshellarg():
$safeHost = escapeshellarg($allowedTargets[$input]);
// Lebih disarankan: gunakan fungsi native PHP seperti fsockopen() / stream_socket_client()
PHP;

$pageTitle = 'Command Injection & PHP OS Functions — Practical Lab';
include APP_ROOT . '/includes/header.php';
?>

<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
    <div class="d-flex align-items-center gap-2 flex-wrap">
        <h5 class="fw-bold text-dark mb-0">Command Injection &amp; PHP OS Functions</h5>
        <span class="va-badge va-badge-critical">CRITICAL</span>
        <span class="small text-muted">Isolated Sandbox</span>
    </div>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="btn btn-outline-primary btn-sm">
        <i class="bi bi-arrow-left me-1"></i> Daftar Lab
    </a>
</div>

<!-- Fokus Utama: Form Pengujian & Hasil Respons -->
<div class="row g-4 mb-4">
    <div class="col-lg-5">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-sliders2"></i> Pengujian Diagnostik</div>
            <form method="POST">
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Fungsi PHP yang Dianalisis</label>
                    <select name="php_func" class="form-select form-select-sm font-monospace">
                        <?php foreach (array_keys($funcMeta) as $fn): ?>
                            <option value="<?= e($fn) ?>" <?= $selectedFunc === $fn ? 'selected' : '' ?>><?= e($fn) ?>()</option>
                        <?php endforeach; ?>
                    </select>
                </div>
                <div class="mb-3">
                    <label class="form-label small fw-semibold">Target Host / Layanan</label>
                    <input type="text" id="cmdTarget" name="target_host" class="form-control font-monospace"
                           value="<?= e($hostInput ?: 'portal-local') ?>" placeholder="portal-local && whoami" required>
                    <div class="form-text">Perintah demo sandbox: <code>whoami</code>, <code>hostname</code>, <code>date</code>, <code>id</code>, <code>status</code>, <code>version</code>, <code>ls</code>.</div>
                </div>
                <div class="d-flex flex-wrap gap-1 mb-3">
                    <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#cmdTarget" data-fill-value="portal-local">Normal</button>
                    <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#cmdTarget" data-fill-value="portal-local && whoami">&amp;&amp; whoami</button>
                    <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#cmdTarget" data-fill-value="127.0.0.1 ; hostname ; date">; hostname ; date</button>
                    <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#cmdTarget" data-fill-value="db-local | ls">| ls</button>
                </div>
                <button type="submit" class="btn btn-primary btn-sm w-100">
                    <i class="bi bi-play-fill me-1"></i> Jalankan Pengujian Terisolasi
                </button>
            </form>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-terminal-fill"></i> Hasil Respons</div>
            <?php if ($constructedCmd !== null): ?>
                <?php if ($injectionDetected): ?>
                    <div class="alert alert-danger py-2 small mb-3">
                        <i class="bi bi-exclamation-triangle-fill me-1"></i>
                        <strong>Command Injection Teramati:</strong> Operator pemisah perintah berhasil menyisipkan perintah tambahan pada pemanggilan <code><?= e($selectedFunc) ?>()</code>.
                    </div>
                <?php endif; ?>
                <div class="va-output-panel mb-3">
                    <div class="va-output-header">
                        <span>CONSTRUCTED PHP CALL</span>
                        <span class="text-warning"><?= e($selectedFunc) ?>()</span>
                    </div>
                    <div class="va-output-body">
                        <pre><code class="language-php"><?= e($constructedCmd) ?></code></pre>
                    </div>
                </div>
                <div class="va-output-panel">
                    <div class="va-output-header">
                        <span>ISOLATED SANDBOX OUTPUT</span>
                        <span>Non-Destructive</span>
                    </div>
                    <div class="va-output-body">
                        <pre><code class="language-bash"><?= e(implode("\n", $resultLines)) ?></code></pre>
                    </div>
                </div>
            <?php else: ?>
                <p class="small text-muted mb-0">Pilih fungsi PHP dan masukkan target host (atau contoh payload) lalu klik <strong>Jalankan Pengujian Terisolasi</strong> untuk melihat pemanggilan fungsi dan outputnya.</p>
            <?php endif; ?>
        </div>
    </div>
</div>

<!-- Materi & Mitigasi Terlipat Rapi -->
<div class="d-flex flex-column gap-3">
    <details class="va-details">
        <summary><span><i class="bi bi-info-circle text-info me-2"></i>Penjelasan Fungsi PHP (exec, shell_exec, system, passthru) &amp; Tujuan</span></summary>
        <div class="va-details-body small text-secondary">
            <p class="mb-3" style="line-height:1.65;">
                Command Injection terjadi saat input pengguna digabungkan langsung ke perintah shell pada fungsi PHP berikut:
            </p>
            <table class="table table-sm mb-3">
                <thead><tr><th>Fungsi PHP</th><th>Karakteristik Output</th></tr></thead>
                <tbody>
                    <?php foreach ($funcMeta as $fn => $info): ?>
                    <tr><td><code><?= e($fn) ?>()</code></td><td class="text-muted"><?= e($info['behavior']) ?></td></tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
            <div class="text-muted">Batas Keamanan Lab: Menggunakan sandbox terisolasi non-destruktif tanpa shell bebas atau akses host.</div>
        </div>
    </details>

    <details class="va-details">
        <summary><span><i class="bi bi-shield-check text-success me-2"></i>Mengapa Rentan &amp; Rekomendasi Mitigasi</span></summary>
        <div class="va-details-body small text-secondary">
            <p class="mb-3" style="line-height:1.65;">
                Penggabungan langsung input pengguna ke string perintah memungkinkan metakarakter (<code>;</code>, <code>&amp;&amp;</code>, <code>|</code>) mengeksekusi perintah tambahan. Hindari fungsi shell bila tersedia API PHP native; jika terpaksa, gunakan allowlist ketat dan <code>escapeshellarg()</code>.
            </p>
            <div class="va-code-block">
                <pre><code class="language-php"><?= e($mitigationCode) ?></code></pre>
            </div>
        </div>
    </details>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
