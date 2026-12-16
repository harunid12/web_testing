<?php
/**
 * A10:2025 - Mishandling of Exceptional Conditions Lab Module
 * Live lab behavior:
 *  - Verbose DB error leakage (stack/file/SQLState exposed)
 *  - Multi-step database operation without transaction rollback (partial write)
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();
$user = current_user();
$demoOutput = null;
$demoTitle = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $scenario = (string)($_POST['scenario'] ?? '');

    if ($scenario === 'db_error') {
        $demoTitle = 'VERBOSE DATABASE EXCEPTION';
        try {
            // Intentional invalid SQL column to trigger PDOException
            $db->query('SELECT kolom_tidak_ada FROM mahasiswa LIMIT 1');
        } catch (PDOException $e) {
            $demoOutput = "Uncaught-style Verbose Error (Exposed):\n"
                . "Message  : " . $e->getMessage() . "\n"
                . "File     : " . $e->getFile() . " (Line " . $e->getLine() . ")\n"
                . "SQL State: " . $e->getCode();
        }
    }

    if ($scenario === 'transaction_failure') {
        $demoTitle = 'PARTIAL WRITE WITHOUT ROLLBACK';
        $marker = 'Simulasi Transaksi ' . date('H:i:s');
        try {
            $ins = $db->prepare('INSERT INTO komentar (user_id, context_type, context_id, isi_komentar) VALUES (?, "dashboard", 0, ?)');
            $ins->execute([$user['id'], '[A10 Partial Write Lab] ' . $marker]);
            throw new RuntimeException('Simulasi kegagalan langkah kedua tanpa PDO beginTransaction()/rollBack().');
        } catch (Throwable $e) {
            $demoOutput = "Exception pada langkah kedua: " . $e->getMessage() . "\n"
                . "Dampak: Tanpa transaksi atomic (beginTransaction/rollBack), data pada langkah pertama tetap tersimpan secara parsial di tabel komentar.";
        }
    }
}

$mitigationCode = <<<'PHP'
// MITIGASI: Gunakan try-catch + PDO Transaction Rollback + Pesan Error Generik
try {
    $db->beginTransaction();
    // langkah 1 & langkah 2 ...
    $db->commit();
} catch (Throwable $e) {
    if ($db->inTransaction()) {
        $db->rollBack();
    }
    error_log($e->getMessage()); // Catat di log internal saja
    http_response_code(500);
    echo 'Terjadi kesalahan internal. Silakan coba lagi.';
}
PHP;

$pageTitle = 'A10:2025 — Exceptional Conditions & Transaction Lab';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4 mb-4">
    <div class="col-lg-6">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-exclamation-octagon"></i> 1. Uji Kebocoran Error Database</div>
            <p class="small text-secondary mb-3">
                Memicu <code>PDOException</code> secara langsung untuk mengamati kebocoran pesan SQL, path file server, dan nomor baris kepada pengguna.
            </p>
            <form method="POST">
                <input type="hidden" name="scenario" value="db_error">
                <button type="submit" class="btn btn-primary btn-sm">
                    <i class="bi bi-play-fill me-1"></i> Picu Error Database
                </button>
            </form>
        </div>
    </div>

    <div class="col-lg-6">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-arrow-repeat"></i> 2. Uji Kegagalan Transaksi Tanpa Rollback</div>
            <p class="small text-secondary mb-3">
                Memicu kegagalan di tengah operasi multi-langkah tanpa <code>beginTransaction()</code> / <code>rollBack()</code> sehingga meninggalkan data parsial di database.
            </p>
            <form method="POST">
                <input type="hidden" name="scenario" value="transaction_failure">
                <button type="submit" class="btn btn-outline-danger btn-sm">
                    <i class="bi bi-play-fill me-1"></i> Picu Kegagalan Transaksi
                </button>
            </form>
        </div>
    </div>
</div>

<?php if ($demoOutput !== null): ?>
<div class="va-card p-4 mb-4">
    <div class="va-section-header"><i class="bi bi-terminal-fill"></i> Hasil Respons Aplikasi</div>
    <div class="va-output-panel">
        <div class="va-output-header">
            <span><?= e($demoTitle) ?></span>
            <span class="text-danger">Vulnerable Behavior</span>
        </div>
        <div class="va-output-body">
            <pre><code class="language-none"><?= e($demoOutput) ?></code></pre>
        </div>
    </div>
</div>
<?php endif; ?>

<div class="va-card p-4">
    <div class="va-section-header"><i class="bi bi-shield-check text-success"></i> Rekomendasi Mitigasi</div>
    <div class="va-code-block">
        <pre><code class="language-php"><?= e($mitigationCode) ?></code></pre>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
