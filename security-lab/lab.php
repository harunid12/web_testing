<?php
/**
 * VulnAcad Structured Practical Vulnerability Lab Modules
 * Covers: sqli, xss, bac, upload, traversal, auth, session
 * Each module provides:
 *  1. Penjelasan singkat
 *  2. Tujuan pengujian
 *  3. Form atau halaman pengujian interaktif
 *  4. Hasil respons aplikasi (dengan syntax highlighting)
 *  5. Penjelasan mengapa perilaku tersebut merupakan vulnerability
 *  6. Rekomendasi mitigasi
 */
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/upload_handler.php';
require_login();

$db = get_db();
$user = current_user();
$catalog = get_lab_modules_catalog();

$module = (string)($_GET['module'] ?? 'sqli');
$supported = ['sqli', 'xss', 'bac', 'upload', 'traversal', 'auth', 'session'];
if (!in_array($module, $supported, true)) {
    $module = 'sqli';
}
$meta = $catalog[$module];

// Per-module runtime state
$responseData = null;
$rawSqlExecuted = null;
$sqlError = null;
$sqliRows = [];
$sqliInput = '';

$xssReflectedInput = '';
$xssStoredList = [];

$bacTargetId = 1;
$bacStudent = null;
$bacGrades = [];

$uploadFeedback = null;
$recentDocs = [];

$traversalInput = 'pengumuman.txt';
$traversalResolved = null;
$traversalContent = null;
$traversalStatus = null;

$authTestUser = '';
$authTestResult = null;
$authAttemptCount = (int)($_SESSION['lab_auth_attempts'] ?? 0);

$sessionTestOutput = null;

// -------------------------------------------------------------------------
// Module Execution Logic (Live Local Lab Behavior)
// -------------------------------------------------------------------------
if ($module === 'sqli') {
    $sqliInput = (string)($_GET['q'] ?? '');
    if ($sqliInput !== '') {
        // Deliberately concatenated SQL query against local lab database
        $rawSqlExecuted = "SELECT id, nim, nama, email, program_studi, semester FROM mahasiswa WHERE nim LIKE '%" . $sqliInput . "%' OR nama LIKE '%" . $sqliInput . "%' ORDER BY id ASC";
        try {
            $sqliRows = $db->query($rawSqlExecuted)->fetchAll();
        } catch (PDOException $e) {
            $sqlError = $e->getMessage();
        }
    }
} elseif ($module === 'xss') {
    $xssReflectedInput = (string)($_GET['keyword'] ?? '');
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['xss_comment'])) {
        $commentText = trim((string)$_POST['xss_comment']);
        if ($commentText !== '') {
            $ins = $db->prepare('INSERT INTO komentar (user_id, context_type, context_id, isi_komentar) VALUES (?, "dashboard", 0, ?)');
            $ins->execute([$user['id'], $commentText]);
            set_flash('info', 'Komentar tersimpan ke database tanpa sanitasi HTML.');
            redirect('security-lab/lab.php?module=xss');
        }
    }
    $xssStoredList = $db->query(
        'SELECT k.id, k.isi_komentar, k.created_at, u.full_name, u.role
         FROM komentar k JOIN users u ON u.id = k.user_id
         WHERE k.context_type = "dashboard"
         ORDER BY k.created_at DESC LIMIT 6'
    )->fetchAll();
} elseif ($module === 'bac') {
    $ownMhs = get_current_mahasiswa();
    $defaultId = $ownMhs ? (int)$ownMhs['id'] : 1;
    $bacTargetId = isset($_GET['target_id']) ? (int)$_GET['target_id'] : $defaultId;
    if ($bacTargetId <= 0) {
        $bacTargetId = 1;
    }

    // Deliberately omits ownership / role check on server side (IDOR)
    $st = $db->prepare('SELECT * FROM mahasiswa WHERE id = ? LIMIT 1');
    $st->execute([$bacTargetId]);
    $bacStudent = $st->fetch() ?: null;

    if ($bacStudent) {
        $gSt = $db->prepare(
            'SELECT mk.kode_mk, mk.nama_mk, n.nilai_akhir, n.grade
             FROM nilai n JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
             WHERE n.mahasiswa_id = ?'
        );
        $gSt->execute([$bacTargetId]);
        $bacGrades = $gSt->fetchAll();
    }
} elseif ($module === 'upload') {
    $ownMhs = get_current_mahasiswa();
    $mhsId = $ownMhs ? (int)$ownMhs['id'] : 1;

    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['dokumen'])) {
        $uploadFeedback = vulnerable_upload_document($_FILES['dokumen'], $_POST, $mhsId, $user['id']);
        $uploadFeedback['client_name'] = (string)($_FILES['dokumen']['name'] ?? '');
        $uploadFeedback['client_mime'] = (string)($_FILES['dokumen']['type'] ?? '');
        $uploadFeedback['size'] = (int)($_FILES['dokumen']['size'] ?? 0);
    }

    $recentDocs = $db->query(
        'SELECT id, judul, file_name, stored_name, mime_type, file_size, sha256_hash, is_verified, uploaded_at
         FROM dokumen ORDER BY uploaded_at DESC LIMIT 8'
    )->fetchAll();
} elseif ($module === 'traversal') {
    $traversalInput = (string)($_GET['file'] ?? 'pengumuman.txt');
    $sandboxRoot = realpath(APP_ROOT . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'sample-public');
    $publicDir   = $sandboxRoot ? $sandboxRoot . DIRECTORY_SEPARATOR . 'public' : '';

    // Naive path concatenation (deliberately vulnerable to ../ inside lab sandbox)
    $requestedPath = $publicDir . DIRECTORY_SEPARATOR . $traversalInput;
    $resolved = realpath($requestedPath);
    $traversalResolved = $requestedPath;

    if ($resolved && $sandboxRoot && strpos($resolved, $sandboxRoot) === 0 && is_file($resolved)) {
        $traversalContent = file_get_contents($resolved);
        $isOutsidePublic = ($publicDir && strpos($resolved, realpath($publicDir)) !== 0);
        $traversalStatus = $isOutsidePublic
            ? ['type' => 'danger', 'text' => 'PATH TRAVERSAL BERHASIL: Berkas di luar direktori public/ berhasil dibaca dalam sandbox laboratorium!']
            : ['type' => 'info', 'text' => 'Berkas normal dalam direktori public/ berhasil dibaca.'];
    } elseif ($resolved && $sandboxRoot && strpos($resolved, $sandboxRoot) !== 0) {
        $traversalStatus = ['type' => 'warning', 'text' => 'Lab Safety Boundary: Percobaan keluar dari direktori sandbox uploads/sample-public/ terdeteksi dan dibatasi agar sistem host tetap aman.'];
    } else {
        $traversalStatus = ['type' => 'warning', 'text' => 'Berkas tidak ditemukan pada path: ' . $requestedPath];
    }
} elseif ($module === 'auth') {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $authTestUser = trim((string)($_POST['test_username'] ?? ''));
        $authTestPass = (string)($_POST['test_password'] ?? '');
        $_SESSION['lab_auth_attempts'] = $authAttemptCount + 1;
        $authAttemptCount = $_SESSION['lab_auth_attempts'];

        // Deliberately vulnerable: username enumeration + plaintext check + no rate limit
        $st = $db->prepare('SELECT id, username, full_name, role, password_plain FROM users WHERE username = ? LIMIT 1');
        $st->execute([$authTestUser]);
        $found = $st->fetch();

        if (!$found) {
            $authTestResult = [
                'ok' => false,
                'reason' => 'USERNAME_NOT_FOUND',
                'message' => "Username '{$authTestUser}' tidak terdaftar di database (Username Enumeration teramati).",
                'attempts' => $authAttemptCount,
            ];
        } elseif ((string)$found['password_plain'] !== $authTestPass) {
            $authTestResult = [
                'ok' => false,
                'reason' => 'WRONG_PASSWORD',
                'message' => "Username '{$authTestUser}' VALID, tetapi password salah! Tidak ada lockout setelah {$authAttemptCount} percobaan.",
                'attempts' => $authAttemptCount,
            ];
        } else {
            $authTestResult = [
                'ok' => true,
                'reason' => 'AUTH_SUCCESS_PLAINTEXT',
                'message' => "Autentikasi berhasil untuk '{$found['username']}' (role: {$found['role']}) melalui perbandingan password plaintext.",
                'attempts' => $authAttemptCount,
            ];
        }
    }
} elseif ($module === 'session') {
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $sessAction = (string)($_POST['session_action'] ?? '');
        if ($sessAction === 'inspect') {
            $sessionTestOutput = [
                'session_name'   => session_name(),
                'session_id'     => session_id(),
                'cookie_params'  => session_get_cookie_params(),
                'session_data'   => [
                    'user_id'   => $_SESSION['user_id'] ?? null,
                    'username'  => $_SESSION['username'] ?? null,
                    'role'      => $_SESSION['role'] ?? null,
                    'login_at'  => $_SESSION['login_at'] ?? null,
                ],
                'regenerated_on_login' => false,
            ];
        } elseif ($sessAction === 'simulate_fixation') {
            $customSid = trim((string)($_POST['custom_sid'] ?? 'LAB_FIXED_SID_2025'));
            $sessionTestOutput = [
                'current_session_id' => session_id(),
                'accepted_external_token' => $customSid,
                'warning' => 'Karena aplikasi tidak memanggil session_regenerate_id(true) saat autentikasi dan cookie tidak memiliki HttpOnly/SameSite, Session ID tetap sama sebelum dan sesudah login (rentan Session Fixation & Hijacking).',
            ];
        }
    }
}

// -------------------------------------------------------------------------
// Structured Module Educational Content (6 Required Sections)
// -------------------------------------------------------------------------
$moduleDocs = [
    'sqli' => [
        'short_desc' => 'SQL Injection terjadi ketika input pengguna digabungkan langsung ke dalam string query SQL tanpa pemisahan antara struktur perintah SQL dan data. Penyerang dapat memodifikasi logika WHERE, mengekstrak seluruh tabel, atau melewati autentikasi.',
        'objectives' => [
            'Mengamati bagaimana input pencarian mahasiswa digabungkan langsung ke dalam klausa SQL LIKE.',
            'Menguji manipulasi logika query menggunakan payload boolean (contoh: \' OR \'1\'=\'1) dan mengamati respons baris database.',
            'Mengidentifikasi kebocoran pesan error SQL (Error-based SQLi) ketika tanda kutip tunggal (\') dimasukkan.',
        ],
        'why_vulnerable' => 'Endpoint ini menyusun query menggunakan penggabungan string PHP ($sql = "... LIKE \'%" . $q . "%\'") dan mengeksekusinya langsung lewat $db->query($sql). Mesin database tidak dapat membedakan mana instruksi SQL asli dan mana input dari pengguna.',
        'mitigation_text' => 'Gunakan PDO Prepared Statements dengan parameter binding sehingga input selalu diperlakukan sebagai data literal, bukan kode SQL. Nonaktifkan tampilan pesan error database ke pengguna akhir.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Gunakan PDO Prepared Statement & Parameter Binding
$stmt = $db->prepare(
    'SELECT id, nim, nama, email, program_studi, semester
     FROM mahasiswa
     WHERE nim LIKE :q OR nama LIKE :q
     ORDER BY id ASC'
);
$stmt->execute([':q' => '%' . $input . '%']);
$rows = $stmt->fetchAll();
PHP,
    ],
    'xss' => [
        'short_desc' => 'Cross-Site Scripting (XSS) memungkinkan penyisipan skrip HTML/JavaScript ke dalam halaman web yang ditampilkan kepada pengguna lain. Pada modul ini tersedia skenario Reflected XSS (via parameter GET) dan Stored XSS (tersimpan di tabel komentar).',
        'objectives' => [
            'Menguji Reflected XSS pada kolom pencarian yang langsung mencetak ulang parameter ke DOM tanpa htmlspecialchars().',
            'Menguji Stored XSS melalui form komentar akademik yang disimpan di MySQL dan dirender mentah.',
            'Mengamati risiko pencurian cookie sesi ketika flag HttpOnly tidak aktif (document.cookie).',
        ],
        'why_vulnerable' => 'Aplikasi mencetak data input pengguna langsung ke output HTML menggunakan echo $input tanpa output encoding. Browser tidak mengetahui bahwa tag <script> atau atribut event handler berasal dari data pengguna sehingga langsung mengeksekusinya.',
        'mitigation_text' => 'Selalu lakukan kontekstual output encoding dengan htmlspecialchars($value, ENT_QUOTES, \'UTF-8\'), terapkan Content-Security-Policy (CSP), dan aktifkan atribut HttpOnly pada cookie sesi.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Output Encoding + Security Headers
function e(?string $val): string {
    return htmlspecialchars((string)$val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

echo 'Hasil pencarian: ' . e($_GET['keyword'] ?? '');
header("Content-Security-Policy: default-src 'self'");
PHP,
    ],
    'bac' => [
        'short_desc' => 'Broken Access Control (termasuk IDOR / Insecure Direct Object Reference) terjadi ketika aplikasi gagal memverifikasi hak akses dan kepemilikan data di sisi server sebelum menampilkan atau memodifikasi sumber daya.',
        'objectives' => [
            'Menguji pengubahan parameter ?target_id= (misal 1, 2, 3) untuk membaca profil dan nilai milik mahasiswa lain.',
            'Membandingkan akses langsung ke endpoint aplikasi seperti mahasiswa/detail.php?id=2 dan mahasiswa/nilai.php?mahasiswa_id=2.',
            'Memahami mengapa menyembunyikan tombol di UI tidak cukup tanpa validasi otorisasi di backend.',
        ],
        'why_vulnerable' => 'Server langsung mengambil data berdasarkan parameter ID dari URL ($_GET[\'target_id\']) tanpa memeriksa apakah record tersebut dimiliki oleh $_SESSION[\'user_id\'] yang sedang login atau apakah peran pengguna berwenang.',
        'mitigation_text' => 'Terapkan verifikasi kepemilikan (ownership check) dan kontrol akses berbasis peran (RBAC) di sisi server pada setiap endpoint yang mengakses atau mengubah data.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Validasi Kepemilikan & Role di Sisi Server
$user = current_user();
if ($user['role'] === 'mahasiswa' && (int)$mhs['user_id'] !== (int)$user['id']) {
    http_response_code(403);
    exit('403 Forbidden: Anda tidak memiliki akses ke data ini.');
}
PHP,
    ],
    'upload' => [
        'short_desc' => 'File Upload Vulnerability terjadi ketika aplikasi menerima unggahan berkas tanpa memverifikasi tipe file sebenarnya (magic bytes), tanpa whitelist ekstensi ketat, dan tanpa pengecekan integritas atau batas ukuran.',
        'objectives' => [
            'Mengunggah berkas dengan ekstensi tidak standar atau MIME type yang dimanipulasi melalui Burp Suite/Postman.',
            'Mengamati bahwa handler menyimpan nilai $_FILES[\'type\'] langsung dari browser tanpa validasi finfo_file().',
            'Melihat metadata file tersimpan tanpa hash SHA-256 (is_verified = 0).',
        ],
        'why_vulnerable' => 'Fungsi vulnerable_upload_document() mempercayai nama file dan header Content-Type dari klien tanpa memeriksa konten biner berkas (MIME sebenarnya) maupun daftar putih ekstensi yang diizinkan.',
        'mitigation_text' => 'Terapkan whitelist ekstensi ketat, verifikasi MIME asli menggunakan finfo_open(FILEINFO_MIME_TYPE), batasi ukuran file, ubah nama file menjadi acak, simpan di luar webroot atau nonaktifkan eksekusi skrip di folder upload, serta catat hash SHA-256.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Whitelist Ekstensi + Inspeksi MIME Asli (finfo) + Random Filename
$finfo = new finfo(FILEINFO_MIME_TYPE);
$realMime = $finfo->file($file['tmp_name']);
$allowed = ['application/pdf' => 'pdf', 'image/png' => 'png', 'image/jpeg' => 'jpg'];

if (!isset($allowed[$realMime])) {
    throw new RuntimeException('Tipe berkas tidak diizinkan.');
}
$safeName = bin2hex(random_bytes(16)) . '.' . $allowed[$realMime];
PHP,
    ],
    'traversal' => [
        'short_desc' => 'Path Traversal (Directory Traversal) terjadi ketika input pengguna digunakan untuk membentuk path berkas pada server tanpa menghilangkan urutan navigasi direktori seperti ../ sehingga file di luar folder publik dapat dibaca.',
        'objectives' => [
            'Membaca berkas publik normal (pengumuman.txt) dari direktori uploads/sample-public/public/.',
            'Menguji traversal ke direktori induk sandbox menggunakan payload ../backup_catatan_lab.txt atau ../internal_lab_config.txt.',
            'Mengamati bagaimana resolusi path mentah membuka akses ke berkas internal.',
        ],
        'why_vulnerable' => 'Endpoint menggabungkan parameter $_GET[\'file\'] secara langsung ke path direktori ($publicDir . DIRECTORY_SEPARATOR . $file) tanpa menerapkan basename() atau validasi bahwa realpath() berada di dalam direktori publik yang diizinkan.',
        'mitigation_text' => 'Gunakan pemetaan ID/allowlist berkas, terapkan basename() untuk membuang komponen direktori, dan pastikan realpath() berkas diawali oleh direktori dasar yang sah.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Gunakan Allowlist / basename() + Verifikasi realpath()
$baseDir = realpath(APP_ROOT . '/uploads/sample-public/public');
$cleanName = basename((string)($_GET['file'] ?? ''));
$target = realpath($baseDir . DIRECTORY_SEPARATOR . $cleanName);

if ($target === false || strpos($target, $baseDir . DIRECTORY_SEPARATOR) !== 0) {
    http_response_code(403);
    exit('Akses berkas ditolak.');
}
PHP,
    ],
    'auth' => [
        'short_desc' => 'Authentication Weakness mencakup kelemahan mekanisme verifikasi identitas seperti ketiadaan rate limiting/lockout terhadap brute-force, pesan error yang membocorkan validitas username (username enumeration), dan pemeriksaan password plaintext.',
        'objectives' => [
            'Mengamati perbedaan respons antara username tidak terdaftar dan username valid dengan password salah (Username Enumeration).',
            'Melakukan beberapa percobaan login gagal berturut-turut untuk memverifikasi tidak adanya pembatasan percobaan (Rate Limiting).',
            'Mengamati perbandingan password menggunakan kolom password_plain alih-alih bcrypt.',
        ],
        'why_vulnerable' => 'Handler autentikasi memberikan pesan error spesifik per kondisi (memudahkan enumerasi akun), tidak membatasi jumlah percobaan gagal per IP/akun, dan membandingkan kata sandi secara plaintext.',
        'mitigation_text' => 'Gunakan pesan error generik ("Username atau password salah"), terapkan rate limiting & account lockout sementara, wajibkan kebijakan password kuat, dan selalu gunakan password_hash() / password_verify().',
        'mitigation_code' => <<<'PHP'
// MITIGASI: password_verify() + Pesan Generik + Rate Limiting
if (!$user || !password_verify($password, $user['password_hash'])) {
    record_failed_login($username, $_SERVER['REMOTE_ADDR']);
    return ['ok' => false, 'error' => 'Username atau password tidak sesuai.'];
}
session_regenerate_id(true);
PHP,
    ],
    'session' => [
        'short_desc' => 'Session Management Weakness terjadi ketika cookie sesi tidak dilindungi dengan atribut keamanan (HttpOnly, Secure, SameSite), Session ID tidak diregenerasi setelah login, dan sesi tidak dihancurkan sempurna saat logout.',
        'objectives' => [
            'Memeriksa parameter cookie sesi aktif (VULNACAD_SESSID) dan melihat status httponly=false, secure=false, samesite kosong.',
            'Memverifikasi bahwa document.cookie dapat membaca Session ID secara langsung melalui JavaScript di browser.',
            'Memahami dampak tidak dipanggilnya session_regenerate_id(true) saat proses autentikasi.',
        ],
        'why_vulnerable' => 'Pada config/app.php cookie sesi sengaja dikonfigurasi dengan httponly=false dan samesite kosong, serta vulnerable/auth_login.php tidak meregenerasi Session ID setelah login berhasil, sehingga memperbesar risiko Session Hijacking dan Session Fixation.',
        'mitigation_text' => 'Aktifkan httponly=true, secure=true (pada HTTPS), samesite=Lax/Strict, aktifkan session.use_strict_mode=1, panggil session_regenerate_id(true) setiap login, dan hapus cookie sesi saat logout.',
        'mitigation_code' => <<<'PHP'
// MITIGASI: Konfigurasi Cookie Sesi Aman & Regenerasi ID
session_set_cookie_params([
    'lifetime' => 0,
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Lax',
]);
ini_set('session.use_strict_mode', '1');
session_start();
// Saat login sukses:
session_regenerate_id(true);
PHP,
    ],
];

$doc = $moduleDocs[$module];
$sevClass = $meta['severity'] === 'CRITICAL' ? 'va-badge-critical' : ($meta['severity'] === 'HIGH' ? 'va-badge-high' : 'va-badge-medium');

$pageTitle = $meta['title'] . ' — Practical Lab';
include APP_ROOT . '/includes/header.php';
?>

<!-- Compact Module Bar -->
<div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-3">
    <div class="d-flex align-items-center gap-2 flex-wrap">
        <h5 class="fw-bold text-dark mb-0"><?= e($meta['title']) ?></h5>
        <span class="va-badge <?= $sevClass ?>"><?= e($meta['severity']) ?></span>
        <span class="small text-muted"><code><?= e($meta['owasp']) ?></code></span>
    </div>
    <a href="<?= e(url('security-lab/index.php')) ?>" class="btn btn-outline-primary btn-sm">
        <i class="bi bi-arrow-left me-1"></i> Daftar Lab
    </a>
</div>

<!-- Fokus Utama: Form Pengujian & Hasil Respons Aplikasi -->
<div class="row g-4 mb-4">
    <div class="col-lg-5">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-sliders2"></i> Pengujian</div>

            <?php if ($module === 'sqli'): ?>
                <form method="GET" action="">
                    <input type="hidden" name="module" value="sqli">
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Cari Mahasiswa (NIM / Nama)</label>
                        <input type="text" id="sqliInput" name="q" class="form-control font-monospace" value="<?= e($sqliInput) ?>" placeholder="Contoh: 202301 atau ' OR '1'='1">
                    </div>
                    <div class="d-flex flex-wrap gap-1 mb-3">
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#sqliInput" data-fill-value="202301">Normal</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#sqliInput" data-fill-value="' OR '1'='1">' OR '1'='1</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#sqliInput" data-fill-value="'">Trigger Error (')</button>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">
                        <i class="bi bi-play-fill me-1"></i> Jalankan Query Pencarian
                    </button>
                </form>
                <hr class="my-3">
                <div class="small text-muted">
                    Uji juga pada endpoint nyata:
                    <a href="<?= e(url('admin/mahasiswa.php')) ?>" class="text-info">admin/mahasiswa.php</a> &bull;
                    <a href="<?= e(url('auth/login.php')) ?>" class="text-info">auth/login.php</a>
                </div>

            <?php elseif ($module === 'xss'): ?>
                <form method="GET" action="" class="mb-4">
                    <input type="hidden" name="module" value="xss">
                    <label class="form-label small fw-semibold">A. Uji Reflected XSS (Parameter GET)</label>
                    <div class="input-group input-group-sm mb-2">
                        <input type="text" id="xssRefInput" name="keyword" class="form-control font-monospace" value="<?= e($xssReflectedInput) ?>" placeholder="Masukkan kata kunci atau tag HTML">
                        <button type="submit" class="btn btn-primary">Uji</button>
                    </div>
                    <div class="d-flex flex-wrap gap-1">
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#xssRefInput" data-fill-value="<b>Teks Bold HTML</b>">HTML Tag</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#xssRefInput" data-fill-value="<img src=x onerror=alert('XSS-Lab')>">IMG onerror</button>
                    </div>
                </form>

                <form method="POST" action="">
                    <label class="form-label small fw-semibold">B. Uji Stored XSS (Simpan ke Tabel Komentar)</label>
                    <textarea id="xssStoredInput" name="xss_comment" class="form-control form-control-sm font-monospace mb-2" rows="2" placeholder="Tulis komentar uji..." required></textarea>
                    <button type="submit" class="btn btn-outline-primary btn-sm w-100">
                        <i class="bi bi-send me-1"></i> Simpan Komentar Mentah
                    </button>
                </form>

            <?php elseif ($module === 'bac'): ?>
                <form method="GET" action="">
                    <input type="hidden" name="module" value="bac">
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Target Mahasiswa ID (<code>?target_id=</code>)</label>
                        <input type="number" id="bacIdInput" name="target_id" min="1" class="form-control font-monospace" value="<?= (int)$bacTargetId ?>">
                    </div>
                    <div class="d-flex flex-wrap gap-1 mb-3">
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#bacIdInput" data-fill-value="1">ID 1</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#bacIdInput" data-fill-value="2">ID 2</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#bacIdInput" data-fill-value="3">ID 3</button>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">
                        <i class="bi bi-search me-1"></i> Ambil Data Target Tanpa Otorisasi
                    </button>
                </form>
                <hr class="my-3">
                <div class="small text-muted">
                    Endpoint IDOR/BAC lain:
                    <div class="mt-1 d-flex flex-column gap-1">
                        <a href="<?= e(url('mahasiswa/detail.php?id=2')) ?>" class="text-info">mahasiswa/detail.php?id=2</a>
                        <a href="<?= e(url('mahasiswa/nilai.php?mahasiswa_id=2')) ?>" class="text-info">mahasiswa/nilai.php?mahasiswa_id=2</a>
                    </div>
                </div>

            <?php elseif ($module === 'upload'): ?>
                <form method="POST" enctype="multipart/form-data">
                    <div class="mb-2">
                        <label class="form-label small fw-semibold">Judul Dokumen</label>
                        <input type="text" name="judul" class="form-control form-control-sm" value="Uji Upload Praktikum" required>
                    </div>
                    <div class="mb-2">
                        <label class="form-label small fw-semibold">Kategori</label>
                        <input type="text" name="kategori" class="form-control form-control-sm" value="Laporan Praktikum">
                    </div>
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Pilih Berkas Uji</label>
                        <input type="file" name="dokumen" class="form-control form-control-sm" required>
                        <div class="form-text">Handler menerima ekstensi &amp; MIME dari klien tanpa validasi <code>finfo</code> atau checksum SHA-256 (ekstensi skrip eksekusi dinetralisir ke <code>.txt</code> sebagai batas aman host).</div>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">
                        <i class="bi bi-cloud-upload me-1"></i> Unggah ke Handler Rentan
                    </button>
                </form>

            <?php elseif ($module === 'traversal'): ?>
                <form method="GET" action="">
                    <input type="hidden" name="module" value="traversal">
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Parameter Nama Berkas (<code>?file=</code>)</label>
                        <input type="text" id="travInput" name="file" class="form-control font-monospace" value="<?= e($traversalInput) ?>">
                        <div class="form-text">Direktori publik default: <code>uploads/sample-public/public/</code></div>
                    </div>
                    <div class="d-flex flex-wrap gap-1 mb-3">
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#travInput" data-fill-value="pengumuman.txt">Normal</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#travInput" data-fill-value="../backup_catatan_lab.txt">../backup_catatan_lab.txt</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#travInput" data-fill-value="../internal_lab_config.txt">../internal_lab_config.txt</button>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">
                        <i class="bi bi-folder2-open me-1"></i> Baca Berkas
                    </button>
                </form>

            <?php elseif ($module === 'auth'): ?>
                <form method="POST" action="">
                    <div class="mb-2">
                        <label class="form-label small fw-semibold">Username Uji</label>
                        <input type="text" id="authUser" name="test_username" class="form-control form-control-sm font-monospace" value="<?= e($authTestUser) ?>" placeholder="admin / mhs1 / tidakada" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label small fw-semibold">Password Uji</label>
                        <input type="text" id="authPass" name="test_password" class="form-control form-control-sm font-monospace" placeholder="Masukkan password uji" required>
                    </div>
                    <div class="d-flex flex-wrap gap-1 mb-3">
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#authUser" data-fill-value="admin">User: admin</button>
                        <button type="button" class="btn btn-light btn-sm font-monospace" data-fill-target="#authUser" data-fill-value="user_fiktif">User: fiktif</button>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm w-100">
                        <i class="bi bi-key me-1"></i> Uji Autentikasi (Percobaan ke-<?= $authAttemptCount + 1 ?>)
                    </button>
                </form>

            <?php elseif ($module === 'session'): ?>
                <div class="d-grid gap-2 mb-3">
                    <form method="POST">
                        <input type="hidden" name="session_action" value="inspect">
                        <button type="submit" class="btn btn-primary btn-sm w-100">
                            <i class="bi bi-search me-1"></i> Inspeksi Cookie &amp; Atribut Sesi Server
                        </button>
                    </form>
                    <form method="POST" class="mt-2">
                        <input type="hidden" name="session_action" value="simulate_fixation">
                        <label class="form-label small fw-semibold">Uji Analisis Session Fixation</label>
                        <div class="input-group input-group-sm">
                            <input type="text" name="custom_sid" class="form-control font-monospace" value="LAB_FIXED_SID_2025">
                            <button type="submit" class="btn btn-outline-primary">Analisis</button>
                        </div>
                    </form>
                </div>
                <div class="p-3 rounded border bg-light small">
                    <div class="fw-semibold mb-1">Pembacaan <code>document.cookie</code> (Client-Side JS):</div>
                    <code id="jsCookiePreview" class="d-block text-break">Memuat...</code>
                </div>
            <?php endif; ?>
        </div>
    </div>

    <div class="col-lg-7">
        <div class="va-card p-4 h-100">
            <div class="va-section-header"><i class="bi bi-terminal-fill"></i> Hasil Respons</div>

            <?php if ($module === 'sqli'): ?>
                <?php if ($rawSqlExecuted !== null): ?>
                    <div class="va-output-panel mb-3">
                        <div class="va-output-header">
                            <span>EXECUTED SQL QUERY</span>
                            <span class="text-danger">Unparameterized</span>
                        </div>
                        <div class="va-output-body">
                            <pre><code class="language-sql"><?= e($rawSqlExecuted) ?></code></pre>
                        </div>
                    </div>
                    <?php if ($sqlError): ?>
                        <div class="alert alert-danger small font-monospace mb-0">
                            <strong>SQL Error Exposed:</strong> <?= e($sqlError) ?>
                        </div>
                    <?php else: ?>
                        <div class="small text-muted mb-2">Jumlah baris dikembalikan: <strong class="text-dark"><?= count($sqliRows) ?></strong></div>
                        <div class="table-responsive">
                            <table class="table table-sm table-hover mb-0">
                                <thead><tr><th>ID</th><th>NIM</th><th>Nama</th><th>Program Studi</th></tr></thead>
                                <tbody>
                                    <?php foreach ($sqliRows as $r): ?>
                                        <tr>
                                            <td><?= (int)$r['id'] ?></td>
                                            <td class="font-monospace"><?= e($r['nim']) ?></td>
                                            <td><?= e($r['nama']) ?></td>
                                            <td><?= e($r['program_studi']) ?></td>
                                        </tr>
                                    <?php endforeach; ?>
                                    <?php if (empty($sqliRows)): ?>
                                        <tr><td colspan="4" class="text-center text-muted py-3">Tidak ada baris yang cocok.</td></tr>
                                    <?php endif; ?>
                                </tbody>
                            </table>
                        </div>
                    <?php endif; ?>
                <?php else: ?>
                    <p class="small text-muted mb-0">Masukkan kata kunci pencarian atau pilih contoh payload untuk mengamati query SQL yang dieksekusi dan respons database.</p>
                <?php endif; ?>

            <?php elseif ($module === 'xss'): ?>
                <?php if ($xssReflectedInput !== ''): ?>
                    <div class="alert alert-warning small mb-3">
                        <div class="fw-semibold mb-1">Output Reflected (Dirender Tanpa Encoding):</div>
                        <div class="p-2 rounded bg-light border"><?= $xssReflectedInput ?></div>
                    </div>
                    <div class="va-output-panel mb-3">
                        <div class="va-output-header"><span>RAW HTML RESPONSE</span><span>Reflected</span></div>
                        <div class="va-output-body">
                            <pre><code class="language-markup">&lt;div&gt;<?= e($xssReflectedInput) ?>&lt;/div&gt;</code></pre>
                        </div>
                    </div>
                <?php endif; ?>

                <div class="small fw-semibold text-dark mb-2">Komentar Tersimpan (Stored XSS Surface):</div>
                <div class="list-group list-group-flush small">
                    <?php foreach ($xssStoredList as $c): ?>
                        <div class="list-group-item px-0">
                            <div class="d-flex justify-content-between">
                                <strong><?= e($c['full_name']) ?></strong>
                                <span class="text-muted"><?= e($c['created_at']) ?></span>
                            </div>
                            <div class="mt-1"><?= $c['isi_komentar'] ?></div>
                        </div>
                    <?php endforeach; ?>
                </div>

            <?php elseif ($module === 'bac'): ?>
                <?php if ($bacStudent): ?>
                    <div class="alert alert-danger py-2 small mb-3">
                        Sesi Anda: <strong><?= e($user['username']) ?></strong> (role: <code><?= e($user['role']) ?></code>) &rarr;
                        Berhasil membaca data milik <strong><?= e($bacStudent['nama']) ?></strong> (<code>id=<?= (int)$bacStudent['id'] ?></code>) tanpa verifikasi kepemilikan.
                    </div>
                    <div class="va-output-panel mb-3">
                        <div class="va-output-header"><span>JSON RECORD RESPONSE</span><span>HTTP 200 OK</span></div>
                        <div class="va-output-body">
                            <pre><code class="language-json"><?= e(json_encode([
                                'student' => [
                                    'id' => (int)$bacStudent['id'],
                                    'nim' => $bacStudent['nim'],
                                    'nama' => $bacStudent['nama'],
                                    'email' => $bacStudent['email'],
                                    'program_studi' => $bacStudent['program_studi'],
                                    'no_telp' => $bacStudent['no_telp'],
                                    'alamat' => $bacStudent['alamat'],
                                ],
                                'grades' => $bacGrades,
                            ], JSON_PRETTY_PRINT)) ?></code></pre>
                        </div>
                    </div>
                <?php else: ?>
                    <div class="alert alert-warning small mb-0">Data mahasiswa dengan ID <?= (int)$bacTargetId ?> tidak ditemukan.</div>
                <?php endif; ?>

            <?php elseif ($module === 'upload'): ?>
                <?php if ($uploadFeedback): ?>
                    <div class="alert alert-<?= $uploadFeedback['ok'] ? 'warning' : 'danger' ?> py-2 small mb-3">
                        <?= e($uploadFeedback['message']) ?>
                    </div>
                    <div class="va-output-panel mb-3">
                        <div class="va-output-header"><span>UPLOAD METADATA</span><span>No finfo / No SHA-256</span></div>
                        <div class="va-output-body">
                            <pre><code class="language-json"><?= e(json_encode($uploadFeedback, JSON_PRETTY_PRINT)) ?></code></pre>
                        </div>
                    </div>
                <?php endif; ?>
                <div class="table-responsive">
                    <table class="table table-sm mb-0">
                        <thead><tr><th>File Asli</th><th>Disimpan Sebagai</th><th>MIME (Klien)</th><th>Status</th></tr></thead>
                        <tbody>
                            <?php foreach ($recentDocs as $d): ?>
                                <tr>
                                    <td class="small"><?= e($d['file_name']) ?></td>
                                    <td class="small font-monospace"><?= e($d['stored_name']) ?></td>
                                    <td><code class="small"><?= e($d['mime_type']) ?></code></td>
                                    <td><span class="va-badge va-badge-high">Unverified</span></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>

            <?php elseif ($module === 'traversal'): ?>
                <?php if ($traversalStatus): ?>
                    <div class="alert alert-<?= e($traversalStatus['type']) ?> py-2 small mb-3"><?= e($traversalStatus['text']) ?></div>
                <?php endif; ?>
                <div class="va-output-panel">
                    <div class="va-output-header">
                        <span>PATH: <?= e($traversalResolved) ?></span>
                        <span>Sandbox Confined</span>
                    </div>
                    <div class="va-output-body">
                        <pre><code class="language-none"><?= e($traversalContent ?? '(Tidak ada konten yang dapat dibaca)') ?></code></pre>
                    </div>
                </div>

            <?php elseif ($module === 'auth'): ?>
                <?php if ($authTestResult): ?>
                    <div class="alert alert-<?= $authTestResult['ok'] ? 'warning' : 'danger' ?> py-2 small mb-3">
                        <?= e($authTestResult['message']) ?>
                    </div>
                    <div class="va-output-panel">
                        <div class="va-output-header"><span>AUTH RESPONSE TRACE</span><span>Rate Limit: OFF</span></div>
                        <div class="va-output-body">
                            <pre><code class="language-json"><?= e(json_encode($authTestResult, JSON_PRETTY_PRINT)) ?></code></pre>
                        </div>
                    </div>
                <?php else: ?>
                    <p class="small text-muted mb-0">Kirim percobaan username &amp; password untuk mengamati perilaku enumerasi akun dan ketiadaan lockout brute-force.</p>
                <?php endif; ?>

            <?php elseif ($module === 'session'): ?>
                <?php if ($sessionTestOutput): ?>
                    <div class="va-output-panel">
                        <div class="va-output-header"><span>LIVE SESSION &amp; COOKIE AUDIT</span><span>HttpOnly: FALSE</span></div>
                        <div class="va-output-body">
                            <pre><code class="language-json"><?= e(json_encode($sessionTestOutput, JSON_PRETTY_PRINT)) ?></code></pre>
                        </div>
                    </div>
                <?php else: ?>
                    <p class="small text-muted mb-0">Klik <strong>Inspeksi Cookie &amp; Atribut Sesi Server</strong> untuk melihat konfigurasi cookie sesi yang lemah secara langsung.</p>
                <?php endif; ?>
            <?php endif; ?>
        </div>
    </div>
</div>

<!-- Materi, Analisis & Mitigasi (Terlipat Rapi agar Layar Tidak Penuh) -->
<div class="d-flex flex-column gap-3">
    <details class="va-details">
        <summary><span><i class="bi bi-info-circle text-info me-2"></i>Penjelasan Singkat &amp; Tujuan Pengujian</span></summary>
        <div class="va-details-body small text-secondary">
            <p class="mb-3" style="line-height:1.65;"><?= e($doc['short_desc']) ?></p>
            <div class="fw-semibold text-dark mb-1">Tujuan Pengujian:</div>
            <ul class="mb-0 ps-3" style="line-height:1.65;">
                <?php foreach ($doc['objectives'] as $obj): ?>
                    <li><?= e($obj) ?></li>
                <?php endforeach; ?>
            </ul>
        </div>
    </details>

    <details class="va-details">
        <summary><span><i class="bi bi-shield-check text-success me-2"></i>Mengapa Rentan &amp; Rekomendasi Mitigasi</span></summary>
        <div class="va-details-body small text-secondary">
            <div class="fw-semibold text-danger mb-1">Mengapa Perilaku Ini Merupakan Vulnerability:</div>
            <p class="mb-3" style="line-height:1.65;"><?= e($doc['why_vulnerable']) ?></p>
            <div class="fw-semibold text-success mb-1">Rekomendasi Mitigasi:</div>
            <p class="mb-3" style="line-height:1.65;"><?= e($doc['mitigation_text']) ?></p>
            <div class="va-code-block">
                <pre><code class="language-php"><?= e($doc['mitigation_code']) ?></code></pre>
            </div>
        </div>
    </details>
</div>

<?php
if ($module === 'session') {
    $extraScripts = <<<'HTML'
<script>
document.addEventListener('DOMContentLoaded', function() {
    var el = document.getElementById('jsCookiePreview');
    if (el) {
        el.textContent = document.cookie || '(Cookie kosong)';
    }
});
</script>
HTML;
}
include APP_ROOT . '/includes/footer.php';
?>
