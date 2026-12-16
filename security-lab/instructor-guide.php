<?php
/**
 * Dedicated Instructor Guide Page (Admin & Dosen only)
 * Strictly enforces role check even in Vulnerable Mode so students cannot access instructor answers.
 */
require_once __DIR__ . '/../config/app.php';
require_role(['admin', 'dosen'], true);

$modules = [
    [
        'code' => 'A01:2025',
        'name' => 'Broken Access Control',
        'files' => 'includes/functions.php (require_role), mahasiswa/detail.php, mahasiswa/nilai.php, admin/mahasiswa_delete.php',
        'cause' => 'Otorisasi hanya mengandalkan penyembunyian menu UI dan tidak memeriksa kepemilikan data (user_id) maupun role pada sisi server.',
        'fix'   => 'Tegakkan pemeriksaan role (RBAC) dan kepemilikan resource pada server sebelum mengembalikan data atau menjalankan mutasi, serta gunakan POST + CSRF token untuk penghapusan.',
    ],
    [
        'code' => 'A02:2025',
        'name' => 'Security Misconfiguration',
        'files' => 'config/app.php, security-lab/misconfig-demo.php, config/lab-config-sample.ini',
        'cause' => 'Mode debug menampilkan detail error PHP, HTTP security headers tidak dikirim, serta endpoint diagnostik dan daftar direktori contoh dapat diakses.',
        'fix'   => 'Nonaktifkan display_errors di produksi, kirim header X-Frame-Options, X-Content-Type-Options, CSP, Referrer-Policy, nonaktifkan directory listing, dan blokir akses berkas konfigurasi.',
    ],
    [
        'code' => 'A03:2025',
        'name' => 'Software Supply Chain Failures',
        'files' => 'security-lab/supply-chain.php, assets/vendor-sim/*, tabel component_manifest',
        'cause' => 'Komponen pihak ketiga dimuat tanpa memeriksa integritas hash SHA-256 atau versi yang telah disetujui dalam manifest.',
        'fix'   => 'Pertahankan inventaris versi komponen, hitung dan bandingkan hash SHA-256 sebelum memuat aset, serta blokir komponen yang terdeteksi termodifikasi.',
    ],
    [
        'code' => 'A04:2025',
        'name' => 'Cryptographic Failures',
        'files' => 'vulnerable/auth_login.php, secure/auth_login.php, profile.php, security-lab/crypto-demo.php',
        'cause' => 'Penyimpanan kata sandi secara plaintext pada kolom demo dan penayangan informasi sensitif tanpa pembatasan akses atau masking.',
        'fix'   => 'Gunakan password_hash() dengan PASSWORD_DEFAULT dan password_verify(), hapus penyimpanan plaintext, serta batasi dan samarkan data sensitif.',
    ],
    [
        'code' => 'A05:2025',
        'name' => 'Injection',
        'files' => 'vulnerable/auth_login.php, vulnerable/search_mahasiswa.php, vulnerable/search_nilai.php, includes/functions.php (render_user_content), security-lab/network-sim.php',
        'cause' => 'Penggabungan string langsung pada query SQL, pencetakan input pengguna tanpa output encoding HTML, dan parsing parameter tanpa validasi allowlist.',
        'fix'   => 'Gunakan PDO prepared statements dengan parameter binding, lakukan output encoding menggunakan htmlspecialchars(), dan terapkan validasi allowlist yang ketat.',
    ],
    [
        'code' => 'A06:2025',
        'name' => 'Insecure Design',
        'files' => 'vulnerable/krs_handler.php, secure/krs_handler.php, vulnerable/nilai_handler.php, secure/nilai_handler.php',
        'cause' => 'Aturan bisnis seperti batas SKS, pencegahan duplikasi KRS, rentang nilai 0-100, status finalisasi nilai, dan rate limiting tidak divalidasi di server.',
        'fix'   => 'Validasi seluruh aturan bisnis di backend, abaikan status atau override dari sisi klien, dan terapkan pembatasan laju permintaan (rate limiting).',
    ],
    [
        'code' => 'A07:2025',
        'name' => 'Authentication Failures',
        'files' => 'config/app.php, vulnerable/auth_login.php, secure/auth_login.php, vulnerable/auth_logout.php, secure/auth_logout.php, profile.php',
        'cause' => 'Tidak ada lockout login gagal, Session ID tidak diregenerasi setelah login, flag cookie sesi lemah, kebijakan password tidak diterapkan, dan logout tidak menghancurkan sesi.',
        'fix'   => 'Terapkan lockout berbasis database, panggil session_regenerate_id(true), aktifkan cookie HttpOnly & SameSite, terapkan kebijakan password kuat, dan hancurkan sesi penuh saat logout.',
    ],
    [
        'code' => 'A08:2025',
        'name' => 'Software or Data Integrity Failures',
        'files' => 'vulnerable/upload_handler.php, secure/upload_handler.php, vulnerable/import_handler.php, secure/import_handler.php',
        'cause' => 'Proses unggah dokumen dan impor CSV tidak memeriksa tipe MIME konten aktual maupun checksum SHA-256 berkas.',
        'fix'   => 'Verifikasi checksum SHA-256 pada impor dan unduhan, periksa tipe konten asli menggunakan finfo_file(), dan validasi seluruh parameter baris di server.',
    ],
    [
        'code' => 'A09:2025',
        'name' => 'Security Logging and Alerting Failures',
        'files' => 'includes/functions.php (log_security_event), security-lab/security-logs.php',
        'cause' => 'Kejadian keamanan penting seperti login gagal berulang, akses terlarang, dan perubahan data sensitif tidak dicatat maupun diberi peringatan.',
        'fix'   => 'Catat seluruh kejadian keamanan penting ke tabel security_logs tanpa menyimpan password/token, tandai kejadian berisiko tinggi sebagai alert, dan tampilkan di halaman monitoring.',
    ],
    [
        'code' => 'A10:2025',
        'name' => 'Mishandling of Exceptional Conditions',
        'files' => 'security-lab/exception-demo.php, secure/nilai_handler.php, secure/import_handler.php',
        'cause' => 'Pesan galat database internal ditampilkan ke pengguna, transaksi multi-langkah tidak memakai rollback, dan kegagalan tidak ditangani secara fail-secure.',
        'fix'   => 'Bungkus proses dengan try-catch, gunakan transaksi PDO (beginTransaction/commit/rollBack), tampilkan pesan aman ke pengguna, dan catat detail internal pada audit log.',
    ],
];

$pageTitle = 'Panduan Pengajar (Instructor Guide)';
include APP_ROOT . '/includes/header.php';
?>

<div class="alert alert-primary small shadow-sm">
    <i class="bi bi-mortarboard-fill me-2"></i>
    Halaman ini hanya dapat diakses oleh <strong>Dosen</strong> dan <strong>Administrator</strong>. Gunakan panduan ini untuk memfasilitasi diskusi kelas dan membandingkan Vulnerable Mode vs Secure Mode.
</div>

<div class="va-card p-4">
    <h6 class="fw-bold mb-3"><i class="bi bi-map me-2 text-primary"></i>Pemetaan Kerentanan &amp; Mitigasi OWASP Top 10:2025</h6>
    <div class="table-responsive">
        <table class="table table-bordered align-top small mb-0">
            <thead>
                <tr>
                    <th style="width:110px;">OWASP</th>
                    <th style="width:220px;">Lokasi Kode Terkait</th>
                    <th>Akar Masalah (Vulnerable Mode)</th>
                    <th>Mitigasi Backend (Secure Mode)</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($modules as $m): ?>
                <tr>
                    <td>
                        <span class="badge bg-dark d-inline-block mb-1"><?= e($m['code']) ?></span>
                        <div class="fw-semibold"><?= e($m['name']) ?></div>
                    </td>
                    <td><code><?= e($m['files']) ?></code></td>
                    <td><?= e($m['cause']) ?></td>
                    <td class="text-success-emphasis"><?= e($m['fix']) ?></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
