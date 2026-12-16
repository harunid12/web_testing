<?php
require_once __DIR__ . '/../config/app.php';
require_login();

$pageTitle = 'Testing Documentation';
include APP_ROOT . '/includes/header.php';
?>

<div class="row g-4">
    <div class="col-lg-7">
        <div class="va-card p-4 mb-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-tools me-2 text-primary"></i>Kompatibilitas Tools Security Testing (Localhost)</h6>
            <p class="small text-secondary">
                VulnAcad dirancang agar seluruh permintaan HTTP/HTTPS lokal dapat diinspeksi menggunakan perangkat pengujian keamanan standar industri pada lingkungan laboratorium lokal:
            </p>
            <div class="table-responsive">
                <table class="table table-sm align-middle mb-0">
                    <thead>
                        <tr>
                            <th>Tool</th>
                            <th>Kegunaan di Laboratorium</th>
                            <th>Target URL Lokal</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr>
                            <td class="fw-semibold">Browser DevTools</td>
                            <td class="small">Inspeksi Response Headers (A02), Cookie flags (A07), form fields (A06), dan DOM rendering (A05).</td>
                            <td><code>http://localhost/vulnacad/</code></td>
                        </tr>
                        <tr>
                            <td class="fw-semibold">Burp Suite Community</td>
                            <td class="small">Intercept permintaan HTTP untuk menguji otorisasi IDOR (A01), manipulasi parameter KRS/nilai (A06), dan sesi (A07).</td>
                            <td>Proxy <code>127.0.0.1:8080</code></td>
                        </tr>
                        <tr>
                            <td class="fw-semibold">OWASP ZAP</td>
                            <td class="small">Passive scan untuk header keamanan, cookie flags, serta pemetaan struktur endpoint laboratorium.</td>
                            <td>Proxy <code>127.0.0.1:8080</code></td>
                        </tr>
                        <tr>
                            <td class="fw-semibold">Postman</td>
                            <td class="small">Pengujian endpoint POST/GET secara langsung (misalnya endpoint penghapusan data, KRS, atau impor).</td>
                            <td><code>http://localhost/vulnacad/...</code></td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>

        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-journal-check me-2 text-primary"></i>Format Pelaporan Temuan Mahasiswa</h6>
            <ol class="small text-secondary mb-0">
                <li class="mb-1"><strong>Kode &amp; Nama OWASP:</strong> Identifikasi kategori OWASP Top 10:2025 yang diuji.</li>
                <li class="mb-1"><strong>Endpoint / Fitur:</strong> Catat URL dan parameter yang dianalisis.</li>
                <li class="mb-1"><strong>Observasi Vulnerable Mode:</strong> Jelaskan perilaku tidak aman yang teramati dan bukti tangkapan layar.</li>
                <li class="mb-1"><strong>Observasi Secure Mode:</strong> Verifikasi ulang setelah dosen mengaktifkan Secure Mode dan bandingkan respons sistem.</li>
                <li><strong>Rekomendasi Perbaikan:</strong> Ringkas prinsip secure coding yang mencegah kerentanan tersebut.</li>
            </ol>
        </div>
    </div>

    <div class="col-lg-5">
        <div class="va-card p-4">
            <h6 class="fw-bold mb-3"><i class="bi bi-file-earmark-text me-2 text-primary"></i>Dokumen Proyek (Folder <code>docs/</code>)</h6>
            <ul class="list-group list-group-flush small">
                <li class="list-group-item px-0">
                    <strong>docs/README.md</strong>
                    <div class="text-muted">Ringkasan arsitektur aplikasi dan daftar fitur akademik.</div>
                </li>
                <li class="list-group-item px-0">
                    <strong>docs/INSTALLATION.md</strong>
                    <div class="text-muted">Panduan instalasi XAMPP/Laragon, impor MySQL, dan konfigurasi awal.</div>
                </li>
                <li class="list-group-item px-0">
                    <strong>docs/STUDENT_GUIDE.md</strong>
                    <div class="text-muted">Panduan langkah demi langkah praktikum pengujian untuk mahasiswa.</div>
                </li>
                <li class="list-group-item px-0">
                    <strong>docs/OWASP_MAPPING.md</strong>
                    <div class="text-muted">Pemetaan 10 kategori OWASP Top 10:2025 terhadap file kode sumber.</div>
                </li>
                <?php if (in_array(current_user()['role'], ['admin', 'dosen'], true)): ?>
                <li class="list-group-item px-0">
                    <strong>docs/INSTRUCTOR_GUIDE.md</strong>
                    <div class="text-muted">Panduan khusus dosen, akar masalah, dan langkah verifikasi perbaikan.</div>
                </li>
                <?php endif; ?>
            </ul>
        </div>
    </div>
</div>

<?php include APP_ROOT . '/includes/footer.php'; ?>
