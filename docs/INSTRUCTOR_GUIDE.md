# Panduan Pengajar (Instructor Guide) — VulnAcad OWASP Top 10:2025

Dokumen ini ditujukan bagi dosen pengampu mata kuliah *Security Testing* untuk mengelola praktikum laboratorium **VulnAcad**, menjelaskan akar penyebab setiap kerentanan, serta memandu verifikasi perbaikan pada **Secure Mode**.

## Manajemen Mode Praktikum

1. Masuk menggunakan akun **Dosen** (`dosen1` / `DosenLab#2025`) atau **Administrator** (`admin` / `AdminLab#2025`).
2. Buka menu **Security Lab → Mode Configuration** (`security-lab/settings.php`).
3. Pilih **Vulnerable Mode** pada sesi identifikasi kerentanan, lalu alihkan ke **Secure Mode** pada sesi verifikasi perbaikan (*re-testing*).
4. Halaman **Security Lab → Panduan Dosen** (`security-lab/instructor-guide.php`) hanya dapat diakses oleh akun `admin` dan `dosen` (ditegakkan di server bahkan saat Vulnerable Mode aktif).

---

## Ringkasan Teknis 10 Kategori OWASP Top 10:2025

### 1. A01:2025 — Broken Access Control
- **Lokasi Kode**: `includes/functions.php` (`require_role`), `mahasiswa/detail.php`, `mahasiswa/nilai.php`, `admin/mahasiswa_delete.php`.
- **Penyebab**: Pada Vulnerable Mode, `require_role()` melewati pemeriksaan role ketika mode rentan aktif, halaman detail dan nilai tidak mencocokkan `user_id` pemilik data, dan endpoint penghapusan menerima metode GET tanpa CSRF.
- **Perbaikan (Secure Mode)**: Pemeriksaan role server-side pada setiap endpoint, validasi kepemilikan (`(int)$mhs['user_id'] === $user['id']`), penghapusan wajib POST + `verify_csrf()`, dan pencatatan `UNAUTHORIZED_ACCESS` ke `security_logs`.
- **Uji Ulang**: Masuk sebagai `mhs1`, akses `mahasiswa/detail.php?id=2` dan `admin/index.php` — pada Secure Mode keduanya harus mengembalikan status `403` dan tercatat sebagai alert.

### 2. A02:2025 — Security Misconfiguration
- **Lokasi Kode**: `config/app.php`, `security-lab/misconfig-demo.php`, `config/lab-config-sample.ini`.
- **Penyebab**: `display_errors` aktif, header keamanan HTTP tidak dikirim, dan endpoint simulasi konfigurasi/directory listing dapat diakses bebas.
- **Perbaikan (Secure Mode)**: `display_errors = 0`, penerapan header `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, dan `Content-Security-Policy`, serta pemblokiran 403 pada endpoint simulasi.
- **Uji Ulang**: Inspeksi *Response Headers* di DevTools dan uji semua tautan di `security-lab/misconfig-demo.php`.

### 3. A03:2025 — Software Supply Chain Failures
- **Lokasi Kode**: `security-lab/supply-chain.php`, `assets/vendor-sim/*`, tabel `component_manifest`.
- **Penyebab**: Memuat aset komponen pihak ketiga tanpa memverifikasi status vendor maupun kecocokan hash SHA-256 berkas aktual.
- **Perbaikan (Secure Mode)**: Menghitung `hash_file('sha256', ...)` secara langsung, membandingkan dengan `expected_sha256` menggunakan `hash_equals()`, serta memblokir komponen yang berubah atau tidak terverifikasi.
- **Uji Ulang**: Klik *Simulasikan Perubahan File Komponen*, verifikasi bahwa Secure Mode memblokir pemuatan komponen dan mencatat alert, lalu klik *Pulihkan File Asli*.

### 4. A04:2025 — Cryptographic Failures
- **Lokasi Kode**: `vulnerable/auth_login.php`, `secure/auth_login.php`, `profile.php`, `security-lab/crypto-demo.php`.
- **Penyebab**: Penyimpanan dan pencocokan kata sandi plaintext pada kolom `users.password_plain` serta penayangan data akun tanpa pembatasan akses.
- **Perbaikan (Secure Mode)**: Menggunakan `password_hash($pass, PASSWORD_DEFAULT)` dan `password_verify()`, mengosongkan `password_plain` saat perubahan password, serta membatasi dan menyamarkan tampilan di `crypto-demo.php`.
- **Uji Ulang**: Ubah password pada Secure Mode, verifikasi login berhasil dengan hash bcrypt dan kolom plaintext tidak lagi ditampilkan.

### 5. A05:2025 — Injection
- **Lokasi Kode**: `vulnerable/auth_login.php`, `vulnerable/search_mahasiswa.php`, `vulnerable/search_nilai.php`, `includes/functions.php` (`render_user_content`), `security-lab/network-sim.php`.
- **Penyebab**: Penggabungan string langsung pada SQL, keluaran HTML tanpa encoding pada pencarian/komentar/bio, dan parsing delimiter tanpa allowlist pada simulator diagnostik.
- **Perbaikan (Secure Mode)**: PDO prepared statements dengan parameter binding (`secure/auth_login.php`, `secure/search_mahasiswa.php`, `secure/search_nilai.php`), encoding `htmlspecialchars()` melalui `e()`, dan validasi allowlist ketat pada `network-sim.php`.
- **Uji Ulang**: Ulangi pengujian karakter khusus pada login, pencarian, komentar, dan simulator diagnostik pada Secure Mode; pastikan tidak ada error SQL, tag HTML tampil sebagai teks literal, dan input di luar allowlist ditolak.

### 6. A06:2025 — Insecure Design
- **Lokasi Kode**: `vulnerable/krs_handler.php`, `secure/krs_handler.php`, `vulnerable/nilai_handler.php`, `secure/nilai_handler.php`.
- **Penyebab**: Tidak ada validasi batas SKS, duplikasi KRS, kuota, rentang nilai 0–100, penguncian nilai final, maupun kepemilikan mata kuliah dosen di server.
- **Perbaikan (Secure Mode)**: Seluruh validasi aturan bisnis dijalankan di server dalam transaksi database; status awal KRS dipaksa `terdaftar` dan grade dihitung ulang di server.
- **Uji Ulang**: Uji pendaftaran KRS duplikat/melebihi 24 SKS dan pengubahan nilai yang berstatus Final pada Secure Mode.

### 7. A07:2025 — Authentication Failures
- **Lokasi Kode**: `config/app.php`, `vulnerable/auth_login.php`, `secure/auth_login.php`, `vulnerable/auth_logout.php`, `secure/auth_logout.php`, `profile.php`.
- **Penyebab**: Tanpa lockout, tanpa `session_regenerate_id(true)`, cookie sesi tanpa `HttpOnly`/`SameSite`, tanpa kebijakan password, dan logout tidak memanggil `session_destroy()`.
- **Perbaikan (Secure Mode)**: Lockout berbasis tabel `login_attempts`, regenerasi Session ID saat login, atribut cookie `HttpOnly` & `SameSite=Lax`, validasi `validate_strong_password()`, dan penghancuran sesi penuh saat logout.
- **Uji Ulang**: Periksa perubahan `VULNACAD_SESSID` saat login, atribut cookie di DevTools, dan pemblokiran setelah 5 kali login gagal.

### 8. A08:2025 — Software or Data Integrity Failures
- **Lokasi Kode**: `vulnerable/upload_handler.php`, `secure/upload_handler.php`, `vulnerable/import_handler.php`, `secure/import_handler.php`, `mahasiswa/dokumen.php`.
- **Penyebab**: Unggah dokumen tidak memeriksa MIME konten sebenarnya dan impor CSV tidak memverifikasi checksum SHA-256.
- **Perbaikan (Secure Mode)**: Pemeriksaan `finfo_file()` terhadap allowlist MIME, pencocokan ekstensi, penyimpanan hash SHA-256 dan verifikasi saat unduh, serta validasi checksum SHA-256 wajib pada impor CSV.
- **Uji Ulang**: Unggah CSV dengan checksum salah pada Secure Mode (harus ditolak dan dicatat) lalu ulangi dengan checksum template yang benar (harus berhasil).

### 9. A09:2025 — Security Logging and Alerting Failures
- **Lokasi Kode**: `includes/functions.php` (`log_security_event`), `security-lab/security-logs.php`.
- **Penyebab**: `log_security_event()` tidak menulis log pada Vulnerable Mode sehingga insiden keamanan tidak terpantau.
- **Perbaikan (Secure Mode)**: Pencatatan kejadian autentikasi, akses terlarang, perubahan data penting, dan pelanggaran integritas ke tabel `security_logs` tanpa menyimpan password/token, disertai flag `is_alert = 1` dan banner notifikasi pada halaman monitoring.
- **Uji Ulang**: Picu login gagal atau akses terlarang pada Secure Mode lalu verifikasi kemunculan entri dan alert pada `security-lab/security-logs.php`.

### 10. A10:2025 — Mishandling of Exceptional Conditions
- **Lokasi Kode**: `security-lab/exception-demo.php`, `secure/nilai_handler.php`, `secure/import_handler.php`.
- **Penyebab**: Exception menampilkan detail SQL/file internal ke pengguna dan operasi multi-langkah tidak dibungkus transaksi database.
- **Perbaikan (Secure Mode)**: Blok `try-catch` dengan pesan pengguna yang aman, pencatatan detail error ke audit log internal, serta `beginTransaction()` / `commit()` / `rollBack()` agar sistem selalu gagal secara aman (*fail securely*).
- **Uji Ulang**: Jalankan kedua simulasi di `security-lab/exception-demo.php` pada Secure Mode dan pastikan tidak ada data parsial di `index.php`.
