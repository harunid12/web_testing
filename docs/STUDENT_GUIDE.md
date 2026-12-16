# Panduan Praktikum Mahasiswa — VulnAcad OWASP Top 10:2025

Panduan ini disusun untuk membantu mahasiswa melakukan praktikum *Security Testing* secara terstruktur pada aplikasi lokal **VulnAcad** (`http://localhost/vulnacad/`).

> **Etika & Batasan Praktikum**: Seluruh pengujian hanya dilakukan pada instalasi lokal (`127.0.0.1` / `localhost`) milik Anda sendiri. Catat progres pengujian Anda pada menu **Security Lab → Vulnerability Testing**.

---

## Modul A01:2025 — Broken Access Control

1. **Tujuan Pengujian**: Memverifikasi apakah server menegakkan batasan hak akses berdasarkan peran (role) dan kepemilikan data.
2. **Konsep Kerentanan**: Terjadi ketika aplikasi hanya menyembunyikan menu pada antarmuka tetapi tidak memvalidasi otorisasi pengguna pada sisi server saat menerima permintaan.
3. **Halaman / Fitur yang Diuji**: `mahasiswa/detail.php?id=...`, `mahasiswa/nilai.php?mahasiswa_id=...`, `admin/index.php`, dan endpoint penghapusan data.
4. **Langkah Pengujian Bertahap**:
   - Masuk menggunakan akun mahasiswa (`mhs1`).
   - Buka halaman detail mahasiswa Anda dan amati parameter `id` pada URL.
   - Uji perubahan nilai parameter `id` ke nomor mahasiswa lain atau akses langsung URL `admin/index.php` melalui browser/Postman.
   - Uji hal yang sama pada parameter `mahasiswa_id` di halaman Transkrip & Nilai.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Server tetap menampilkan data milik mahasiswa lain atau membuka halaman administrator meskipun menu tidak ditampilkan.
6. **Hasil yang Diharapkan (Secure Mode)**: Server mengembalikan status `403 Forbidden`, mengarahkan kembali dengan pesan akses ditolak, dan mencatat percobaan tersebut pada Security Logs.
7. **Cara Mendokumentasikan Temuan**: Sertakan URL yang diuji, peran akun yang dipakai, tangkapan layar perbandingan respons pada kedua mode, serta rekomendasi penerapan pemeriksaan role dan kepemilikan di server.

---

## Modul A02:2025 — Security Misconfiguration

1. **Tujuan Pengujian**: Memeriksa kelengkapan HTTP Security Headers, pengaturan tampilan error PHP, serta perlindungan endpoint konfigurasi dan direktori contoh.
2. **Konsep Kerentanan**: Konfigurasi bawaan yang terlalu longgar (debug aktif, header keamanan hilang, daftar direktori terbuka) membocorkan informasi teknis yang mempermudah pemetaan sistem.
3. **Halaman / Fitur yang Diuji**: `security-lab/misconfig-demo.php` dan seluruh respons HTTP aplikasi melalui Browser DevTools / OWASP ZAP.
4. **Langkah Pengujian Bertahap**:
   - Buka Browser DevTools → tab **Network**, muat ulang halaman, dan periksa *Response Headers* (`X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`, `Referrer-Policy`).
   - Buka `security-lab/misconfig-demo.php` dan uji keempat skenario (Ringkasan, Lab Info, Directory Listing contoh, dan File Konfigurasi contoh).
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Header keamanan tidak muncul, `display_errors` aktif, dan endpoint contoh menampilkan isi direktori serta berkas konfigurasi simulasi.
6. **Hasil yang Diharapkan (Secure Mode)**: Header keamanan dikirim lengkap, `display_errors` nonaktif, dan akses endpoint sensitif diblokir dengan status `403 Forbidden`.
7. **Cara Mendokumentasikan Temuan**: Lampirkan perbandingan daftar *Response Headers* dan kode status HTTP antara kedua mode.

---

## Modul A03:2025 — Software Supply Chain Failures

1. **Tujuan Pengujian**: Memverifikasi bagaimana aplikasi mengelola inventaris komponen dan mendeteksi perubahan integritas berkas aset.
2. **Konsep Kerentanan**: Menggunakan komponen pihak ketiga tanpa pencatatan versi dan tanpa verifikasi checksum SHA-256 membuka risiko pemuatan berkas yang telah berubah atau tidak tepercaya.
3. **Halaman / Fitur yang Diuji**: `security-lab/supply-chain.php`.
4. **Langkah Pengujian Bertahap**:
   - Amati tabel manifest komponen, versi, status vendor, dan hash SHA-256.
   - Klik tombol **Simulasikan Perubahan File Komponen** untuk mengubah komentar berkas lokal simulasi.
   - Bandingkan keputusan loader pada Vulnerable Mode dan Secure Mode, lalu klik **Pulihkan File Asli** setelah selesai.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Komponen yang berubah checksum-nya atau berstatus tidak terverifikasi tetap diizinkan dimuat.
6. **Hasil yang Diharapkan (Secure Mode)**: Aplikasi mendeteksi ketidakcocokan SHA-256, memblokir pemuatan komponen, dan mencatat alert pada Security Logs.
7. **Cara Mendokumentasikan Temuan**: Catat perbedaan nilai hash *Expected* vs *Actual* dan keputusan loader pada kedua mode.

---

## Modul A04:2025 — Cryptographic Failures

1. **Tujuan Pengujian**: Memeriksa mekanisme penyimpanan kata sandi dan perlindungan informasi sensitif pengguna.
2. **Konsep Kerentanan**: Menyimpan kata sandi dalam bentuk teks biasa (*plaintext*) atau menampilkan data sensitif tanpa kontrol akses dan penyamaran menyebabkan kebocoran kredensial.
3. **Halaman / Fitur yang Diuji**: `security-lab/crypto-demo.php` dan `profile.php` (fitur Ubah Password).
4. **Langkah Pengujian Bertahap**:
   - Buka `security-lab/crypto-demo.php` dan amati format kredensial serta cakupan akun yang ditampilkan.
   - Coba ubah password pada `profile.php` dan amati perubahannya pada halaman demonstrasi.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Kolom password plaintext dari akun demo terlihat jelas untuk seluruh akun.
6. **Hasil yang Diharapkan (Secure Mode)**: Hanya menampilkan informasi akun pengguna yang sedang masuk dengan hash bcrypt tersamar; perubahan password menghapus nilai plaintext dan menyimpan hash `password_hash()`.
7. **Cara Mendokumentasikan Temuan**: Bandingkan format penyimpanan kredensial dan jelaskan alasan penggunaan algoritma hashing adaptif seperti bcrypt.

---

## Modul A05:2025 — Injection

1. **Tujuan Pengujian**: Menguji ketahanan form login, fitur pencarian, papan pengumuman/profil, dan simulator diagnostik terhadap masukan berkarakter khusus.
2. **Konsep Kerentanan**: Terjadi ketika masukan pengguna langsung digabungkan ke dalam perintah query database, dirender sebagai HTML mentah, atau diproses oleh parser tanpa validasi allowlist.
3. **Halaman / Fitur yang Diuji**: `auth/login.php`, `admin/mahasiswa.php` / `dosen/mahasiswa.php`, `dosen/nilai.php`, papan pengumuman `index.php`, bio `profile.php`, dan `security-lab/network-sim.php`.
4. **Langkah Pengujian Bertahap**:
   - Uji input pencarian mahasiswa dan nilai menggunakan karakter khusus tanda kutip atau markup HTML sederhana untuk mengamati reaksi query dan tampilan.
   - Uji penambahan komentar atau bio dengan tag pemformatan HTML sederhana untuk membandingkan apakah dirender sebagai HTML atau teks biasa.
   - Uji `security-lab/network-sim.php` dengan nama layanan terdaftar dibanding masukan berisi karakter pemisah.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Query pencarian rentan terhadap kesalahan sintaks SQL, teks pencarian/komentar dirender tanpa encoding HTML, dan parser simulator memproses token tambahan setelah pemisah.
6. **Hasil yang Diharapkan (Secure Mode)**: Prepared statement memperlakukan seluruh input pencarian sebagai data literal, `htmlspecialchars()` menampilkan karakter markup sebagai teks aman, dan allowlist menolak masukan di luar daftar layanan resmi.
7. **Cara Mendokumentasikan Temuan**: Catat titik input, jenis validasi/encoding yang hilang, dan bukti perbedaan perilaku antara kedua mode.

---

## Modul A06:2025 — Insecure Design

1. **Tujuan Pengujian**: Mengevaluasi apakah aturan bisnis akademik (batas SKS, duplikasi KRS, rentang nilai, penguncian nilai final) ditegakkan pada sisi server.
2. **Konsep Kerentanan**: Desain alur bisnis yang hanya mengandalkan batasan di sisi browser atau mempercayai parameter tersembunyi dari klien dapat dilewati melalui inspeksi form atau proxy lokal.
3. **Halaman / Fitur yang Diuji**: `mahasiswa/krs.php` dan `dosen/nilai.php`.
4. **Langkah Pengujian Bertahap**:
   - Pada `mahasiswa/krs.php`, coba mendaftarkan mata kuliah yang sama berulang kali atau melebihi batas 24 SKS, serta amati field tersembunyi `status` melalui DevTools/Burp Suite.
   - Pada `dosen/nilai.php` (akun dosen), coba memasukkan nilai di luar rentang 0–100 atau mengubah nilai yang sudah berstatus **Final**.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Sistem menerima pendaftaran duplikat/melebihi SKS, menerima perubahan parameter status, serta mengizinkan pengubahan nilai final atau di luar rentang.
6. **Hasil yang Diharapkan (Secure Mode)**: Server menolak duplikasi KRS, membatasi total 24 SKS, memaksa status awal `terdaftar`, memvalidasi rentang 0–100, dan mengunci nilai final.
7. **Cara Mendokumentasikan Temuan**: Jelaskan aturan bisnis yang dilanggar beserta bukti penolakan server pada Secure Mode.

---

## Modul A07:2025 — Authentication Failures

1. **Tujuan Pengujian**: Memeriksa kekuatan mekanisme login, manajemen Session ID, atribut cookie sesi, kebijakan kompleksitas password, dan proses logout.
2. **Konsep Kerentanan**: Tanpa pembatasan login gagal, regenerasi Session ID, flag cookie `HttpOnly`/`SameSite`, dan penghancuran sesi penuh saat logout, akun rentan terhadap pengambilalihan sesi dan penebakan kredensial.
3. **Halaman / Fitur yang Diuji**: `auth/login.php`, `auth/logout.php`, dan `profile.php`.
4. **Langkah Pengujian Bertahap**:
   - Catat nilai cookie `VULNACAD_SESSID` dan flag (`HttpOnly`, `SameSite`) pada DevTools sebelum dan sesudah login.
   - Uji beberapa kali percobaan login dengan password salah secara berturut-turut.
   - Uji perubahan password menggunakan kata sandi pendek/sederhana di `profile.php`.
   - Uji apakah cookie sesi dibersihkan setelah logout.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Tidak ada lockout, Session ID tetap sama sebelum/sesudah login, flag `HttpOnly` tidak aktif, dan password lemah diterima.
6. **Hasil yang Diharapkan (Secure Mode)**: Login diblokir setelah batas percobaan gagal tercapai, Session ID diregenerasi setelah login, cookie memakai `HttpOnly` & `SameSite=Lax`, password wajib memenuhi kebijakan kompleksitas, dan sesi dihancurkan penuh saat logout.
7. **Cara Mendokumentasikan Temuan**: Lampirkan tabel atribut cookie sebelum/sesudah login dan hasil uji lockout pada kedua mode.

---

## Modul A08:2025 — Software or Data Integrity Failures

1. **Tujuan Pengujian**: Memverifikasi integritas berkas pada proses unggah dokumen mahasiswa dan impor data CSV mahasiswa.
2. **Konsep Kerentanan**: Mempercayai ekstensi nama file tanpa memeriksa tipe konten asli (MIME) dan tanpa verifikasi checksum SHA-256 memungkinkan berkas tidak valid atau termodifikasi masuk ke sistem.
3. **Halaman / Fitur yang Diuji**: `mahasiswa/dokumen.php` dan `admin/import_mahasiswa.php`.
4. **Langkah Pengujian Bertahap**:
   - Pada `mahasiswa/dokumen.php`, unggah berkas teks biasa lalu bandingkan status integritas (SHA-256) pada Vulnerable Mode vs Secure Mode; uji juga berkas yang ekstensinya tidak cocok dengan isinya.
   - Pada `admin/import_mahasiswa.php`, unduh template CSV dan coba unggah tanpa checksum atau dengan checksum yang tidak sesuai.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Berkas diunggah dan diimpor tanpa verifikasi MIME konten maupun validasi SHA-256.
6. **Hasil yang Diharapkan (Secure Mode)**: Upload memeriksa tipe MIME asli via `finfo_file()` dan menyimpan hash SHA-256; impor CSV menolak berkas jika checksum SHA-256 tidak cocok.
7. **Cara Mendokumentasikan Temuan**: Sertakan riwayat pada tabel `import_history` atau status integritas dokumen pada kedua mode.

---

## Modul A09:2025 — Security Logging and Alerting Failures

1. **Tujuan Pengujian**: Mengamati apakah kejadian keamanan penting tercatat dalam audit log dan menghasilkan peringatan dini.
2. **Konsep Kerentanan**: Tanpa pencatatan kejadian keamanan dan mekanisme alert, aktivitas tidak sah tidak dapat dideteksi maupun diinvestigasi.
3. **Halaman / Fitur yang Diuji**: `security-lab/security-logs.php`.
4. **Langkah Pengujian Bertahap**:
   - Lakukan beberapa aksi uji (misalnya login gagal, percobaan akses halaman terlarang, atau impor dengan checksum salah) pada Vulnerable Mode, lalu periksa halaman Security Logs.
   - Ulangi aksi yang sama pada Secure Mode dan periksa kembali halaman Security Logs.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Kejadian keamanan tidak tercatat dan tidak ada peringatan yang muncul.
6. **Hasil yang Diharapkan (Secure Mode)**: Seluruh kejadian penting tercatat lengkap (waktu, severity, kode OWASP, IP, endpoint, detail tanpa password) dan kejadian berisiko tinggi menampilkan banner Alert.
7. **Cara Mendokumentasikan Temuan**: Bandingkan tangkapan layar tabel Security Logs pada kedua mode dan pastikan tidak ada informasi rahasia (password/token) yang tertulis dalam log.

---

## Modul A10:2025 — Mishandling of Exceptional Conditions

1. **Tujuan Pengujian**: Menguji respons aplikasi terhadap kondisi galat database dan kegagalan proses transaksi multi-langkah.
2. **Konsep Kerentanan**: Penanganan exception yang buruk membocorkan detail internal (struktur tabel, path file) dan meninggalkan data dalam kondisi parsial tidak konsisten ketika transaksi gagal di tengah proses.
3. **Halaman / Fitur yang Diuji**: `security-lab/exception-demo.php`.
4. **Langkah Pengujian Bertahap**:
   - Jalankan **Simulasi Error Database** dan amati pesan yang ditampilkan.
   - Jalankan **Simulasi Kegagalan Transaksi Multi-Langkah**, lalu periksa papan komentar di `index.php` untuk melihat apakah data parsial ikut tersimpan.
5. **Hasil yang Diharapkan (Vulnerable Mode)**: Detail galat internal PDO/path file tampil ke layar, dan simulasi transaksi meninggalkan baris data parsial pada database.
6. **Hasil yang Diharapkan (Secure Mode)**: Pesan aman generik ditampilkan ke pengguna, detail error dicatat ke audit log, dan `rollBack()` membatalkan seluruh perubahan parsial secara atomik.
7. **Cara Mendokumentasikan Temuan**: Bandingkan pesan error serta status konsistensi data sebelum dan sesudah simulasi pada kedua mode.
