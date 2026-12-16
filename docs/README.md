# VulnAcad — OWASP Top 10:2025 Security Testing Laboratory

**VulnAcad** adalah aplikasi web **Sistem Informasi Akademik Kampus** berbasis **PHP Native** dan **MySQL** yang dirancang khusus sebagai laboratorium praktik mata kuliah *Security Testing* untuk mempelajari **OWASP Top 10:2025**.

> **PERINGATAN KEAMANAN LABORATORIUM**
> Aplikasi ini sengaja memiliki kerentanan pada **Vulnerable Mode**. Gunakan **HANYA pada lingkungan lokal (`localhost` / `127.0.0.1`)** seperti XAMPP atau Laragon. Jangan pernah menerapkan Vulnerable Mode ke server publik atau jaringan eksternal.

## Teknologi yang Digunakan

- **Backend**: PHP Native 8.x (tanpa framework) dengan PDO (`utf8mb4`) dan PHP Session
- **Database**: MySQL / MariaDB (`vulnacad_lab`)
- **Frontend**: HTML5, CSS3, JavaScript, Bootstrap 5, Bootstrap Icons, Chart.js

## Konsep Dua Mode

1. **Vulnerable Mode**: Mengaktifkan implementasi fitur akademik yang mengandung kerentanan OWASP Top 10:2025 untuk keperluan pengujian dan observasi mahasiswa.
2. **Secure Mode**: Mengaktifkan implementasi backend yang sama fungsinya namun telah diperbaiki dengan praktik *secure coding* (prepared statements, RBAC server-side, CSRF token, bcrypt hashing, checksum SHA-256, rate limiting, audit logging, dan transaksi database dengan rollback).

Mode dapat diubah oleh **Dosen** atau **Administrator** melalui menu **Security Lab → Mode Configuration**.

## Role & Fitur Utama

| Role | Fitur Utama |
|---|---|
| **Administrator** | Dashboard statistik, Manajemen Mahasiswa (CRUD), Manajemen Dosen (CRUD), Manajemen Mata Kuliah (CRUD), Seluruh Nilai & Penguncian Nilai, Impor CSV Mahasiswa, Security Lab & Mode Configuration |
| **Dosen** | Portal Dosen, Direktori & Detail Mahasiswa, Input & Manajemen Nilai, Security Lab, Panduan Dosen, Mode Configuration |
| **Mahasiswa** | Portal Mahasiswa, Biodata & Detail Mahasiswa, Pendaftaran Mata Kuliah (KRS), Transkrip & Nilai, Upload & Download Dokumen, Profil Pengguna, Security Lab (Overview, Vulnerability Testing, Logs, Docs) |

## Akun Demo Laboratorium Lokal

| Role | Username | Password |
|---|---|---|
| Administrator | `admin` | `AdminLab#2025` |
| Dosen 1 | `dosen1` | `DosenLab#2025` |
| Dosen 2 | `dosen2` | `DosenLab#2025` |
| Mahasiswa 1–5 | `mhs1` .. `mhs5` | `MhsLab#2025` |

## Daftar Dokumentasi

- [INSTALLATION.md](INSTALLATION.md) — Panduan instalasi XAMPP/Laragon & MySQL
- [STUDENT_GUIDE.md](STUDENT_GUIDE.md) — Panduan praktikum pengujian mahasiswa (A01–A10)
- [INSTRUCTOR_GUIDE.md](INSTRUCTOR_GUIDE.md) — Panduan pengajar, akar masalah, dan verifikasi perbaikan
- [OWASP_MAPPING.md](OWASP_MAPPING.md) — Pemetaan OWASP Top 10:2025 terhadap file kode sumber
