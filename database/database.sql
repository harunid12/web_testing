-- ============================================================================
-- VulnAcad - OWASP Top 10:2025 Security Testing Laboratory
-- Database Schema & Dummy Data (MySQL 8.0+ / MariaDB 10.4+)
-- ONLY FOR LOCAL EDUCATIONAL LAB USE (XAMPP / Laragon on localhost)
-- ============================================================================

CREATE DATABASE IF NOT EXISTS `web_lemah`
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE `web_lemah`;

SET FOREIGN_KEY_CHECKS = 0;

DROP TABLE IF EXISTS `lab_testing_progress`;
DROP TABLE IF EXISTS `import_history`;
DROP TABLE IF EXISTS `component_manifest`;
DROP TABLE IF EXISTS `lab_settings`;
DROP TABLE IF EXISTS `login_attempts`;
DROP TABLE IF EXISTS `security_logs`;
DROP TABLE IF EXISTS `komentar`;
DROP TABLE IF EXISTS `dokumen`;
DROP TABLE IF EXISTS `nilai`;
DROP TABLE IF EXISTS `krs`;
DROP TABLE IF EXISTS `mata_kuliah`;
DROP TABLE IF EXISTS `mahasiswa`;
DROP TABLE IF EXISTS `dosen`;
DROP TABLE IF EXISTS `users`;

SET FOREIGN_KEY_CHECKS = 1;

-- 1. Users
CREATE TABLE `users` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `username` VARCHAR(60) NOT NULL,
  `password_hash` VARCHAR(255) NOT NULL,
  `password_plain` VARCHAR(100) NULL COMMENT 'Lab-only column for A04 Cryptographic Failures in Vulnerable Mode',
  `full_name` VARCHAR(120) NOT NULL,
  `email` VARCHAR(120) NOT NULL,
  `role` ENUM('admin', 'dosen', 'mahasiswa') NOT NULL DEFAULT 'mahasiswa',
  `bio` TEXT NULL,
  `is_active` TINYINT(1) NOT NULL DEFAULT 1,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_users_username` (`username`),
  KEY `idx_users_role` (`role`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Dosen
CREATE TABLE `dosen` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT UNSIGNED NULL,
  `nidn` VARCHAR(30) NOT NULL,
  `nama` VARCHAR(120) NOT NULL,
  `email` VARCHAR(120) NOT NULL,
  `departemen` VARCHAR(100) NOT NULL DEFAULT 'Teknik Informatika',
  `no_telp` VARCHAR(30) NULL,
  `alamat` TEXT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_dosen_nidn` (`nidn`),
  KEY `idx_dosen_user` (`user_id`),
  CONSTRAINT `fk_dosen_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Mahasiswa
CREATE TABLE `mahasiswa` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT UNSIGNED NULL,
  `nim` VARCHAR(30) NOT NULL,
  `nama` VARCHAR(120) NOT NULL,
  `email` VARCHAR(120) NOT NULL,
  `program_studi` VARCHAR(100) NOT NULL,
  `alamat` TEXT NULL,
  `no_telp` VARCHAR(30) NULL,
  `semester` TINYINT UNSIGNED NOT NULL DEFAULT 1,
  `status_akademik` ENUM('aktif', 'cuti', 'lulus') NOT NULL DEFAULT 'aktif',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_mahasiswa_nim` (`nim`),
  KEY `idx_mahasiswa_user` (`user_id`),
  CONSTRAINT `fk_mahasiswa_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Mata Kuliah
CREATE TABLE `mata_kuliah` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `kode_mk` VARCHAR(20) NOT NULL,
  `nama_mk` VARCHAR(120) NOT NULL,
  `sks` TINYINT UNSIGNED NOT NULL DEFAULT 3,
  `semester` TINYINT UNSIGNED NOT NULL DEFAULT 1,
  `kuota` SMALLINT UNSIGNED NOT NULL DEFAULT 40,
  `dosen_id` INT UNSIGNED NULL,
  `deskripsi` TEXT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_mk_kode` (`kode_mk`),
  KEY `idx_mk_dosen` (`dosen_id`),
  CONSTRAINT `fk_mk_dosen` FOREIGN KEY (`dosen_id`) REFERENCES `dosen` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. KRS (Pendaftaran Mata Kuliah - supports A06 Insecure Design)
CREATE TABLE `krs` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mahasiswa_id` INT UNSIGNED NOT NULL,
  `mata_kuliah_id` INT UNSIGNED NOT NULL,
  `semester_akademik` VARCHAR(20) NOT NULL DEFAULT '2025/2026-1',
  `status` ENUM('terdaftar', 'disetujui', 'ditolak') NOT NULL DEFAULT 'terdaftar',
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_krs_mhs` (`mahasiswa_id`),
  KEY `idx_krs_mk` (`mata_kuliah_id`),
  CONSTRAINT `fk_krs_mhs` FOREIGN KEY (`mahasiswa_id`) REFERENCES `mahasiswa` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_krs_mk` FOREIGN KEY (`mata_kuliah_id`) REFERENCES `mata_kuliah` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Nilai
CREATE TABLE `nilai` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mahasiswa_id` INT UNSIGNED NOT NULL,
  `mata_kuliah_id` INT UNSIGNED NOT NULL,
  `dosen_id` INT UNSIGNED NULL,
  `nilai_tugas` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  `nilai_uts` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  `nilai_uas` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  `nilai_akhir` DECIMAL(5,2) NOT NULL DEFAULT 0.00,
  `grade` VARCHAR(5) NOT NULL DEFAULT 'E',
  `catatan` TEXT NULL,
  `status_final` TINYINT(1) NOT NULL DEFAULT 0,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_nilai_mhs` (`mahasiswa_id`),
  KEY `idx_nilai_mk` (`mata_kuliah_id`),
  KEY `idx_nilai_dosen` (`dosen_id`),
  CONSTRAINT `fk_nilai_mhs` FOREIGN KEY (`mahasiswa_id`) REFERENCES `mahasiswa` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_nilai_mk` FOREIGN KEY (`mata_kuliah_id`) REFERENCES `mata_kuliah` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_nilai_dosen` FOREIGN KEY (`dosen_id`) REFERENCES `dosen` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 7. Dokumen
CREATE TABLE `dokumen` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `mahasiswa_id` INT UNSIGNED NOT NULL,
  `uploaded_by` INT UNSIGNED NOT NULL,
  `judul` VARCHAR(150) NOT NULL,
  `kategori` VARCHAR(60) NOT NULL DEFAULT 'Dokumen Akademik',
  `file_name` VARCHAR(200) NOT NULL,
  `stored_name` VARCHAR(200) NOT NULL,
  `mime_type` VARCHAR(100) NOT NULL,
  `file_size` INT UNSIGNED NOT NULL DEFAULT 0,
  `sha256_hash` VARCHAR(64) NULL,
  `is_verified` TINYINT(1) NOT NULL DEFAULT 0,
  `uploaded_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_dokumen_mhs` (`mahasiswa_id`),
  KEY `idx_dokumen_user` (`uploaded_by`),
  CONSTRAINT `fk_dokumen_mhs` FOREIGN KEY (`mahasiswa_id`) REFERENCES `mahasiswa` (`id`) ON DELETE CASCADE,
  CONSTRAINT `fk_dokumen_user` FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 8. Komentar (Academic notes & forum - supports A05 Stored XSS)
CREATE TABLE `komentar` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT UNSIGNED NOT NULL,
  `context_type` ENUM('dashboard', 'mahasiswa', 'mata_kuliah') NOT NULL DEFAULT 'dashboard',
  `context_id` INT UNSIGNED NOT NULL DEFAULT 0,
  `isi_komentar` TEXT NOT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_komentar_user` (`user_id`),
  KEY `idx_komentar_context` (`context_type`, `context_id`),
  CONSTRAINT `fk_komentar_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 9. Security Logs (A09 Security Logging & Alerting)
CREATE TABLE `security_logs` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT UNSIGNED NULL,
  `username` VARCHAR(60) NULL,
  `event_type` VARCHAR(60) NOT NULL,
  `severity` ENUM('INFO', 'WARNING', 'HIGH', 'CRITICAL') NOT NULL DEFAULT 'INFO',
  `owasp_code` VARCHAR(20) NULL,
  `ip_address` VARCHAR(45) NOT NULL DEFAULT '127.0.0.1',
  `user_agent` VARCHAR(255) NULL,
  `endpoint` VARCHAR(255) NULL,
  `details` TEXT NULL,
  `is_alert` TINYINT(1) NOT NULL DEFAULT 0,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_logs_event` (`event_type`),
  KEY `idx_logs_severity` (`severity`),
  KEY `idx_logs_alert` (`is_alert`),
  KEY `idx_logs_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 10. Login Attempts (A06 & A07 Rate Limiting / Lockout)
CREATE TABLE `login_attempts` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `username` VARCHAR(60) NOT NULL,
  `ip_address` VARCHAR(45) NOT NULL,
  `success` TINYINT(1) NOT NULL DEFAULT 0,
  `attempted_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_attempts_lookup` (`username`, `ip_address`, `attempted_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 11. Lab Settings
CREATE TABLE `lab_settings` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `setting_key` VARCHAR(60) NOT NULL,
  `setting_value` VARCHAR(255) NOT NULL,
  `updated_by` INT UNSIGNED NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_lab_settings_key` (`setting_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 12. Component Manifest (A03 Software Supply Chain)
CREATE TABLE `component_manifest` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `component_name` VARCHAR(100) NOT NULL,
  `version` VARCHAR(40) NOT NULL,
  `vendor` VARCHAR(100) NOT NULL,
  `file_path` VARCHAR(200) NOT NULL,
  `expected_sha256` VARCHAR(64) NOT NULL,
  `actual_sha256` VARCHAR(64) NULL,
  `is_verified` TINYINT(1) NOT NULL DEFAULT 1,
  `risk_level` ENUM('LOW', 'MEDIUM', 'HIGH') NOT NULL DEFAULT 'LOW',
  `notes` TEXT NULL,
  `last_checked_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 13. Import History (A08 Data Integrity)
CREATE TABLE `import_history` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `uploaded_by` INT UNSIGNED NOT NULL,
  `file_name` VARCHAR(200) NOT NULL,
  `expected_checksum` VARCHAR(64) NULL,
  `actual_checksum` VARCHAR(64) NULL,
  `checksum_valid` TINYINT(1) NOT NULL DEFAULT 0,
  `total_rows` INT UNSIGNED NOT NULL DEFAULT 0,
  `imported_rows` INT UNSIGNED NOT NULL DEFAULT 0,
  `status` ENUM('success', 'rejected', 'partial') NOT NULL DEFAULT 'success',
  `notes` TEXT NULL,
  `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_import_user` (`uploaded_by`),
  CONSTRAINT `fk_import_user` FOREIGN KEY (`uploaded_by`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 14. Lab Testing Progress (Per-student OWASP progress tracker)
CREATE TABLE `lab_testing_progress` (
  `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
  `user_id` INT UNSIGNED NOT NULL,
  `owasp_code` VARCHAR(15) NOT NULL,
  `status` ENUM('belum_diuji', 'sedang_diuji', 'selesai') NOT NULL DEFAULT 'belum_diuji',
  `notes` TEXT NULL,
  `updated_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uq_progress_user_owasp` (`user_id`, `owasp_code`),
  CONSTRAINT `fk_progress_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================================
-- SEED DATA (LOCAL LAB DEMO ACCOUNTS & ACADEMIC DATA)
-- Credentials:
--   Admin     : admin  / AdminLab#2025
--   Dosen 1   : dosen1 / DosenLab#2025
--   Dosen 2   : dosen2 / DosenLab#2025
--   Mahasiswa : mhs1 .. mhs5 / MhsLab#2025
-- ============================================================================

INSERT INTO `users` (`id`, `username`, `password_hash`, `password_plain`, `full_name`, `email`, `role`, `bio`) VALUES
(1, 'admin',  '$2y$12$dYQJWTaXafjS19MMyAoc9OrgF2kBP2id4QySKl.QI0FDh48wxYDbm', 'AdminLab#2025', 'Administrator Akademik', 'admin@vulnacad.local', 'admin', 'Administrator Sistem Informasi Akademik VulnAcad.'),
(2, 'dosen1', '$2y$12$ebmVT5JbIJEboVbkTk.4BOJ4uptDiWNZOfBuxvhLZvOU7DeFGUOAu', 'DosenLab#2025', 'Dr. Hendra Wijaya, M.Kom.', 'hendra.wijaya@vulnacad.local', 'dosen', 'Dosen pengampu mata kuliah Keamanan Informasi dan Pemrograman Web.'),
(3, 'dosen2', '$2y$12$ebmVT5JbIJEboVbkTk.4BOJ4uptDiWNZOfBuxvhLZvOU7DeFGUOAu', 'DosenLab#2025', 'Prof. Siti Rahmawati, Ph.D.', 'siti.rahmawati@vulnacad.local', 'dosen', 'Dosen pengampu Basis Data dan Rekayasa Perangkat Lunak.'),
(4, 'mhs1',   '$2y$12$J9cRfT/W5D5w7nBatPxr0uq4GH3EKhl4hfhvLzQ5VhwdpTkp2XV4q', 'MhsLab#2025',   'Andi Pratama', 'andi.pratama@student.vulnacad.local', 'mahasiswa', 'Mahasiswa Teknik Informatika semester 5, minat di bidang AppSec.'),
(5, 'mhs2',   '$2y$12$J9cRfT/W5D5w7nBatPxr0uq4GH3EKhl4hfhvLzQ5VhwdpTkp2XV4q', 'MhsLab#2025',   'Budi Santoso', 'budi.santoso@student.vulnacad.local', 'mahasiswa', 'Mahasiswa Sistem Informasi semester 5.'),
(6, 'mhs3',   '$2y$12$J9cRfT/W5D5w7nBatPxr0uq4GH3EKhl4hfhvLzQ5VhwdpTkp2XV4q', 'MhsLab#2025',   'Citra Lestari', 'citra.lestari@student.vulnacad.local', 'mahasiswa', 'Mahasiswa Teknik Informatika semester 3.'),
(7, 'mhs4',   '$2y$12$J9cRfT/W5D5w7nBatPxr0uq4GH3EKhl4hfhvLzQ5VhwdpTkp2XV4q', 'MhsLab#2025',   'Dewi Anggraini', 'dewi.anggraini@student.vulnacad.local', 'mahasiswa', 'Mahasiswa Rekayasa Perangkat Lunak semester 5.'),
(8, 'mhs5',   '$2y$12$J9cRfT/W5D5w7nBatPxr0uq4GH3EKhl4hfhvLzQ5VhwdpTkp2XV4q', 'MhsLab#2025',   'Eko Saputra', 'eko.saputra@student.vulnacad.local', 'mahasiswa', 'Mahasiswa Teknik Informatika semester 7.');

INSERT INTO `dosen` (`id`, `user_id`, `nidn`, `nama`, `email`, `departemen`, `no_telp`, `alamat`) VALUES
(1, 2, '0412058801', 'Dr. Hendra Wijaya, M.Kom.', 'hendra.wijaya@vulnacad.local', 'Teknik Informatika', '0812-3000-0101', 'Jl. Kampus Merdeka No. 12, Bandung'),
(2, 3, '0418097902', 'Prof. Siti Rahmawati, Ph.D.', 'siti.rahmawati@vulnacad.local', 'Sistem Informasi', '0812-3000-0102', 'Jl. Pendidikan No. 45, Bandung');

INSERT INTO `mahasiswa` (`id`, `user_id`, `nim`, `nama`, `email`, `program_studi`, `alamat`, `no_telp`, `semester`, `status_akademik`) VALUES
(1, 4, '2025010001', 'Andi Pratama', 'andi.pratama@student.vulnacad.local', 'Teknik Informatika', 'Jl. Melati No. 10, Bandung', '0813-4000-0001', 5, 'aktif'),
(2, 5, '2025010002', 'Budi Santoso', 'budi.santoso@student.vulnacad.local', 'Sistem Informasi', 'Jl. Mawar No. 22, Bandung', '0813-4000-0002', 5, 'aktif'),
(3, 6, '2025010003', 'Citra Lestari', 'citra.lestari@student.vulnacad.local', 'Teknik Informatika', 'Jl. Kenanga No. 8, Cimahi', '0813-4000-0003', 3, 'aktif'),
(4, 7, '2025010004', 'Dewi Anggraini', 'dewi.anggraini@student.vulnacad.local', 'Rekayasa Perangkat Lunak', 'Jl. Anggrek No. 15, Bandung', '0813-4000-0004', 5, 'aktif'),
(5, 8, '2025010005', 'Eko Saputra', 'eko.saputra@student.vulnacad.local', 'Teknik Informatika', 'Jl. Dahlia No. 31, Bandung', '0813-4000-0005', 7, 'aktif');

INSERT INTO `mata_kuliah` (`id`, `kode_mk`, `nama_mk`, `sks`, `semester`, `kuota`, `dosen_id`, `deskripsi`) VALUES
(1, 'IF101', 'Pemrograman Web Lanjut', 3, 5, 40, 1, 'Pengembangan aplikasi web modern dengan arsitektur server-side PHP Native dan MySQL.'),
(2, 'IF202', 'Keamanan Informasi & Security Testing', 3, 5, 35, 1, 'Pengujian keamanan aplikasi web berdasarkan standar OWASP Top 10:2025.'),
(3, 'SI303', 'Basis Data Relasional', 3, 3, 40, 2, 'Perancangan skema relasional, normalisasi, transaksi, dan optimasi query SQL.'),
(4, 'RPL404', 'Rekayasa Perangkat Lunak Aman', 3, 5, 35, 2, 'Siklus pengembangan perangkat lunak dengan prinsip Secure SDLC dan threat modeling.'),
(5, 'IF505', 'Jaringan Komputer & Protokol', 3, 5, 40, 1, 'Arsitektur jaringan, HTTP/TLS, dan diagnosa konektivitas layanan kampus.');

INSERT INTO `krs` (`mahasiswa_id`, `mata_kuliah_id`, `semester_akademik`, `status`) VALUES
(1, 1, '2025/2026-1', 'disetujui'),
(1, 2, '2025/2026-1', 'disetujui'),
(1, 3, '2025/2026-1', 'disetujui'),
(2, 1, '2025/2026-1', 'disetujui'),
(2, 4, '2025/2026-1', 'disetujui'),
(3, 2, '2025/2026-1', 'disetujui'),
(3, 3, '2025/2026-1', 'terdaftar'),
(4, 2, '2025/2026-1', 'disetujui'),
(4, 4, '2025/2026-1', 'disetujui'),
(5, 1, '2025/2026-1', 'disetujui'),
(5, 5, '2025/2026-1', 'disetujui');

INSERT INTO `nilai` (`mahasiswa_id`, `mata_kuliah_id`, `dosen_id`, `nilai_tugas`, `nilai_uts`, `nilai_uas`, `nilai_akhir`, `grade`, `catatan`, `status_final`) VALUES
(1, 1, 1, 88.00, 84.00, 90.00, 87.60, 'A', 'Sangat baik dalam implementasi backend.', 1),
(1, 2, 1, 92.00, 88.00, 94.00, 91.60, 'A', 'Laporan analisis kerentanan sangat terstruktur.', 0),
(1, 3, 2, 80.00, 78.00, 82.00, 80.20, 'A-', 'Desain relasi database sudah tepat.', 1),
(2, 1, 1, 75.00, 72.00, 78.00, 75.30, 'B+', 'Perlu peningkatan pada validasi input.', 0),
(2, 4, 2, 85.00, 82.00, 86.00, 84.50, 'A-', 'Dokumentasi kebutuhan fungsional lengkap.', 1),
(3, 2, 1, 70.00, 68.00, 74.00, 71.00, 'B', 'Cukup baik, perbaiki verifikasi kasus uji.', 0),
(4, 2, 1, 90.00, 86.00, 88.00, 88.00, 'A', 'Aktif dalam diskusi kelas security testing.', 1),
(4, 4, 2, 82.00, 80.00, 84.00, 82.20, 'A-', 'Arsitektur aplikasi rapi.', 0),
(5, 1, 1, 78.00, 76.00, 80.00, 78.20, 'B+', 'Konsisten dalam pengerjaan praktikum.', 0),
(5, 5, 1, 84.00, 82.00, 85.00, 83.80, 'A-', 'Pemahaman protokol HTTP sangat baik.', 1);

INSERT INTO `komentar` (`user_id`, `context_type`, `context_id`, `isi_komentar`) VALUES
(2, 'dashboard', 0, 'Selamat datang di Semester Ganjil 2025/2026. Pastikan seluruh mahasiswa menyelesaikan pendaftaran KRS sebelum batas waktu.'),
(3, 'dashboard', 0, 'Jadwal praktikum Security Testing dilaksanakan di Lab Cyber setiap hari Selasa pukul 10:00 WIB.'),
(4, 'dashboard', 0, 'Terima kasih Bapak/Ibu dosen, dokumen pendukung semester ini sudah mulai diunggah.');

INSERT INTO `lab_settings` (`setting_key`, `setting_value`, `updated_by`) VALUES
('security_mode', 'vulnerable', 1),
('rate_limit_max_attempts', '5', 1),
('rate_limit_window_minutes', '15', 1),
('max_sks_limit', '24', 1),
('lab_environment_notice', 'Laboratorium Lokal OWASP Top 10:2025 - Hanya untuk pengujian lokal', 1);

INSERT INTO `component_manifest` (`component_name`, `version`, `vendor`, `file_path`, `expected_sha256`, `actual_sha256`, `is_verified`, `risk_level`, `notes`) VALUES
('Bootstrap UI Framework (CDN)', '5.3.3', 'Bootstrap Team', 'external/bootstrap-5.3.3', 'c90437234946478c620a186b4d2b462a3e8b959a9c8e2a1f4b0c7e5d2a1b3c4d', 'c90437234946478c620a186b4d2b462a3e8b959a9c8e2a1f4b0c7e5d2a1b3c4d', 1, 'LOW', 'Komponen UI resmi dengan versi terkunci.'),
('VulnAcad Chart Helper', '1.4.2', 'VulnAcad Internal', 'assets/vendor-sim/chart-helper.js', '93136a36a90fc69c9f34f96bfe4b969fd7042b2b3cbde9b877d3e104db04189a', '93136a36a90fc69c9f34f96bfe4b969fd7042b2b3cbde9b877d3e104db04189a', 1, 'LOW', 'Helper grafik lokal terverifikasi SHA-256.'),
('PDF Preview Simulator', '2.1.0', 'VulnAcad Internal', 'assets/vendor-sim/pdf-preview-sim.js', 'ba268a1cae83c57bf713df866b380ddaf250eca712d44560b1ea40ca557af467', 'ba268a1cae83c57bf713df866b380ddaf250eca712d44560b1ea40ca557af467', 1, 'LOW', 'Komponen pratinjau dokumen terverifikasi SHA-256.'),
('Legacy Table Export Plugin', '0.9.4-beta', 'ThirdParty-Unverified-Sim', 'assets/vendor-sim/table-export-sim.js', 'ef5ff4045ad516af8235684df783cb42ed3edaaa1a254df4d00ae49be00561af', 'ef5ff4045ad516af8235684df783cb42ed3edaaa1a254df4d00ae49be00561af', 0, 'HIGH', 'Simulasi komponen pihak ketiga versi beta tanpa verifikasi vendor untuk skenario A03.');

INSERT INTO `security_logs` (`user_id`, `username`, `event_type`, `severity`, `owasp_code`, `ip_address`, `user_agent`, `endpoint`, `details`, `is_alert`) VALUES
(1, 'admin', 'SYSTEM_INIT', 'INFO', NULL, '127.0.0.1', 'VulnAcad-Installer', '/database/database.sql', 'Inisialisasi awal basis data VulnAcad Security Testing Lab.', 0);
