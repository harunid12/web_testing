<?php
/**
 * Secure Mode: Student CSV Import Handler (A08 Software or Data Integrity Failures)
 * - Requires expected SHA-256 checksum and verifies against server-computed hash
 * - Validates file MIME type is plain text/CSV
 * - Strictly validates each row (NIM format, email format, non-empty fields)
 * - Uses DB transaction with rollback on error
 * - Records full audit trail in import_history and security_logs
 */
function secure_import_mahasiswa(array $file, array $post, int $userId): array
{
    if (empty($file['tmp_name']) || $file['error'] !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'File CSV tidak ditemukan atau gagal diunggah.'];
    }

    $db = get_db();
    $origName = basename((string)$file['name']);
    $expected = strtolower(trim((string)($post['expected_checksum'] ?? '')));
    $actual   = hash_file('sha256', $file['tmp_name']);

    // 1. Verify SHA-256 Checksum (A08)
    if ($expected === '' || !preg_match('/^[a-f0-9]{64}$/', $expected) || !hash_equals($expected, $actual)) {
        $hist = $db->prepare(
            'INSERT INTO import_history (uploaded_by, file_name, expected_checksum, actual_checksum, checksum_valid, total_rows, imported_rows, status, notes)
             VALUES (?, ?, ?, ?, 0, 0, 0, "rejected", "Ditolak: SHA-256 checksum tidak cocok atau tidak valid.")'
        );
        $hist->execute([$userId, $origName, $expected ?: null, $actual]);

        log_security_event(
            'IMPORT_CHECKSUM_MISMATCH',
            'HIGH',
            'A08:2025',
            "Impor file '{$origName}' ditolak karena ketidakcocokan SHA-256 checksum.",
            true
        );
        return ['ok' => false, 'message' => 'Impor ditolak: Checksum SHA-256 wajib diisi dan harus cocok dengan hash file yang diunggah.'];
    }

    // 2. Verify MIME type
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($file['tmp_name']);
    if (!in_array($mime, ['text/plain', 'text/csv', 'application/csv', 'application/vnd.ms-excel'], true)) {
        return ['ok' => false, 'message' => 'Tipe file tidak valid. Hanya file CSV teks murni yang diperbolehkan.'];
    }

    $handle = fopen($file['tmp_name'], 'r');
    if (!$handle) {
        return ['ok' => false, 'message' => 'Gagal membaca file CSV.'];
    }

    $header = fgetcsv($handle);
    $total = 0;
    $imported = 0;

    try {
        $db->beginTransaction();
        $stmt = $db->prepare(
            'INSERT INTO mahasiswa (nim, nama, email, program_studi, no_telp, alamat)
             VALUES (?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE nama = VALUES(nama), email = VALUES(email), program_studi = VALUES(program_studi)'
        );

        while (($row = fgetcsv($handle)) !== false) {
            if (count($row) < 4) continue;
            $total++;
            $nim    = trim($row[0]);
            $nama   = trim($row[1]);
            $email  = trim($row[2]);
            $prodi  = trim($row[3]);
            $telp   = trim($row[4] ?? '');
            $alamat = trim($row[5] ?? '');

            if (!preg_match('/^[0-9]{6,20}$/', $nim) || $nama === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || $prodi === '') {
                continue;
            }

            $stmt->execute([$nim, $nama, $email, $prodi, $telp, $alamat]);
            $imported++;
        }
        fclose($handle);
        $db->commit();

        $hist = $db->prepare(
            'INSERT INTO import_history (uploaded_by, file_name, expected_checksum, actual_checksum, checksum_valid, total_rows, imported_rows, status, notes)
             VALUES (?, ?, ?, ?, 1, ?, ?, "success", "Impor terverifikasi SHA-256 dan validasi data.")'
        );
        $hist->execute([$userId, $origName, $expected, $actual, $total, $imported]);

        log_security_event('IMPORT_MAHASISWA_SUCCESS', 'INFO', 'A08:2025', "Impor CSV '{$origName}' berhasil ({$imported}/{$total} baris) dengan checksum valid.");
        return ['ok' => true, 'message' => "Impor aman berhasil: {$imported} dari {$total} baris valid telah disimpan."];
    } catch (Throwable $e) {
        if (is_resource($handle)) fclose($handle);
        if ($db->inTransaction()) $db->rollBack();
        log_security_event('IMPORT_ERROR', 'HIGH', 'A10:2025', 'Kesalahan transaksi saat impor CSV mahasiswa.', true);
        return ['ok' => false, 'message' => 'Terjadi kesalahan saat memproses impor. Seluruh perubahan telah dibatalkan (rollback).'];
    }
}
