<?php
/**
 * Vulnerable Mode: Student CSV Import Handler (A08 Software or Data Integrity Failures)
 * - Does not verify SHA-256 checksum of uploaded CSV file
 * - Accepts unvalidated fields and client-provided status overrides
 */
function vulnerable_import_mahasiswa(array $file, array $post, int $userId): array
{
    if (empty($file['tmp_name']) || $file['error'] !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'File CSV tidak ditemukan atau gagal diunggah.'];
    }

    $db = get_db();
    $origName = basename((string)$file['name']);
    $expected = trim((string)($post['expected_checksum'] ?? ''));
    $actual   = hash_file('sha256', $file['tmp_name']);

    $handle = fopen($file['tmp_name'], 'r');
    if (!$handle) {
        return ['ok' => false, 'message' => 'Tidak dapat membaca file CSV.'];
    }

    $header = fgetcsv($handle);
    $total = 0;
    $imported = 0;
    while (($row = fgetcsv($handle)) !== false) {
        if (count($row) < 4) continue;
        $total++;
        $nim   = trim($row[0]);
        $nama  = trim($row[1]);
        $email = trim($row[2]);
        $prodi = trim($row[3]);
        $telp  = trim($row[4] ?? '');
        $alamat = trim($row[5] ?? '');

        try {
            $stmt = $db->prepare(
                'INSERT INTO mahasiswa (nim, nama, email, program_studi, no_telp, alamat)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON DUPLICATE KEY UPDATE nama = VALUES(nama), email = VALUES(email), program_studi = VALUES(program_studi)'
            );
            $stmt->execute([$nim, $nama, $email, $prodi, $telp, $alamat]);
            $imported++;
        } catch (PDOException $e) {
            // Skips validation errors silently in Vulnerable Mode
        }
    }
    fclose($handle);

    $hist = $db->prepare(
        'INSERT INTO import_history (uploaded_by, file_name, expected_checksum, actual_checksum, checksum_valid, total_rows, imported_rows, status, notes)
         VALUES (?, ?, ?, ?, 0, ?, ?, "success", "Impor dijalankan pada Vulnerable Mode tanpa verifikasi integritas checksum.")'
    );
    $hist->execute([$userId, $origName, $expected ?: null, $actual, $total, $imported]);

    return ['ok' => true, 'message' => "Impor selesai: {$imported} dari {$total} baris diproses (checksum tidak diverifikasi)."];
}
