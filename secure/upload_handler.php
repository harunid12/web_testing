<?php
/**
 * Secure Mode: Document Upload Handler (A08 Software or Data Integrity Failures)
 * - Validates file size (max 2MB)
 * - Validates real MIME type via finfo_file() against strict allowlist
 * - Validates extension matches MIME type
 * - Generates random stored filename inside UPLOAD_DIR
 * - Computes & stores SHA-256 integrity hash
 * - Logs upload event
 */
function secure_upload_document(array $file, array $post, int $mahasiswaId, int $userId): array
{
    if (empty($file['tmp_name']) || $file['error'] !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'Unggahan file gagal atau tidak ada file yang dipilih.'];
    }

    $maxBytes = 2 * 1024 * 1024; // 2 MB
    if ((int)$file['size'] > $maxBytes) {
        return ['ok' => false, 'message' => 'Ukuran file melebihi batas maksimal 2 MB.'];
    }

    $allowedMimes = [
        'application/pdf' => 'pdf',
        'image/jpeg'      => 'jpg',
        'image/png'       => 'png',
        'text/plain'      => 'txt',
    ];

    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $realMime = $finfo->file($file['tmp_name']);
    if (!isset($allowedMimes[$realMime])) {
        log_security_event(
            'UPLOAD_REJECTED_MIME',
            'WARNING',
            'A08:2025',
            'File ditolak karena tipe MIME aktual tidak diizinkan: ' . (string)$realMime,
            true
        );
        return ['ok' => false, 'message' => 'Tipe file tidak diizinkan. Hanya PDF, JPG, PNG, dan TXT yang diperbolehkan berdasarkan isi file.'];
    }

    $origName = basename((string)$file['name']);
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $expectedExt = $allowedMimes[$realMime];
    if ($ext !== $expectedExt && !($expectedExt === 'jpg' && $ext === 'jpeg')) {
        log_security_event('UPLOAD_EXT_MISMATCH', 'WARNING', 'A08:2025', "Ekstensi file (.{$ext}) tidak sesuai dengan MIME aktual ({$realMime}).", true);
        return ['ok' => false, 'message' => 'Ekstensi file tidak cocok dengan konten asli file.'];
    }

    if (!is_dir(UPLOAD_DIR)) {
        mkdir(UPLOAD_DIR, 0755, true);
    }

    $sha256 = hash_file('sha256', $file['tmp_name']);
    $storedName = bin2hex(random_bytes(16)) . '.' . $expectedExt;
    $destPath = UPLOAD_DIR . DIRECTORY_SEPARATOR . $storedName;

    if (!move_uploaded_file($file['tmp_name'], $destPath)) {
        return ['ok' => false, 'message' => 'Gagal menyimpan file secara aman.'];
    }

    $judul    = trim((string)($post['judul'] ?? 'Dokumen Pendukung'));
    $kategori = trim((string)($post['kategori'] ?? 'Dokumen Akademik'));

    $stmt = get_db()->prepare(
        'INSERT INTO dokumen (mahasiswa_id, uploaded_by, judul, kategori, file_name, stored_name, mime_type, file_size, sha256_hash, is_verified)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1)'
    );
    $stmt->execute([
        $mahasiswaId,
        $userId,
        $judul,
        $kategori,
        $origName,
        $storedName,
        $realMime,
        (int)$file['size'],
        $sha256,
    ]);

    log_security_event('DOCUMENT_UPLOADED', 'INFO', 'A08:2025', "Dokumen '{$origName}' terverifikasi SHA-256 ({$sha256}).");
    return ['ok' => true, 'message' => 'Dokumen berhasil diunggah dan diverifikasi integritasnya (SHA-256).'];
}
