<?php
/**
 * Vulnerable Mode: Document Upload Handler (A08 Software or Data Integrity Failures)
 * - Skips real MIME-type inspection (finfo)
 * - Skips SHA-256 checksum computation/verification
 * - Accepts arbitrary document extensions (neutralizing executable extensions safely inside lab directory)
 */
function vulnerable_upload_document(array $file, array $post, int $mahasiswaId, int $userId): array
{
    if (empty($file['tmp_name']) || $file['error'] !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'Gagal mengunggah file.'];
    }

    if (!is_dir(UPLOAD_DIR)) {
        mkdir(UPLOAD_DIR, 0755, true);
    }

    $judul    = trim((string)($post['judul'] ?? 'Dokumen Pendukung'));
    $kategori = trim((string)($post['kategori'] ?? 'Dokumen Akademik'));
    $origName = basename((string)$file['name']);
    $clientMime = (string)($file['type'] ?? 'application/octet-stream');

    // Lab safety boundary: never allow executable script files on host even in Vulnerable Mode
    $ext = strtolower(pathinfo($origName, PATHINFO_EXTENSION));
    $blockedHostExec = ['php', 'phtml', 'php3', 'php4', 'php5', 'phar', 'exe', 'bat', 'cmd', 'sh', 'ps1'];
    $safeStoredName = time() . '_' . preg_replace('/[^a-zA-Z0-9._-]/', '_', $origName);
    if (in_array($ext, $blockedHostExec, true)) {
        $safeStoredName .= '.txt';
    }

    $destPath = UPLOAD_DIR . DIRECTORY_SEPARATOR . $safeStoredName;
    if (!move_uploaded_file($file['tmp_name'], $destPath)) {
        return ['ok' => false, 'message' => 'Tidak dapat menyimpan file ke direktori laboratorium.'];
    }

    // Intentionally skips SHA-256 integrity hash and finfo verification (A08)
    $stmt = get_db()->prepare(
        'INSERT INTO dokumen (mahasiswa_id, uploaded_by, judul, kategori, file_name, stored_name, mime_type, file_size, sha256_hash, is_verified)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 0)'
    );
    $stmt->execute([
        $mahasiswaId,
        $userId,
        $judul,
        $kategori,
        $origName,
        $safeStoredName,
        $clientMime,
        (int)$file['size'],
    ]);

    return ['ok' => true, 'message' => 'Dokumen berhasil diunggah (tanpa verifikasi integritas & MIME).'];
}
