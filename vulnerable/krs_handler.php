<?php
/**
 * Vulnerable Mode: Course Registration (KRS) Handler (A06 Insecure Design)
 * Trusts client-supplied status & mahasiswa_id, skips SKS limit and duplicate checks.
 */
function vulnerable_register_krs(array $input, int $defaultMahasiswaId): array
{
    $db = get_db();
    $mhsId  = !empty($input['mahasiswa_id']) ? (int)$input['mahasiswa_id'] : $defaultMahasiswaId;
    $mkId   = (int)($input['mata_kuliah_id'] ?? 0);
    $status = !empty($input['status']) ? (string)$input['status'] : 'terdaftar';

    if ($mkId <= 0) {
        return ['ok' => false, 'message' => 'Pilih mata kuliah terlebih dahulu.'];
    }

    try {
        $stmt = $db->prepare('INSERT INTO krs (mahasiswa_id, mata_kuliah_id, semester_akademik, status) VALUES (?, ?, "2025/2026-1", ?)');
        $stmt->execute([$mhsId, $mkId, $status]);
        return ['ok' => true, 'message' => 'Pendaftaran mata kuliah berhasil ditambahkan ke KRS.'];
    } catch (PDOException $e) {
        return ['ok' => false, 'message' => 'Database Error: ' . $e->getMessage()];
    }
}
