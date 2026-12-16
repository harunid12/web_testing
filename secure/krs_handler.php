<?php
/**
 * Secure Mode: Course Registration (KRS) Handler (A06 Insecure Design & A01 Ownership)
 * Enforces:
 *  - Authenticated student's own mahasiswa_id (ignores client override)
 *  - Server-enforced initial status = 'terdaftar'
 *  - Duplicate enrollment prevention
 *  - Maximum SKS limit (24 SKS) & course quota verification
 */
function secure_register_krs(array $input, int $authenticatedMahasiswaId): array
{
    $db = get_db();
    $mkId = (int)($input['mata_kuliah_id'] ?? 0);
    $maxSks = (int)get_lab_setting('max_sks_limit', '24');

    if ($mkId <= 0) {
        return ['ok' => false, 'message' => 'Mata kuliah tidak valid.'];
    }

    // Detect parameter tampering attempt
    if (!empty($input['status']) && $input['status'] !== 'terdaftar') {
        log_security_event('KRS_STATUS_TAMPERING', 'HIGH', 'A06:2025', 'Percobaan manipulasi parameter status KRS dari klien.', true);
    }
    if (!empty($input['mahasiswa_id']) && (int)$input['mahasiswa_id'] !== $authenticatedMahasiswaId) {
        log_security_event('KRS_IDOR_ATTEMPT', 'HIGH', 'A01:2025', 'Percobaan pendaftaran KRS untuk mahasiswa_id lain.', true);
    }

    try {
        $db->beginTransaction();

        // Check course exists & quota
        $mkStmt = $db->prepare('SELECT id, kode_mk, nama_mk, sks, kuota FROM mata_kuliah WHERE id = ?');
        $mkStmt->execute([$mkId]);
        $mk = $mkStmt->fetch();
        if (!$mk) {
            $db->rollBack();
            return ['ok' => false, 'message' => 'Mata kuliah tidak ditemukan.'];
        }

        // Duplicate check
        $dupStmt = $db->prepare('SELECT COUNT(*) FROM krs WHERE mahasiswa_id = ? AND mata_kuliah_id = ? AND semester_akademik = "2025/2026-1"');
        $dupStmt->execute([$authenticatedMahasiswaId, $mkId]);
        if ((int)$dupStmt->fetchColumn() > 0) {
            $db->rollBack();
            return ['ok' => false, 'message' => 'Anda sudah terdaftar pada mata kuliah ini.'];
        }

        // Max SKS check
        $sksStmt = $db->prepare(
            'SELECT COALESCE(SUM(m.sks), 0)
             FROM krs k
             JOIN mata_kuliah m ON m.id = k.mata_kuliah_id
             WHERE k.mahasiswa_id = ? AND k.semester_akademik = "2025/2026-1"'
        );
        $sksStmt->execute([$authenticatedMahasiswaId]);
        $currentSks = (int)$sksStmt->fetchColumn();
        if (($currentSks + (int)$mk['sks']) > $maxSks) {
            $db->rollBack();
            log_security_event('KRS_SKS_LIMIT_EXCEEDED', 'WARNING', 'A06:2025', "Pengambilan SKS melebihi batas ({$currentSks}+{$mk['sks']} > {$maxSks}).", false);
            return ['ok' => false, 'message' => "Batas maksimal SKS ({$maxSks} SKS) terlampaui. Total SKS saat ini: {$currentSks} SKS."];
        }

        // Quota check
        $qStmt = $db->prepare('SELECT COUNT(*) FROM krs WHERE mata_kuliah_id = ? AND semester_akademik = "2025/2026-1"');
        $qStmt->execute([$mkId]);
        if ((int)$qStmt->fetchColumn() >= (int)$mk['kuota']) {
            $db->rollBack();
            return ['ok' => false, 'message' => 'Kuota kelas untuk mata kuliah ini sudah penuh.'];
        }

        // Always enforce status = 'terdaftar' on server
        $ins = $db->prepare('INSERT INTO krs (mahasiswa_id, mata_kuliah_id, semester_akademik, status) VALUES (?, ?, "2025/2026-1", "terdaftar")');
        $ins->execute([$authenticatedMahasiswaId, $mkId]);
        $db->commit();

        log_security_event('KRS_REGISTERED', 'INFO', 'A06:2025', "Mahasiswa mendaftar KRS mata kuliah {$mk['kode_mk']}.");
        return ['ok' => true, 'message' => 'Mata kuliah berhasil didaftarkan ke KRS dengan status menunggu persetujuan.'];
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
        log_security_event('KRS_ERROR', 'HIGH', 'A10:2025', 'Kesalahan transaksi KRS.', true);
        return ['ok' => false, 'message' => 'Terjadi kesalahan saat memproses pendaftaran KRS.'];
    }
}
