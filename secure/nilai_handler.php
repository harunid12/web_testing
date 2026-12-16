<?php
/**
 * Secure Mode: Grade Save/Update Handler (A01, A06, A09, A10)
 * Enforces:
 *  - Score bounds (0-100)
 *  - Lecturer course ownership (if role is dosen)
 *  - Prevents editing finalized grades (status_final = 1) by non-admin
 *  - Computes grade server-side (ignores client grade_override)
 *  - Audit logging & DB transaction
 */
function secure_save_nilai(array $input, ?int $dosenId, string $role): array
{
    $db = get_db();
    $nilaiId = (int)($input['nilai_id'] ?? 0);
    $mhsId   = (int)($input['mahasiswa_id'] ?? 0);
    $mkId    = (int)($input['mata_kuliah_id'] ?? 0);
    $tugas   = (float)($input['nilai_tugas'] ?? -1);
    $uts     = (float)($input['nilai_uts'] ?? -1);
    $uas     = (float)($input['nilai_uas'] ?? -1);
    $catatan = trim((string)($input['catatan'] ?? ''));
    $final   = isset($input['status_final']) && (int)$input['status_final'] === 1 ? 1 : 0;

    if ($tugas < 0 || $tugas > 100 || $uts < 0 || $uts > 100 || $uas < 0 || $uas > 100) {
        log_security_event('INVALID_GRADE_RANGE', 'WARNING', 'A06:2025', "Percobaan input nilai di luar rentang 0-100 ({$tugas}, {$uts}, {$uas}).", true);
        return ['ok' => false, 'message' => 'Nilai Tugas, UTS, dan UAS harus berada dalam rentang 0 hingga 100.'];
    }

    $akhir = round(($tugas * 0.30) + ($uts * 0.30) + ($uas * 0.40), 2);
    $grade = calculate_grade($akhir);

    try {
        $db->beginTransaction();

        if ($nilaiId > 0) {
            $check = $db->prepare(
                'SELECT n.*, mk.dosen_id AS mk_dosen_id
                 FROM nilai n
                 JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
                 WHERE n.id = ? LIMIT 1'
            );
            $check->execute([$nilaiId]);
            $existing = $check->fetch();

            if (!$existing) {
                $db->rollBack();
                return ['ok' => false, 'message' => 'Data nilai tidak ditemukan.'];
            }

            if ($role === 'dosen' && (int)$existing['mk_dosen_id'] !== (int)$dosenId) {
                $db->rollBack();
                log_security_event('UNAUTHORIZED_GRADE_EDIT', 'HIGH', 'A01:2025', "Dosen mencoba mengubah nilai mata kuliah lain (nilai_id={$nilaiId}).", true);
                return ['ok' => false, 'message' => 'Anda hanya dapat mengubah nilai untuk mata kuliah yang Anda ampu.'];
            }

            if ((int)$existing['status_final'] === 1 && $role !== 'admin') {
                $db->rollBack();
                log_security_event('LOCKED_GRADE_EDIT_ATTEMPT', 'WARNING', 'A06:2025', "Percobaan mengubah nilai yang sudah difinalisasi (nilai_id={$nilaiId}).", true);
                return ['ok' => false, 'message' => 'Nilai sudah difinalisasi dan terkunci. Hubungi Administrator untuk pembukaan kunci.'];
            }

            $stmt = $db->prepare(
                'UPDATE nilai SET nilai_tugas = ?, nilai_uts = ?, nilai_uas = ?, nilai_akhir = ?, grade = ?, catatan = ?, status_final = ? WHERE id = ?'
            );
            $stmt->execute([$tugas, $uts, $uas, $akhir, $grade, $catatan, $final, $nilaiId]);
            $db->commit();

            log_security_event('GRADE_UPDATED', 'INFO', 'A09:2025', "Nilai ID {$nilaiId} diperbarui (akhir={$akhir}, grade={$grade}, final={$final}).");
            return ['ok' => true, 'message' => 'Data nilai berhasil diperbarui secara aman.'];
        } else {
            if ($role === 'dosen') {
                $mkStmt = $db->prepare('SELECT dosen_id FROM mata_kuliah WHERE id = ?');
                $mkStmt->execute([$mkId]);
                $mkRow = $mkStmt->fetch();
                if (!$mkRow || (int)$mkRow['dosen_id'] !== (int)$dosenId) {
                    $db->rollBack();
                    log_security_event('UNAUTHORIZED_GRADE_INSERT', 'HIGH', 'A01:2025', "Dosen mencoba menginput nilai pada mata kuliah yang bukan ampuhannya (mk_id={$mkId}).", true);
                    return ['ok' => false, 'message' => 'Anda tidak terdaftar sebagai pengampu mata kuliah tersebut.'];
                }
            }

            $stmt = $db->prepare(
                'INSERT INTO nilai (mahasiswa_id, mata_kuliah_id, dosen_id, nilai_tugas, nilai_uts, nilai_uas, nilai_akhir, grade, catatan, status_final)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([$mhsId, $mkId, $dosenId, $tugas, $uts, $uas, $akhir, $grade, $catatan, $final]);
            $db->commit();

            log_security_event('GRADE_CREATED', 'INFO', 'A09:2025', "Nilai baru dicatat untuk mahasiswa_id={$mhsId}, mk_id={$mkId}, grade={$grade}.");
            return ['ok' => true, 'message' => 'Data nilai baru berhasil disimpan.'];
        }
    } catch (Throwable $e) {
        if ($db->inTransaction()) {
            $db->rollBack();
        }
        log_security_event('GRADE_SAVE_ERROR', 'HIGH', 'A10:2025', 'Kesalahan transaksi saat menyimpan nilai.', true);
        return ['ok' => false, 'message' => 'Terjadi kesalahan saat menyimpan nilai. Transaksi dibatalkan dengan aman.'];
    }
}
