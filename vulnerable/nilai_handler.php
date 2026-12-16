<?php
/**
 * Vulnerable Mode: Grade Save/Update Handler (A06 Insecure Design & A09 No Logging)
 * Allows out-of-range scores, editing finalized grades, and skipping course ownership check.
 */
function vulnerable_save_nilai(array $input, ?int $dosenId): array
{
    $db = get_db();
    $nilaiId = (int)($input['nilai_id'] ?? 0);
    $mhsId   = (int)($input['mahasiswa_id'] ?? 0);
    $mkId    = (int)($input['mata_kuliah_id'] ?? 0);
    $tugas   = (float)($input['nilai_tugas'] ?? 0);
    $uts     = (float)($input['nilai_uts'] ?? 0);
    $uas     = (float)($input['nilai_uas'] ?? 0);
    $catatan = (string)($input['catatan'] ?? '');
    $final   = isset($input['status_final']) ? (int)$input['status_final'] : 0;

    $akhir = round(($tugas * 0.30) + ($uts * 0.30) + ($uas * 0.40), 2);
    $grade = !empty($input['grade_override']) ? trim((string)$input['grade_override']) : calculate_grade($akhir);

    try {
        if ($nilaiId > 0) {
            $stmt = $db->prepare(
                'UPDATE nilai SET nilai_tugas = ?, nilai_uts = ?, nilai_uas = ?, nilai_akhir = ?, grade = ?, catatan = ?, status_final = ? WHERE id = ?'
            );
            $stmt->execute([$tugas, $uts, $uas, $akhir, $grade, $catatan, $final, $nilaiId]);
            return ['ok' => true, 'message' => 'Data nilai berhasil diperbarui.'];
        } else {
            $stmt = $db->prepare(
                'INSERT INTO nilai (mahasiswa_id, mata_kuliah_id, dosen_id, nilai_tugas, nilai_uts, nilai_uas, nilai_akhir, grade, catatan, status_final)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $stmt->execute([$mhsId, $mkId, $dosenId, $tugas, $uts, $uas, $akhir, $grade, $catatan, $final]);
            return ['ok' => true, 'message' => 'Data nilai baru berhasil disimpan.'];
        }
    } catch (PDOException $e) {
        return ['ok' => false, 'message' => 'Database Error: ' . $e->getMessage()];
    }
}
