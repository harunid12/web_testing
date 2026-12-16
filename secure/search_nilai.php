<?php
/**
 * Secure Mode: Grade Search (A05 Prepared Statement & A01 Role/Ownership Filter)
 */
function secure_search_nilai(string $query, ?int $dosenId = null): array
{
    $db = get_db();
    try {
        $sql = "SELECT n.*, m.nim, m.nama AS nama_mhs, mk.kode_mk, mk.nama_mk, d.nama AS nama_dosen
                FROM nilai n
                JOIN mahasiswa m ON m.id = n.mahasiswa_id
                JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
                LEFT JOIN dosen d ON d.id = n.dosen_id
                WHERE 1=1";
        $params = [];
        if ($dosenId !== null) {
            $sql .= " AND mk.dosen_id = :dosen_id";
            $params[':dosen_id'] = $dosenId;
        }
        if ($query !== '') {
            $like = '%' . $query . '%';
            $sql .= " AND (m.nama LIKE :q1 OR m.nim LIKE :q2 OR mk.nama_mk LIKE :q3 OR n.grade LIKE :q4)";
            $params[':q1'] = $like;
            $params[':q2'] = $like;
            $params[':q3'] = $like;
            $params[':q4'] = $like;
        }
        $sql .= " ORDER BY n.updated_at DESC";
        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        return ['rows' => $stmt->fetchAll(), 'error' => null];
    } catch (Throwable $e) {
        log_security_event('SEARCH_NILAI_ERROR', 'WARNING', 'A10:2025', 'Kesalahan saat pencarian nilai.', false);
        return ['rows' => [], 'error' => 'Terjadi kesalahan saat memuat data nilai.'];
    }
}
