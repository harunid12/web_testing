<?php
/**
 * Vulnerable Mode: Grade Search (A05 SQL Injection & A01 Missing Ownership Filter)
 */
function vulnerable_search_nilai(string $query, ?int $dosenId = null): array
{
    $db = get_db();
    $error = null;
    $rows = [];
    try {
        $sql = "SELECT n.*, m.nim, m.nama AS nama_mhs, mk.kode_mk, mk.nama_mk, d.nama AS nama_dosen
                FROM nilai n
                JOIN mahasiswa m ON m.id = n.mahasiswa_id
                JOIN mata_kuliah mk ON mk.id = n.mata_kuliah_id
                LEFT JOIN dosen d ON d.id = n.dosen_id
                WHERE 1=1";
        if ($query !== '') {
            $sql .= " AND (m.nama LIKE '%" . $query . "%' OR m.nim LIKE '%" . $query . "%' OR mk.nama_mk LIKE '%" . $query . "%' OR n.grade LIKE '%" . $query . "%')";
        }
        $sql .= " ORDER BY n.updated_at DESC";
        $rows = $db->query($sql)->fetchAll();
    } catch (PDOException $e) {
        $error = 'SQL Error: ' . $e->getMessage();
    }
    return ['rows' => $rows, 'error' => $error];
}
