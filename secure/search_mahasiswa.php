<?php
/**
 * Secure Mode: Student Search (A05 Prepared Statement & A10 Safe Error Handling)
 */
function secure_search_mahasiswa(string $query): array
{
    $db = get_db();
    try {
        if ($query !== '') {
            $like = '%' . $query . '%';
            $stmt = $db->prepare(
                'SELECT * FROM mahasiswa
                 WHERE nim LIKE :q1 OR nama LIKE :q2 OR program_studi LIKE :q3
                 ORDER BY id DESC'
            );
            $stmt->execute([':q1' => $like, ':q2' => $like, ':q3' => $like]);
            return ['rows' => $stmt->fetchAll(), 'error' => null];
        }
        $rows = $db->query('SELECT * FROM mahasiswa ORDER BY id DESC')->fetchAll();
        return ['rows' => $rows, 'error' => null];
    } catch (Throwable $e) {
        log_security_event('SEARCH_MHS_ERROR', 'WARNING', 'A10:2025', 'Kesalahan saat pencarian mahasiswa.', false);
        return ['rows' => [], 'error' => 'Terjadi kesalahan saat memproses pencarian.'];
    }
}
