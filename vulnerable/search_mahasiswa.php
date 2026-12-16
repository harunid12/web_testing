<?php
/**
 * Vulnerable Mode: Student Search (A05 SQL Injection & A10 Verbose DB Error)
 */
function vulnerable_search_mahasiswa(string $query): array
{
    $db = get_db();
    $error = null;
    $rows = [];
    try {
        if ($query !== '') {
            // Deliberately concatenated SQL for A05 SQL Injection lab testing
            $sql = "SELECT * FROM mahasiswa WHERE nim LIKE '%" . $query . "%' OR nama LIKE '%" . $query . "%' OR program_studi LIKE '%" . $query . "%' ORDER BY id DESC";
            $rows = $db->query($sql)->fetchAll();
        } else {
            $rows = $db->query("SELECT * FROM mahasiswa ORDER BY id DESC")->fetchAll();
        }
    } catch (PDOException $e) {
        $error = 'SQL Error: ' . $e->getMessage();
    }
    return ['rows' => $rows, 'error' => $error];
}
