<?php
/**
 * Delete Mahasiswa Endpoint
 * A01:2025 Demonstration:
 *  - Vulnerable Mode: accepts GET without role check or CSRF token.
 *  - Secure Mode: requires POST + CSRF token + admin role + audit log.
 */
require_once __DIR__ . '/../config/app.php';
require_login();

$db = get_db();

if (is_secure_mode()) {
    require_role(['admin'], true);
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !verify_csrf()) {
        http_response_code(405);
        set_flash('danger', 'Metode permintaan tidak diizinkan atau token CSRF tidak valid.');
        redirect('admin/mahasiswa.php');
    }
    $id = (int)($_POST['id'] ?? 0);
} else {
    // Vulnerable Mode: no server-side role check and accepts GET parameter (A01)
    $id = (int)($_REQUEST['id'] ?? 0);
}

if ($id > 0) {
    $stmt = $db->prepare('DELETE FROM mahasiswa WHERE id = ?');
    $stmt->execute([$id]);
    log_security_event('MAHASISWA_DELETED', 'WARNING', 'A01:2025', "Data mahasiswa ID {$id} dihapus.", true);
    set_flash('success', 'Data mahasiswa berhasil dihapus.');
} else {
    set_flash('warning', 'ID mahasiswa tidak valid.');
}

redirect('admin/mahasiswa.php');
