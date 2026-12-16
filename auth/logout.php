<?php
require_once __DIR__ . '/../config/app.php';
require_once APP_ROOT . '/vulnerable/auth_logout.php';
require_once APP_ROOT . '/secure/auth_logout.php';

if (is_secure_mode()) {
    handle_secure_logout();
    session_start();
    set_flash('info', 'Anda telah keluar dari sistem dengan aman.');
} else {
    handle_vulnerable_logout();
    set_flash('info', 'Anda telah keluar dari sistem.');
}

redirect('auth/login.php');
