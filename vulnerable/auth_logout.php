<?php
/**
 * Vulnerable Mode Logout Handler (A07:2025)
 * Does not destroy session on server or clear session cookie.
 */
function handle_vulnerable_logout(): void
{
    unset($_SESSION['user_id']);
}
