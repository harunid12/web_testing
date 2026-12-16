<?php
/**
 * Dedicated Lab Endpoint Handler: Vulnerable File Upload & PHP Web Shell Analysis
 * Stores uploaded test files strictly inside uploads/lab-shell-uploads/
 * (protected by .htaccess against direct host PHP execution) while faithfully
 * demonstrating missing extension/MIME/size/filename validations.
 */

define('LAB_SHELL_UPLOAD_DIR', APP_ROOT . DIRECTORY_SEPARATOR . 'uploads' . DIRECTORY_SEPARATOR . 'lab-shell-uploads');

function lab_shell_ensure_dir(): void
{
    if (!is_dir(LAB_SHELL_UPLOAD_DIR)) {
        mkdir(LAB_SHELL_UPLOAD_DIR, 0755, true);
    }
}

/**
 * Process an uploaded file under the chosen weak validation scenario.
 */
function lab_shell_handle_upload(array $file, string $mode = 'no_validation'): array
{
    lab_shell_ensure_dir();

    if (empty($file['tmp_name']) || ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        return ['ok' => false, 'message' => 'Gagal menerima berkas unggahan (kode error: ' . (int)($file['error'] ?? -1) . ').'];
    }

    $origName   = (string)($file['name'] ?? 'unnamed');
    $baseName   = basename(str_replace('\\', '/', $origName));
    $clientMime = (string)($file['type'] ?? 'application/octet-stream');
    $fileSize   = (int)($file['size'] ?? 0);

    // Inspect real MIME using finfo for comparison report
    $realMime = 'unknown';
    if (function_exists('finfo_open')) {
        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if ($finfo) {
            $detected = finfo_file($finfo, $file['tmp_name']);
            if ($detected !== false) {
                $realMime = $detected;
            }
            finfo_close($finfo);
        }
    }

    // Extension & double-extension analysis
    $ext = strtolower(pathinfo($baseName, PATHINFO_EXTENSION));
    $hasDoubleExt = (bool)preg_match('/\.(php|phtml|php3|php4|php5|phar)\./i', $baseName);
    $dangerousExts = ['php', 'phtml', 'php3', 'php4', 'php5', 'phar'];
    $isPhpExt = in_array($ext, $dangerousExts, true);

    // Inspect file content for PHP tags & OS functions (read-only static check)
    $rawSample = (string)file_get_contents($file['tmp_name'], false, null, 0, 8192);
    $containsPhpTag = (stripos($rawSample, '<?php') !== false || strpos($rawSample, '<?=') !== false);
    $detectedOsFuncs = [];
    foreach (['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'] as $fn) {
        if (preg_match('/\b' . preg_quote($fn, '/') . '\s*\(/i', $rawSample)) {
            $detectedOsFuncs[] = $fn . '()';
        }
    }

    // Weak validation scenarios for student observation
    $validationPassed = true;
    $validationNotes = [];

    if ($mode === 'mime_only') {
        // Vulnerable: only trusts client-supplied Content-Type header
        $allowedClientMimes = ['image/jpeg', 'image/png', 'application/pdf', 'text/plain'];
        if (!in_array($clientMime, $allowedClientMimes, true)) {
            $validationPassed = false;
            $validationNotes[] = "Ditolak oleh filter MIME klien (header Content-Type '{$clientMime}' tidak ada di daftar). Namun header ini dapat dipalsukan via proxy/Burp Suite.";
        } else {
            $validationNotes[] = "LOLOS filter MIME klien ('{$clientMime}'), meskipun MIME asli server (finfo) adalah '{$realMime}' dan ekstensi '{$ext}'.";
        }
    } elseif ($mode === 'blacklist_weak') {
        // Vulnerable: weak blacklist that only blocks lowercase '.php' exact match
        if ($ext === 'php' && !$hasDoubleExt) {
            $validationPassed = false;
            $validationNotes[] = "Ditolak oleh blacklist lemah (hanya memblokir ekstensi akhir '.php'). Bypass dapat dilakukan dengan .phtml, .php5, atau double extension seperti .php.jpg.";
        } else {
            $validationNotes[] = "LOLOS blacklist lemah! Ekstensi '.{$ext}'" . ($hasDoubleExt ? ' (terdeteksi double extension)' : '') . " tidak diblokir.";
        }
    } else {
        // no_validation: Unrestricted File Upload
        $validationNotes[] = 'TIDAK ADA validasi ekstensi, MIME type, ukuran file, maupun sanitasi nama file (Unrestricted File Upload).';
    }

    if (!$validationPassed) {
        return [
            'ok' => false,
            'blocked_by_weak_filter' => true,
            'message' => $validationNotes[0],
            'audit' => [
                'mode'               => $mode,
                'original_name'      => $origName,
                'extension'          => $ext ?: '(tanpa ekstensi)',
                'double_extension'   => $hasDoubleExt,
                'client_mime'        => $clientMime,
                'server_finfo_mime'  => $realMime,
                'mime_mismatch'      => ($clientMime !== $realMime),
                'file_size_bytes'    => $fileSize,
                'contains_php_tag'   => $containsPhpTag,
                'detected_os_funcs'  => $detectedOsFuncs,
                'validation_notes'   => $validationNotes,
            ],
        ];
    }

    // Deliberately keeps user filename (only stripping directory separators/null bytes for lab confinement)
    $storedName = preg_replace('/[^a-zA-Z0-9._-]/', '_', $baseName);
    if ($storedName === '' || $storedName === '.' || $storedName === '..' || $storedName === '.htaccess') {
        $storedName = 'upload_' . time() . '.txt';
    }

    $destPath = LAB_SHELL_UPLOAD_DIR . DIRECTORY_SEPARATOR . $storedName;
    if (!move_uploaded_file($file['tmp_name'], $destPath)) {
        return ['ok' => false, 'message' => 'Gagal menyimpan berkas ke direktori uploads/lab-shell-uploads/.'];
    }

    $riskLevel = ($isPhpExt || $hasDoubleExt || $containsPhpTag) ? 'CRITICAL (Potensi RCE / Web Shell)' : 'MEDIUM (Tanpa Validasi Ketat)';

    return [
        'ok' => true,
        'message' => "Berkas '{$storedName}' berhasil diunggah ke uploads/lab-shell-uploads/{$storedName}.",
        'audit' => [
            'mode'               => $mode,
            'original_name'      => $origName,
            'stored_name'        => $storedName,
            'relative_path'      => 'uploads/lab-shell-uploads/' . $storedName,
            'extension'          => $ext ?: '(tanpa ekstensi)',
            'is_php_extension'   => $isPhpExt,
            'double_extension'   => $hasDoubleExt,
            'client_mime'        => $clientMime,
            'server_finfo_mime'  => $realMime,
            'mime_mismatch'      => ($clientMime !== $realMime),
            'file_size_bytes'    => $fileSize,
            'size_limit_checked' => false,
            'filename_randomized'=> false,
            'contains_php_tag'   => $containsPhpTag,
            'detected_os_funcs'  => $detectedOsFuncs,
            'risk_assessment'    => $riskLevel,
            'storage_guard'      => 'Tersimpan di disk (eksekusi langsung oleh Apache diblokir .htaccess lab demi keamanan host)',
            'validation_notes'   => $validationNotes,
        ],
    ];
}

/**
 * List uploaded files inside the isolated lab upload directory.
 */
function lab_shell_list_files(): array
{
    lab_shell_ensure_dir();
    $files = [];
    $items = scandir(LAB_SHELL_UPLOAD_DIR);
    if (!is_array($items)) {
        return [];
    }

    $finfo = function_exists('finfo_open') ? finfo_open(FILEINFO_MIME_TYPE) : null;
    foreach ($items as $name) {
        if ($name === '.' || $name === '..' || $name === '.htaccess') {
            continue;
        }
        $full = LAB_SHELL_UPLOAD_DIR . DIRECTORY_SEPARATOR . $name;
        if (!is_file($full)) {
            continue;
        }
        $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
        $mime = $finfo ? (string)(finfo_file($finfo, $full) ?: 'unknown') : 'unknown';
        $sample = (string)file_get_contents($full, false, null, 0, 4096);
        $hasPhp = (stripos($sample, '<?php') !== false || strpos($sample, '<?=') !== false);

        $files[] = [
            'name'          => $name,
            'relative_path' => 'uploads/lab-shell-uploads/' . $name,
            'extension'     => $ext ?: '-',
            'mime'          => $mime,
            'size'          => filesize($full),
            'modified'      => date('Y-m-d H:i:s', filemtime($full)),
            'has_php_code'  => $hasPhp,
            'is_php_ext'    => in_array($ext, ['php', 'phtml', 'php3', 'php4', 'php5', 'phar'], true),
        ];
    }
    if ($finfo) {
        finfo_close($finfo);
    }

    usort($files, static fn(array $a, array $b) => strcmp($b['modified'], $a['modified']));
    return $files;
}
