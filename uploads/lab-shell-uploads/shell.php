
<?php
// Demonstrasi PHP Shell untuk pembelajaran
// Tidak menjalankan perintah sistem.

echo "<h2>PHP Shell - Educational Demo</h2>";

echo "<b>PHP Version:</b> " . phpversion() . "<br>";

echo "<b>Operating System:</b> " . PHP_OS . "<br>";

echo "<b>Server Software:</b> "
    . htmlspecialchars($_SERVER['SERVER_SOFTWARE'] ?? 'Unknown')
    . "<br>";

echo "<b>Current Directory:</b> "
    . htmlspecialchars(getcwd())
    . "<br>";

echo "<h3>Daftar File</h3>";

$files = scandir(__DIR__);

echo "<ul>";

foreach ($files as $file) {
    echo "<li>" . htmlspecialchars($file) . "</li>";
}

echo "</ul>";
?>
