# Panduan Instalasi VulnAcad (XAMPP / Laragon)

## Prasyarat

- **XAMPP** atau **Laragon** dengan PHP 8.1+ (ekstensi `pdo_mysql`, `fileinfo`, `mbstring` aktif)
- **MySQL 8.0+** atau **MariaDB 10.4+**
- Browser modern (Chrome, Edge, atau Firefox)

## Langkah 1: Salin Direktori Proyek

Salin folder `vulnacad/` ke document root web server lokal Anda:

- **XAMPP**: `C:\xampp\htdocs\vulnacad\`
- **Laragon**: `D:\laragon\www\vulnacad\`

## Langkah 2: Impor Database MySQL

1. Jalankan layanan **Apache** dan **MySQL** melalui XAMPP Control Panel atau Laragon.
2. Buka **phpMyAdmin** di `http://localhost/phpmyadmin` atau jalankan melalui terminal MySQL:
   ```bash
   mysql -u root < database/database.sql
   ```
3. Pastikan database `vulnacad_lab` beserta 14 tabel dan data dummy berhasil dibuat.

## Langkah 3: Verifikasi Konfigurasi Database

Periksa file `config/database.php`. Secara default konfigurasi menggunakan:
- Host: `127.0.0.1`
- Port: `3306`
- Database: `vulnacad_lab`
- User: `root`
- Password: `""` (kosong, standar XAMPP/Laragon)

Anda juga dapat menimpanya melalui environment variables (`VULNACAD_DB_HOST`, `VULNACAD_DB_PORT`, `VULNACAD_DB_NAME`, `VULNACAD_DB_USER`, `VULNACAD_DB_PASS`).

## Langkah 4: Jalankan Aplikasi

Buka browser dan akses:
- `http://localhost/vulnacad/auth/login.php`

Atau menggunakan PHP built-in server untuk pengujian cepat dari dalam folder `vulnacad/`:
```bash
php -S 127.0.0.1:8000
```
Lalu akses `http://127.0.0.1:8000/auth/login.php`.

## Langkah 5: Konfigurasi Tools Security Testing (Localhost)

- **Browser Developer Tools**: Tekan `F12` untuk memeriksa *Network Response Headers*, *Application → Cookies*, dan *Elements/DOM*.
- **Burp Suite Community Edition**: Atur proxy listener pada `127.0.0.1:8080`, gunakan Chromium bawaan Burp atau ekstensi FoxyProxy untuk mengarahkan trafik `http://localhost/vulnacad/` ke proxy lokal.
- **OWASP ZAP**: Buka *Manual Explore* dan arahkan ke `http://localhost/vulnacad/` untuk inspeksi pasif header keamanan dan atribut cookie.
- **Postman**: Kirim permintaan GET/POST langsung ke endpoint lokal seperti `http://localhost/vulnacad/mahasiswa/detail.php?id=1` dengan menyertakan cookie sesi `VULNACAD_SESSID`.

## Batasan Keamanan Lokal

`config/app.php` membatasi akses hanya dari `127.0.0.1` dan `::1` (`ALLOW_LOCALHOST_ONLY = true`). Direktori `uploads/` juga dilindungi dengan `.htaccess` untuk mencegah eksekusi skrip.
