<p align="center"><img src="internal/brand/assets/logo.png" width="120" alt=""></p>

# SENOPATI

Web Application Firewall yang dipasang di belakang nginx. Setiap request diperiksa dulu sebelum sampai ke aplikasi.

```
pengunjung ──HTTPS──▶ nginx ──▶ SENOPATI ──▶ aplikasi
                                   │
                                   └─ dashboard (127.0.0.1:8924)
```

Satu binary, tanpa Redis atau database terpisah.

## Fitur

| Fitur | Keterangan |
|---|---|
| Halaman pembuka | Setiap browser melihat "Protected by SENOPATI" dulu sebelum masuk ke situs. Tidak bisa dimatikan |
| Managed rules | OWASP Core Rule Set 4: SQL injection, XSS, LFI, RCE, Log4Shell, scanner. Mode blokir, catat saja, atau mati, dan tiap kelompok rule bisa dimatikan sendiri |
| Rule kustom | Dibuat lewat form, atau ditulis dengan bahasa ekspresi yang mengikuti Cloudflare. Aksinya blokir, challenge, catat, lewati, izinkan |
| Rate limit | Sliding window per IP, host, path, header, cookie, negara, ASN. Bisa menghitung respons tertentu saja (misalnya login gagal) |
| Bot | Skor 1 sampai 99, verifikasi Googlebot dan lainnya lewat reverse DNS, kontrol crawler AI |
| Challenge | Proof of work di browser, seperti Anubis. Izin terikat ke IP, browser, dan host |
| Mode sedang diserang | Satu tombol, atau otomatis saat trafik melonjak. Semua klien harus lolos challenge |
| Akses IP | Izinkan atau blokir IP, CIDR, ASN, negara. List IP bisa diambil dari URL |
| Ban otomatis | IP yang berulang kali diblokir ditolak langsung |
| Banyak situs | Ditambah dan diubah dari dashboard, dengan tingkat keamanan dan mode managed rules sendiri-sendiri |
| Header dan hotlink | HSTS, nosniff, anti-iframe, Referrer-Policy, sembunyikan identitas server, tolak media yang disematkan situs lain |
| Notifikasi | Telegram, email, Discord, Slack, atau webhook saat ada serangan atau ban |
| Laporan mingguan | Setiap Senin pukul 08.00 waktu server: jumlah request, perbandingan dengan minggu lalu, alasan dan IP teratas |
| Akun | Satu akun per orang, peran admin atau pemantau, verifikasi dua langkah |
| GeoIP | Database negara dan ASN diunduh dan diperbarui sendiri setiap bulan, aktifkan di halaman Sistem |
| Panduan di dashboard | Daftar langkah awal, cek koneksi ke aplikasi, config nginx siap salin, dan penjelasan tiap event |
| Uji request | Lihat rule mana yang akan menahan sebuah request tanpa mengirimnya |
| Riwayat | Setiap perubahan tercatat beserta siapa yang mengubah, dan bisa dikembalikan |
| Pemeriksaan respons | Mencegah pesan error database dan kode sumber bocor (opsional) |
| Dashboard | Grafik, pencarian event, ekspor CSV, dan semua pengaturan. Tema terang dan gelap, bisa dipakai di HP |
| Integrasi | API JSON, metrik Prometheus di `/metrics`, log event |

## Pasang

Untuk server Linux dengan systemd (amd64 atau arm64). Buat paketnya di komputer yang punya Go 1.27:

```sh
make package                                 # hasil: dist/senopati-linux-<arch>.tar.gz
scp dist/senopati-linux-amd64.tar.gz user@server:
```

Lalu di server:

```sh
tar xzf senopati-linux-amd64.tar.gz
sudo ./senopati-linux-amd64/install.sh
```

Installer menanyakan domain dan alamat aplikasi, lalu memasang dan menjalankan layanannya. Nginx tidak disentuh. Contoh config untuk domain Anda disimpan di `/etc/senopati/nginx-contoh.conf`.

- **Perbarui:** jalankan `install.sh` dari paket yang lebih baru. Pengaturan tidak berubah, dan kalau versi baru tidak mau jalan, versi lama dikembalikan.
- **Hapus:** `sudo ./install.sh --uninstall`. Config dan data tetap disimpan.
- **Tanpa pertanyaan:** isi `SENOPATI_HOST` dan `SENOPATI_UPSTREAM`.

### Pasang dengan satu perintah

Kalau paketnya bisa diunduh publik, server baru cukup menjalankan:

```sh
curl -fsSL https://github.com/dimasdikii/senopati/releases/latest/download/install.sh | sudo sh
```

Perintah ini baru berfungsi setelah repo dibuat publik dan ada rilis. Push tag seperti `v1.0.0` untuk membuat rilis lewat GitHub Actions. Alternatifnya, taruh isi `dist/` di server web Anda dan isi `SENOPATI_URL` dengan alamat HTTPS-nya:

```sh
curl -fsSL https://contoh.id/senopati/install.sh | sudo SENOPATI_URL=https://contoh.id/senopati sh
```

### Hubungkan nginx

Arahkan nginx ke SENOPATI. Contoh lengkap ada di [`deploy/nginx.conf`](deploy/nginx.conf). Bagian yang wajib:

```nginx
proxy_pass http://127.0.0.1:8923;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-Proto $scheme;
```

Tanpa `X-Real-IP`, semua pengunjung terlihat sebagai satu IP dan rate limit akan salah sasaran.

Pastikan aplikasi hanya bisa dihubungi dari server itu sendiri (dengarkan di `127.0.0.1`). Kalau port aplikasi terbuka ke internet, penyerang tinggal melewati WAF.

### Buka dashboard

```sh
sudo senopati token                          # tampilkan token login
ssh -L 8924:127.0.0.1:8924 user@server       # dari komputer Anda
```

Buka <http://localhost:8924>, lalu buat akun di halaman **Akun**.

### Akun

- **Admin** bisa mengubah semuanya. **Pemantau** hanya bisa melihat, tanpa rahasia seperti token notifikasi.
- Aktifkan verifikasi dua langkah di halaman **Akun**, dan simpan kode cadangannya.
- Token tetap berlaku sebagai kunci darurat dan untuk API (`Authorization: Bearer <token>`). Token punya akses penuh dan tidak melewati verifikasi dua langkah, jadi jaga baik-baik. Ganti di halaman **Sistem** kalau pernah dibagikan.

### Docker

```sh
docker build -t senopati .
docker run -d --network host -v ./config.yaml:/etc/senopati/config.yaml:ro -v senopati:/var/lib/senopati senopati
```

## Halaman pembuka

Kunjungan pertama setiap browser menampilkan logo dan tulisan "Protected by SENOPATI" sekitar 1,5 sampai 2 detik, sambil memeriksa browser di latar belakang. Setelah itu pengunjung diteruskan ke halaman yang dituju dan tidak melihatnya lagi selama sehari. Lamanya bisa diubah di **Bot & serangan**, tapi halamannya tidak bisa dimatikan.

Yang perlu diketahui:

- Pengunjung harus mengaktifkan JavaScript dan cookie.
- Mesin pencari, bot lain, aplikasi mobile, API, webhook, gambar, dan request POST tidak melihat halaman ini. Mereka tetap diperiksa oleh aturan lainnya.
- Status HTTP-nya 403, supaya tidak tersimpan di cache atau dikira isi situs. Alat pemantau yang menyamar sebagai browser perlu diubah user agent-nya.

## Minggu pertama

1. Set **Managed rules** ke **Catat saja**.
2. Buka halaman **Event** dan cari request sah yang ikut tercatat.
3. Buka event-nya, klik **Ini salah blokir**, lalu simpan. Hanya rule penyebabnya yang dilewati, dan hanya di halaman itu.
4. Pindahkan ke **Blokir**.

Yang sering perlu pengecualian:

- **Editor konten dan CMS**, karena HTML yang dikirim mirip XSS.
- **Upload dengan `Content-Type: application/octet-stream`**, yang ditolak CRS (rule 920420).
- **Webhook dan API untuk server lain**, kalau tingkat keamanan Sedang ke atas, karena mereka tidak bisa menjalankan JavaScript.

## Rule kustom

Sebagian besar rule cukup dibuat lewat form di dashboard. Untuk syarat yang lebih rumit, klik **Tulis sebagai ekspresi**:

```
http.request.uri.path contains "/admin" and not ip.src in {203.0.113.0/24}
ip.src.country in {"RU" "CN"} and http.request.method eq "POST"
bot.score lt 30 and starts_with(http.request.uri.path, "/api/")
ip.src in $daftar_hitam
any(http.request.headers["x-api-key"][*] eq "rahasia")
```

Path dinormalisasi dulu, jadi `/%61dmin` dan `//x/../admin` tetap terbaca `/admin`. Daftar field ada di form rule pada dashboard.

Urutan pemeriksaan: akses IP, ban, rule kustom, rate limit, bot dan tingkat keamanan, lalu managed rules. Halaman pembuka tampil setelah semuanya lolos.

## Batasan

- **Bukan pengganti jaringan Cloudflare.** Serangan volumetrik yang memenuhi bandwidth harus ditahan oleh penyedia server atau jaringan di depannya. Tidak ada CDN.
- **Challenge menyaring bot murah, bukan semua bot.** Penyerang yang menjalankan browser asli bisa lolos. Rate limit dan managed rules tetap berlaku setelah challenge lolos.
- **Tidak ada sidik jari TLS (JA3/JA4)**, karena TLS berakhir di nginx.
- **Penghitung rate limit dan ban ada di memori satu proses.** Keduanya hilang saat restart dan tidak dibagi antar server.
- **Lokasi IP adalah perkiraan.** VPN dan jaringan seluler sering terbaca di tempat lain.

## Ganti branding

Nama, cookie, dan header ada di [`internal/brand/brand.go`](internal/brand/brand.go), logo di `internal/brand/assets/`. Warna halaman challenge ada di `internal/engine/pages/style.css`, warna dashboard di `web/src/index.css`.

## Mengubah dashboard

Kode dashboard ada di `web/`, dibuat dengan React, Tailwind, dan [shadcn/ui](https://ui.shadcn.com). Hasil build-nya ikut di-commit, jadi `make build` tidak butuh Node.

```sh
cd web && npm ci
npm run dev        # pengembangan, meneruskan /api ke SENOPATI di 127.0.0.1:8924
cd .. && make ui build
```

## Komponen pihak ketiga

Mesin managed rules memakai [Coraza](https://github.com/corazawaf/coraza) dan [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset), keduanya berlisensi Apache 2.0. Teks lisensi semua modul Go ikut di dalam paket (`LISENSI.txt`).

Database GeoIP otomatis berasal dari [DB-IP Lite](https://db-ip.com) dengan lisensi CC BY 4.0. Lisensi itu mewajibkan tautan ke DB-IP di halaman yang menampilkan hasilnya, jadi jangan hapus tautannya dari dashboard.
