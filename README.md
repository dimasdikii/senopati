<p align="center"><img src="internal/brand/assets/logo.png" width="120" alt=""></p>

<h1 align="center">SENOPATI WAF</h1>

<p align="center">
  Web Application Firewall untuk situs di belakang nginx.<br>
  <a href="https://waf.senopati.id">waf.senopati.id</a> ·
  <a href="#mulai-cepat">Mulai cepat</a> ·
  <a href="#fitur">Fitur</a> ·
  <a href="#api">API</a>
</p>

![Dashboard SENOPATI WAF: jumlah request, grafik request yang dihentikan, alasan dan IP teratas](docs/ringkasan.png)

SENOPATI WAF memeriksa setiap request sebelum sampai ke aplikasi Anda. Serangan seperti SQL injection dan XSS diblokir, bot disaring, dan trafik berlebihan dibatasi. Semuanya diatur dari dashboard, tanpa mengubah kode aplikasi.

```
pengunjung ──HTTPS──▶ nginx ──▶ SENOPATI WAF ──▶ aplikasi
                                   │
                                   └─ dashboard (127.0.0.1:8924)
```

Programnya satu file, tanpa Redis atau server database terpisah.

## Mulai cepat

Butuh server Linux dengan systemd (amd64 atau arm64) dan nginx.

**1. Pasang**

```sh
curl -fsSL https://github.com/dimasdikii/senopati/releases/latest/download/install.sh | sudo sh
```

Installer menanyakan domain dan alamat aplikasi, memeriksa checksum unduhan, lalu menjalankan layanannya. Config nginx Anda tidak diubah.

**2. Arahkan nginx ke SENOPATI WAF**

```nginx
location / {
    proxy_pass http://127.0.0.1:8923;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
}
```

Contoh lengkap untuk domain Anda, termasuk WebSocket, ada di `/etc/senopati/nginx-contoh.conf`.

> [!IMPORTANT]
> Aplikasi harus hanya bisa dihubungi dari server itu sendiri, misalnya mendengarkan di `127.0.0.1`. Kalau port-nya terbuka ke internet, penyerang bisa melewati WAF.

**3. Buka dashboard**

```sh
sudo senopati token                          # di server: token untuk masuk pertama kali
ssh -L 8924:127.0.0.1:8924 user@server       # di komputer Anda: jalur ke dashboard
```

Buka <http://localhost:8924>, masuk dengan token, lalu buat akun di halaman **Akun**. Halaman **Ringkasan** menunjukkan langkah yang masih perlu dibereskan.

## Fitur

**Perlindungan**

| Fitur | Keterangan |
|---|---|
| Managed rules | OWASP Core Rule Set 4 untuk SQL injection, XSS, LFI, RCE, Log4Shell, dan scanner. Bisa memblokir atau mencatat saja |
| Rule kustom | Dibuat lewat form atau ditulis sebagai ekspresi. Aksi: blokir, challenge, catat, lewati, izinkan |
| Rate limit | Per IP, host, path, header, cookie, negara, atau ASN. Bisa menghitung respons tertentu saja, misalnya login gagal |
| Bot | Skor 1 sampai 99, verifikasi mesin pencari lewat reverse DNS, dan kontrol crawler AI |
| Challenge | Proof of work di browser, tanpa CAPTCHA |
| Mode sedang diserang | Satu tombol, atau otomatis saat trafik melonjak |
| Akses IP | Izinkan atau blokir IP, CIDR, ASN, dan negara. List IP bisa diambil dari URL |
| Ban otomatis | IP yang berulang kali diblokir ditolak langsung |
| Header dan hotlink | HSTS, nosniff, anti-iframe, dan penolakan gambar atau video yang disematkan situs lain |
| Pemeriksaan respons | Mencegah pesan error database dan kode sumber bocor (opsional) |

**Pengelolaan**

| Fitur | Keterangan |
|---|---|
| Banyak situs | Tiap situs punya tingkat keamanan dan mode managed rules sendiri |
| Event | Alasan setiap request dihentikan, pencarian, dan ekspor CSV |
| Uji request | Lihat rule yang akan menahan sebuah request tanpa mengirimnya |
| Akun | Peran admin dan pemantau, dengan verifikasi dua langkah |
| Riwayat | Siapa mengubah apa, dan setiap perubahan bisa dikembalikan |
| Notifikasi | Telegram, email, Discord, Slack, atau webhook, ditambah laporan mingguan |
| GeoIP | Database negara dan ASN yang diperbarui otomatis setiap bulan |
| Integrasi | API JSON dan metrik Prometheus |

| Penjelasan event | Pembuat rule |
|---|---|
| ![Detail event SQL injection dengan rule yang cocok](docs/event.png) | ![Form untuk membuat rule kustom](docs/rule.png) |

## Cara kerja

Pemeriksaan berjalan berurutan dan berhenti begitu request ditolak:

1. Akses IP dan ban
2. Rule kustom
3. Rate limit
4. Bot dan tingkat keamanan
5. Managed rules
6. Halaman pembuka

### Halaman pembuka

![Halaman pembuka bertuliskan Protected by SENOPATI WAF](docs/halaman-pembuka.png)

Pada kunjungan pertama, browser melihat halaman ini sekitar 1,5 sampai 2 detik sambil diperiksa di latar belakang. Setelah itu pengunjung diteruskan ke halaman yang dituju, dan tidak melihatnya lagi selama sehari. Masa berlakunya bisa diubah di **Bot & serangan**.

- Pengunjung perlu mengaktifkan JavaScript dan cookie.
- Mesin pencari, aplikasi mobile, API, webhook, gambar, dan request POST tidak melihat halaman ini. Mereka tetap diperiksa oleh aturan lainnya.
- Status HTTP-nya 403, supaya tidak tersimpan di cache atau dikira isi situs. Browser otomatis untuk pemantauan perlu diizinkan di **Akses IP**.

## Minggu pertama

Aplikasi yang berbeda punya request sah yang berbeda, jadi amati dulu sebelum memblokir:

1. Set **Managed rules** ke **Catat saja**.
2. Buka halaman **Event** dan cari request sah yang ikut tercatat.
3. Buka event-nya, klik **Ini salah blokir**, lalu simpan. Hanya rule penyebabnya yang dilewati, dan hanya di halaman itu.
4. Setelah beberapa hari, pindahkan ke **Blokir**.

Yang sering perlu pengecualian:

- **Editor konten dan CMS**, karena HTML yang dikirim mirip XSS.
- **Upload dengan `Content-Type: application/octet-stream`**, yang ditolak rule 920420.
- **Webhook dan API untuk server lain** pada tingkat keamanan Sedang ke atas, karena mereka tidak bisa menjalankan JavaScript.

## Ekspresi rule

Sebagian besar rule cukup dibuat lewat form. Untuk syarat yang lebih rumit, klik **Tulis sebagai ekspresi**:

```
http.request.uri.path contains "/admin" and not ip.src in {203.0.113.0/24}
ip.src.country in {"RU" "CN"} and http.request.method eq "POST"
bot.score lt 30 and starts_with(http.request.uri.path, "/api/")
ip.src in $daftar_hitam
any(http.request.headers["x-api-key"][*] eq "rahasia")
```

Path dinormalisasi dulu, jadi `/%61dmin` dan `//x/../admin` tetap terbaca `/admin`. Daftar field ada di form rule.

## Konfigurasi

Pengaturan dasar ada di `/etc/senopati/config.yaml` dan butuh restart setelah diubah. Aturan keamanan diatur lewat dashboard dan langsung berlaku.

| Kunci | Bawaan | Kegunaan |
|---|---|---|
| `listen` | `127.0.0.1:8923` | Alamat untuk nginx, bisa juga unix socket |
| `admin_listen` | `127.0.0.1:8924` | Alamat dashboard. Jangan dibuka ke internet |
| `data_dir` | `/var/lib/senopati` | Database event, aturan, akun, dan secret |
| `trusted_proxies` | loopback | Proxy yang dipercaya menyebutkan IP pengunjung |
| `client_ip_header` | `X-Real-IP` | Header berisi IP pengunjung |
| `sites` | | Situs awal. Setelah situs disimpan lewat dashboard, daftar di dashboard yang berlaku |
| `events.retention_days` | `30` | Lama event disimpan |

Contoh lengkap dengan penjelasan ada di [`config.example.yaml`](config.example.yaml). Periksa hasil suntingan dengan `sudo senopati check`, lalu jalankan `sudo systemctl restart senopati`.

## Perawatan

**Perbarui:** jalankan lagi perintah pemasangan. Pengaturan tidak berubah, dan kalau versi baru gagal berjalan, versi lama dikembalikan.

**Cadangkan:** dashboard bisa mengekspor aturan di halaman **Sistem**. Untuk mencadangkan semuanya, termasuk akun dan event:

```sh
sudo systemctl stop senopati
sudo tar czf senopati-cadangan.tar.gz /etc/senopati /var/lib/private/senopati
sudo systemctl start senopati
```

Berkas itu berisi secret, jadi simpan di tempat aman.

**Lupa password atau kehilangan HP:** pilih **Tidak bisa masuk? Pakai token** di halaman login, masuk dengan hasil `sudo senopati token`, lalu ubah akunnya di halaman **Akun**.

**Hapus:** kembalikan nginx ke aplikasi dulu, lalu jalankan perintah ini. Config dan data tetap disimpan.

```sh
curl -fsSL https://github.com/dimasdikii/senopati/releases/latest/download/install.sh | sudo sh -s -- --uninstall
```

### Pemecahan masalah

| Gejala | Yang diperiksa |
|---|---|
| 502 dari nginx | `systemctl status senopati` dan `journalctl -u senopati` |
| Semua pengunjung terlihat sebagai satu IP | Header `X-Real-IP` di nginx, dan `trusted_proxies` kalau nginx ada di server lain |
| Upload besar ditolak | Samakan `client_max_body_size` di nginx dengan **Batas body** di **Managed rules** |
| Pengunjung sah terblokir | Cari ID request dari halaman blokir di **Event**, lalu klik **Ini salah blokir** |

## API

Data dan pengaturan di dashboard juga tersedia lewat API. Kirim token di header `Authorization`:

```sh
TOKEN=$(sudo senopati token)
API=http://127.0.0.1:8924

curl -H "Authorization: Bearer $TOKEN" "$API/api/overview?range=24h"           # 1h, 24h, 7d, 30d
curl -H "Authorization: Bearer $TOKEN" "$API/api/events?action=block&hours=24"
curl -H "Authorization: Bearer $TOKEN" "$API/api/events.csv?q=203.0.113.8"
curl -H "Authorization: Bearer $TOKEN" "$API/metrics"                          # format Prometheus
curl "$API/healthz"                                                            # tanpa token
```

Token punya akses penuh dan tidak melewati verifikasi dua langkah. Ganti di halaman **Sistem** kalau pernah dibagikan.

Aplikasi Anda juga menerima dua header di setiap request: `X-Senopati-Ray` (ID request, sama dengan yang ada di **Event**) dan `X-Senopati-Bot-Score`.

## Cara pasang lain

### Docker

```sh
git clone https://github.com/dimasdikii/senopati.git && cd senopati
cp config.example.yaml config.yaml           # isi domain dan alamat aplikasi
docker build -t senopati .
docker run -d --name senopati --restart unless-stopped --network host \
  -v ./config.yaml:/etc/senopati/config.yaml:ro \
  -v senopati:/var/lib/senopati senopati
docker exec senopati /senopati token
```

### Tanpa akses internet di server

Unduh `senopati-linux-amd64.tar.gz` dari [halaman rilis](https://github.com/dimasdikii/senopati/releases), salin ke server, lalu:

```sh
tar xzf senopati-linux-amd64.tar.gz
sudo ./senopati-linux-amd64/install.sh
```

Untuk pemasangan tanpa pertanyaan, isi `SENOPATI_HOST` dan `SENOPATI_UPSTREAM`:

```sh
sudo SENOPATI_HOST=example.com SENOPATI_UPSTREAM=http://127.0.0.1:3000 ./senopati-linux-amd64/install.sh
```

## Batasan

- **Serangan yang memenuhi bandwidth** harus ditahan oleh penyedia server atau jaringan di depannya. SENOPATI WAF bukan CDN.
- **Challenge menyaring bot sederhana, bukan semua bot.** Penyerang yang menjalankan browser asli bisa lolos, tapi rate limit dan managed rules tetap berlaku untuknya.
- **Sidik jari TLS (JA3/JA4) tidak tersedia**, karena TLS berakhir di nginx.
- **Penghitung rate limit dan ban ada di memori.** Keduanya hilang saat restart dan tidak dibagi antar server.
- **Lokasi IP adalah perkiraan.** VPN dan jaringan seluler sering terbaca di tempat lain.

## Pengembangan

Butuh Go 1.27. Node hanya diperlukan untuk mengubah dashboard, karena hasil build-nya ikut disimpan di repo.

```sh
make build                # bin/senopati
make package              # paket rilis di dist/
make test                 # semua tes, jalankan npm ci di web/ dulu

cd web && npm ci          # sekali saja
npm run dev               # dashboard dengan muat ulang otomatis, memakai SENOPATI WAF di 127.0.0.1:8924
cd .. && make ui build    # dashboard baru, lalu binary-nya
```

| Folder | Isi |
|---|---|
| `cmd/senopati` | Program utama |
| `internal/engine` | Urutan pemeriksaan, halaman pembuka, dan proxy |
| `internal/expr` | Bahasa ekspresi rule |
| `internal/managed` | OWASP Core Rule Set |
| `internal/admin` | API dashboard |
| `web` | Dashboard: React, Tailwind, shadcn/ui |
| `deploy` | Installer, unit systemd, contoh nginx |

## Lisensi

SENOPATI WAF berlisensi [MIT](LICENSE).

### Komponen pihak ketiga

Managed rules memakai [Coraza](https://github.com/corazawaf/coraza) dan [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset), keduanya berlisensi Apache 2.0. Teks lisensi modul Go disertakan di setiap paket rilis (`LISENSI.txt`).

Database GeoIP otomatis berasal dari [DB-IP Lite](https://db-ip.com) dengan lisensi CC BY 4.0, yang mewajibkan tautan ke DB-IP di halaman yang menampilkan hasilnya.
