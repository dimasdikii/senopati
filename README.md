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
| Managed rules | OWASP Core Rule Set 4: SQL injection, XSS, LFI, RCE, Log4Shell, scanner. Mode blokir, catat saja, atau mati |
| Rule kustom | Bahasa ekspresi yang mengikuti Cloudflare, dengan aksi blokir, challenge, catat, lewati, izinkan |
| Rate limit | Sliding window per IP, host, path, header, cookie, negara, ASN. Bisa menghitung respons tertentu saja (misalnya login gagal) |
| Bot | Skor 1 sampai 99, verifikasi Googlebot dan lainnya lewat reverse DNS, kontrol crawler AI |
| Challenge | Proof of work di browser, seperti Anubis. Izin terikat ke IP, browser, dan host |
| Mode sedang diserang | Satu tombol, semua pengunjung harus lolos challenge |
| Akses IP | Izinkan atau blokir IP, CIDR, ASN, negara. List IP bisa diambil dari URL |
| Ban otomatis | IP yang berulang kali diblokir ditolak langsung |
| Pemeriksaan respons | Mencegah pesan error database dan kode sumber bocor (opsional) |
| Dashboard | Grafik, pencarian event, dan semua pengaturan. Perubahan langsung aktif |
| Integrasi | API JSON, metrik Prometheus di `/metrics`, log event |

## Pasang

Butuh Go 1.27 untuk build.

```sh
make build
sudo install bin/senopati /usr/local/bin/
sudo install -D -m 644 config.example.yaml /etc/senopati/config.yaml
sudo nano /etc/senopati/config.yaml          # isi sites: host dan alamat aplikasi

sudo install -m 644 deploy/senopati.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now senopati
```

Lalu arahkan nginx ke SENOPATI. Contoh lengkap ada di [`deploy/nginx.conf`](deploy/nginx.conf). Bagian yang wajib:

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

Buka <http://localhost:8924>.

### Docker

```sh
docker build -t senopati .
docker run -d --network host -v ./config.yaml:/etc/senopati/config.yaml:ro -v senopati:/var/lib/senopati senopati
```

## Minggu pertama

1. Set **Managed rules** ke **Catat saja**.
2. Buka halaman **Event** dan cari request sah yang ikut tercatat.
3. Matikan rule penyebabnya dari detail event, atau buat rule kustom dengan aksi **Lewati** untuk path itu.
4. Pindahkan ke **Blokir**.

Yang sering perlu pengecualian:

- **Editor konten dan CMS**, karena HTML yang dikirim mirip XSS.
- **Upload dengan `Content-Type: application/octet-stream`**, yang ditolak CRS (rule 920420).
- **Webhook dan API untuk server lain**, kalau tingkat keamanan Sedang ke atas, karena mereka tidak bisa menjalankan JavaScript.

## Rule kustom

```
http.request.uri.path contains "/admin" and not ip.src in {203.0.113.0/24}
ip.src.country in {"RU" "CN"} and http.request.method eq "POST"
bot.score lt 30 and starts_with(http.request.uri.path, "/api/")
ip.src in $daftar_hitam
any(http.request.headers["x-api-key"][*] eq "rahasia")
```

Path dinormalisasi dulu, jadi `/%61dmin` dan `//x/../admin` tetap terbaca `/admin`. Daftar field ada di form rule pada dashboard.

Urutan pemeriksaan: akses IP, ban, rule kustom, rate limit, bot dan tingkat keamanan, lalu managed rules.

## Batasan

- **Bukan pengganti jaringan Cloudflare.** Serangan volumetrik yang memenuhi bandwidth harus ditahan oleh penyedia server atau jaringan di depannya. Tidak ada CDN.
- **Challenge menyaring bot murah, bukan semua bot.** Penyerang yang menjalankan browser asli bisa lolos. Rate limit dan managed rules tetap berlaku setelah challenge lolos.
- **Tidak ada sidik jari TLS (JA3/JA4)**, karena TLS berakhir di nginx.
- **Penghitung rate limit dan ban ada di memori satu proses.** Keduanya hilang saat restart dan tidak dibagi antar server.
- **Rule negara dan ASN butuh database GeoIP** (`.mmdb`) yang Anda unduh sendiri.

## Ganti branding

Nama, cookie, dan header ada di [`internal/brand/brand.go`](internal/brand/brand.go), logo di `internal/brand/assets/`. Warna halaman challenge ada di `internal/engine/pages/style.css`, warna dashboard di `internal/admin/ui/style.css`.

## Komponen pihak ketiga

Mesin managed rules memakai [Coraza](https://github.com/corazawaf/coraza) dan [OWASP Core Rule Set](https://github.com/coreruleset/coreruleset), keduanya berlisensi Apache 2.0. Sertakan teks lisensinya kalau Anda mendistribusikan binary.
