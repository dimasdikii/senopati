#!/bin/sh
# Pasang atau perbarui SENOPATI WAF di server Linux dengan systemd.
#
#   sudo ./install.sh              dari folder paket rilis
#   sudo ./install.sh --uninstall  hapus program, data tetap disimpan
#
# Tanpa pertanyaan: SENOPATI_HOST=example.com SENOPATI_UPSTREAM=http://127.0.0.1:3000
set -eu

URL="${SENOPATI_URL:-https://github.com/dimasdikii/senopati/releases/latest/download}"
BIN=/usr/local/bin/senopati
ETC=/etc/senopati
UNIT=/etc/systemd/system/senopati.service

say() { printf '%s\n' "$*"; }
die() { printf 'Gagal: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Linux ] || die "installer ini hanya untuk Linux."
[ "$(id -u)" = 0 ] || die "jalankan dengan sudo."
command -v systemctl >/dev/null || die "butuh systemd. Tanpa systemd, pakai Docker (lihat README)."

if [ "${1:-}" = --uninstall ]; then
	systemctl disable --now senopati 2>/dev/null || true
	rm -f "$BIN" "$UNIT"
	systemctl daemon-reload
	say "SENOPATI WAF dihapus. Arahkan nginx kembali ke aplikasi Anda."
	say "Config dan data masih ada di $ETC dan /var/lib/senopati."
	exit 0
fi
[ $# = 0 ] || die "pilihan $1 tidak dikenal."

case "$(uname -m)" in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "arsitektur $(uname -m) belum didukung." ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

here=$(dirname "$0")
if [ -f "$here/senopati" ] && [ -f "$here/senopati.service" ]; then
	src=$here
else
	command -v curl >/dev/null || die "butuh curl."
	name="senopati-linux-$arch.tar.gz"
	say "Mengunduh $name ..."
	curl -fsSL --proto '=https,file' -o "$tmp/$name" "$URL/$name" || die "paket tidak bisa diunduh dari $URL"
	curl -fsSL --proto '=https,file' -o "$tmp/SHA256SUMS" "$URL/SHA256SUMS" || die "daftar checksum tidak bisa diunduh."
	(cd "$tmp" && grep -F "  $name" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum tidak cocok, unduhan rusak."
	tar -xzf "$tmp/$name" -C "$tmp"
	src="$tmp/senopati-linux-$arch"
fi
"$src/senopati" version >/dev/null || die "program tidak bisa dijalankan di server ini (arsitektur $arch)."

# Baca jawaban dari terminal, juga saat skrip ini dialirkan lewat pipa.
ask() {
	if [ -t 0 ]; then
		printf '%s: ' "$1" >&2
		read -r answer || answer=
	elif (: </dev/tty) 2>/dev/null; then
		printf '%s: ' "$1" >&2
		read -r answer </dev/tty || answer=
	else
		answer=
	fi
	printf '%s' "$answer"
}

if [ ! -f "$ETC/config.yaml" ]; then
	host=${SENOPATI_HOST:-$(ask "Nama domain situs (contoh: example.com)")}
	upstream=${SENOPATI_UPSTREAM:-$(ask "Alamat aplikasi (contoh: http://127.0.0.1:3000)")}
	[ -n "$host" ] && [ -n "$upstream" ] || die "isi SENOPATI_HOST dan SENOPATI_UPSTREAM."
	case "$host$upstream" in *[\"\\\'\ \&\|]*) die "domain atau alamat aplikasi mengandung karakter yang tidak boleh." ;; esac
	sed -e "s|^  - hosts: \[example.com, www.example.com\]|  - hosts: [\"$host\"]|" \
		-e "s|^    upstream: http://127.0.0.1:3000|    upstream: \"$upstream\"|" \
		"$src/config.example.yaml" >"$tmp/config.yaml"
	sed "s|^data_dir:.*|data_dir: $tmp/data|" "$tmp/config.yaml" >"$tmp/periksa.yaml"
	"$src/senopati" -config "$tmp/periksa.yaml" check >/dev/null || die "domain atau alamat aplikasi tidak valid."
	install -d -m 755 "$ETC"
	install -m 644 "$tmp/config.yaml" "$ETC/config.yaml"
	install -m 644 "$src/nginx.conf" "$ETC/nginx-contoh.conf"
	sed -i "s/www\.example\.com//; s/example\.com/$host/g" "$ETC/nginx-contoh.conf"
fi

old=
if [ -f "$BIN" ]; then
	old="$tmp/senopati.lama"
	cp -p "$BIN" "$old"
fi
put() { # ganti dalam satu langkah, program lama boleh sedang berjalan
	install -m 755 "$1" "$BIN.baru"
	mv -f "$BIN.baru" "$BIN"
}
put "$src/senopati"
install -m 644 "$src/senopati.service" "$UNIT"
systemctl daemon-reload
systemctl enable senopati >/dev/null 2>&1
systemctl restart senopati

healthy() {
	i=0
	while [ $i -lt 20 ]; do
		sleep 0.5
		# Token baru ada setelah program benar-benar jalan; proses yang terus
		# mati akan terlihat dari hitungan restart.
		if systemctl is-active --quiet senopati && [ "$(systemctl show -p NRestarts --value senopati)" = 0 ] && [ -f /var/lib/senopati/admin-token ]; then
			ok=$((${ok:-0} + 1))
			[ "$ok" -ge 4 ] && return 0
		else
			ok=0
		fi
		i=$((i + 1))
	done
	return 1
}
if ! healthy; then
	journalctl -u senopati -n 10 --no-pager -o cat >&2 || true
	if [ -n "$old" ]; then
		put "$old"
		systemctl restart senopati
		die "versi baru tidak mau jalan, versi lama sudah dikembalikan."
	fi
	die "SENOPATI WAF tidak mau jalan. Lihat pesan di atas."
fi

say ""
say "$("$BIN" version) sudah berjalan."
[ -z "$old" ] || { say "Pembaruan selesai. Pengaturan Anda tidak berubah."; exit 0; }
say ""
say "Langkah berikutnya:"
say "1. Arahkan nginx ke SENOPATI WAF. Contoh untuk domain Anda: $ETC/nginx-contoh.conf"
say "2. Dari komputer Anda, buka jalur ke dashboard:"
say "     ssh -L 8924:127.0.0.1:8924 $(id -un "${SUDO_UID:-0}")@$(hostname)"
say "   lalu buka http://localhost:8924"
say "3. Token untuk masuk pertama kali:  sudo senopati token"
