import type { Action, Level } from "@/lib/api"

const nf = new Intl.NumberFormat("id-ID")
const compact = new Intl.NumberFormat("id-ID", { notation: "compact", maximumFractionDigits: 1 })
const regions = new Intl.DisplayNames("id", { type: "region" })

export const number = (n: number) => nf.format(n)
export const short = (n: number) => (n < 10000 ? nf.format(n) : compact.format(n))
export const time = (ms: number) =>
  new Date(ms).toLocaleString("id-ID", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" })
export function country(code: string) {
  try {
    return regions.of(code) ?? code
  } catch {
    return code
  }
}
export function duration(s: number) {
  if (s >= 86400 && s % 86400 === 0) return `${s / 86400} hari`
  if (s >= 3600 && s % 3600 === 0) return `${s / 3600} jam`
  if (s >= 60 && s % 60 === 0) return `${s / 60} menit`
  return `${s} detik`
}
export const UNITS: Record<string, string> = { 1: "detik", 60: "menit", 3600: "jam", 86400: "hari" }
/** The largest unit that expresses a number of seconds exactly. */
export const unitOf = (s: number) => [86400, 3600, 60].find((u) => s > 0 && s % u === 0) ?? 1
export const words = (s: string) => s.split(/[\s,]+/).filter(Boolean)

export const ACTIONS: Record<Action, string> = {
  block: "Blokir",
  challenge: "Challenge",
  log: "Catat saja",
  skip: "Lewati",
  allow: "Izinkan",
}
export const SOURCES: Record<string, string> = {
  managed: "Managed rules",
  rule: "Rule kustom",
  rate_limit: "Rate limit",
  bots: "Bot",
  level: "Tingkat keamanan",
  access: "Akses IP",
  hotlink: "Anti-hotlink",
  ban: "Ban otomatis",
  challenge: "Challenge",
}
export const LEVELS: Record<Level, string> = {
  off: "Mati",
  low: "Rendah",
  medium: "Sedang",
  high: "Tinggi",
  under_attack: "Sedang diserang",
}

const ATTACKS: Record<string, string> = {
  "911": "Memakai method HTTP yang tidak diizinkan.",
  "913": "Dikirim oleh alat pencari celah keamanan.",
  "920": "Bentuk request-nya tidak wajar. Sering dari bot atau skrip, kadang juga dari aplikasi sah yang tidak rapi.",
  "921": "Mencoba menyelipkan request atau header tambahan.",
  "922": "Data upload-nya tersusun tidak wajar.",
  "930": "Mencoba membaca file di server, misalnya /etc/passwd atau .env.",
  "931": "Mencoba membuat server mengambil file dari alamat luar.",
  "932": "Mencoba menjalankan perintah di server.",
  "933": "Mencoba menyisipkan kode PHP.",
  "934": "Mencoba menyisipkan kode Node.js atau template, atau mengakses jaringan internal lewat server.",
  "941": "Mencoba menyisipkan JavaScript ke halaman (XSS).",
  "942": "Mencoba menyisipkan perintah database (SQL injection).",
  "943": "Mencoba mengambil alih sesi login pengguna lain.",
  "944": "Mencoba menyerang aplikasi Java, termasuk Log4Shell.",
  "950": "Respons aplikasi membocorkan data internal.",
  "951": "Respons aplikasi membocorkan pesan error database.",
  "952": "Respons aplikasi membocorkan kode atau error Java.",
  "953": "Respons aplikasi membocorkan kode atau error PHP.",
  "954": "Respons aplikasi membocorkan error IIS.",
  "955": "Respons aplikasi terlihat seperti web shell, tanda server sudah disusupi. Segera periksa.",
  "956": "Respons aplikasi membocorkan kode atau error Ruby.",
}
const REASONS: Record<string, string> = {
  rule: "Cocok dengan rule kustom yang Anda buat.",
  rate_limit: "Terlalu banyak request dalam waktu singkat.",
  bots: "Dikenali sebagai bot yang Anda batasi.",
  level: "Skor bot-nya di bawah batas tingkat keamanan saat ini.",
  access: "Cocok dengan aturan Akses IP.",
  hotlink: "Gambar atau video dibuka dari situs lain.",
  ban: "IP ini terlalu sering diblokir, jadi ditolak sementara.",
  challenge: "Jawaban pemeriksaan browser tidak valid.",
}
export const explain = (source: string, rule: string) => (source === "managed" ? (ATTACKS[rule.slice(0, 3)] ?? "Ditolak oleh managed rules.") : REASONS[source])

export const PHASES: Record<string, string> = {
  managed: "Managed rules",
  rate_limit: "Rate limit",
  bots: "Bot dan tingkat keamanan",
}
export const ROLES = { admin: "Admin", viewer: "Pemantau" }
export const MODES = { block: "Blokir", log: "Catat saja", off: "Mati" }

export function pick<T extends string>(all: Record<T, string>, ...keys: T[]) {
  return Object.fromEntries(keys.map((k) => [k, all[k]])) as Record<string, string>
}
