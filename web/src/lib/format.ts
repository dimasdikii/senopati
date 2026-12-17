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
export const PHASES: Record<string, string> = {
  managed: "Managed rules",
  rate_limit: "Rate limit",
  bots: "Bot dan tingkat keamanan",
}
export const MODES = { block: "Blokir", log: "Catat saja", off: "Mati" }

export function pick<T extends string>(all: Record<T, string>, ...keys: T[]) {
  return Object.fromEntries(keys.map((k) => [k, all[k]])) as Record<string, string>
}
