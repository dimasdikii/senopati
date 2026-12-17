export type Action = "allow" | "block" | "challenge" | "log" | "skip"
export type Level = "off" | "low" | "medium" | "high" | "under_attack"
export type ManagedMode = "block" | "log" | "off"

export interface Site {
  hosts: string[]
  upstream: string
  insecure_skip_verify: boolean
  security_level: Level | ""
  managed: ManagedMode | ""
}
export interface Rule {
  id: string
  name: string
  enabled: boolean
  expression: string
  action: Action
  skip: string[]
  skip_rules: number[]
}
export interface RateLimit {
  id: string
  name: string
  enabled: boolean
  expression: string
  by: string[]
  requests: number
  period: number
  action: Action
  duration: number
  count_status: number[]
}
export interface Access {
  value: string
  action: Action
  note: string
}
export interface IPList {
  name: string
  items: string[]
  url: string
  refresh_hours: number
}
export interface Notify {
  type: "" | "discord" | "slack" | "telegram" | "webhook" | "email"
  url: string
  token: string
  chat_id: string
  smtp: { host: string; port: number; user: string; password: string; from: string; to: string[] }
  bans: boolean
  weekly: boolean
  attacks: boolean
  blocked_per_minute: number
}
export interface Policy {
  security_level: Level
  sites: Site[]
  managed: {
    mode: ManagedMode
    paranoia: number
    threshold: number
    max_body_mb: number
    inspect_response: boolean
    allowed_methods: string[]
    disabled_rules: number[]
    disabled_groups: number[]
  }
  bots: { verified: Action; impersonator: Action; ai: Action }
  challenge: { difficulty: number; under_attack_difficulty: number; pass_minutes: number; bind_ip: boolean }
  auto_ban: { enabled: boolean; blocks: number; period: number; duration: number }
  access: Access[]
  lists: IPList[]
  rules: Rule[]
  rate_limits: RateLimit[]
  auto_attack: { enabled: boolean; requests_per_minute: number; minutes: number }
  hotlink: { enabled: boolean; extensions: string[]; allowed: string[] }
  headers: { hsts: boolean; no_sniff: boolean; frame_options: string; referrer_policy: string; hide_server: boolean }
  pages: { message: string; contact: string }
  notify: Notify
  geoip_auto: boolean
}
export interface Info {
  brand: string
  url: string
  version: string
  uptime: number
  geo_country: boolean
  geo_asn: boolean
  geoip: { managed: boolean; month: string; error: string }
  lists: { name: string; entries: number; updated?: number; error?: string }[]
  fields: string[]
  groups: Record<string, string>
  rule_counts: Record<string, number>
  listen: string
  data_dir: string
  retention_days: number
  token_managed: boolean
  missing_client_ip: boolean
  auto_attack_until: number
}
export interface Match {
  id: number
  message: string
  data?: string
}
export interface SecurityEvent {
  id: number
  time: number
  ray: string
  action: Action
  site: string
  source: string
  rule_id: string
  rule_name: string
  ip: string
  country: string
  asn: number
  method: string
  host: string
  path: string
  query: string
  ua: string
  bot_score: number
  detail?: { score: number; matches: Match[] }
}
export interface Top {
  value: string
  label?: string
  count: number
}
export interface Overview {
  step: number
  series: { time: number; counts: Record<string, number> }[]
  totals: Record<string, number>
  top: Record<string, Top[]>
  dropped: number
}
export interface Trace {
  site: string
  upstream: string
  level: Level
  action: Action | "welcome"
  status: number
  country: string
  asn: number
  bot_score: number
  bot_category: string
  steps: { source: string; id: string; name: string; action: Action | "" }[]
  detail?: { score: number; matches: Match[] }
}
export interface Audit {
  id: number
  time: number
  ip: string
  actor: string
  summary: string
  restorable: boolean
}
export interface Me {
  /** Empty when signed in with the token. */
  name: string
  role: "admin" | "viewer"
  totp: boolean
  recovery_left: number
  accounts: boolean
}
export interface Account {
  name: string
  role: "admin" | "viewer"
  totp: boolean
  created: number
  last_login: number
}
export interface Ban {
  ip: string
  until: number
  reason: string
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    /** The password was right, but a second factor is needed. */
    readonly codeRequired = false
  ) {
    super(message)
  }
}

let onUnauthorized = () => {}
export function setUnauthorizedHandler(f: () => void) {
  onUnauthorized = f
}

export async function api<T = void>(path: string, method = "GET", body?: unknown): Promise<T> {
  const r = await fetch("/api/" + path, {
    method,
    headers: { "X-Requested-With": "ui", "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  }).catch(() => {
    throw new ApiError("Server tidak bisa dihubungi.", 0)
  })
  const data = r.headers.get("Content-Type")?.includes("json") ? await r.json() : undefined
  if (r.status === 401 && path !== "login") onUnauthorized()
  if (!r.ok) throw new ApiError(data?.error ?? `Server membalas ${r.status}.`, r.status, data?.code_required)
  return data as T
}

/** Go encodes empty lists as null; the interface always works with arrays. */
export function normalize(p: Policy): Policy {
  for (const k of ["sites", "access", "lists", "rules", "rate_limits"] as const) (p[k] as unknown) ??= []
  for (const k of ["disabled_rules", "disabled_groups", "allowed_methods"] as const) (p.managed[k] as unknown) ??= []
  p.hotlink.extensions ??= []
  p.hotlink.allowed ??= []
  p.notify.smtp.to ??= []
  for (const r of p.rules) {
    r.skip ??= []
    r.skip_rules ??= []
  }
  for (const r of p.rate_limits) r.count_status ??= []
  for (const l of p.lists) l.items ??= []
  return p
}
