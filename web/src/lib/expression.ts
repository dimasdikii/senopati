// Translates between the expression language and the rows of the visual editor.
// Anything the rows cannot express exactly is refused by parse(), and the
// interface then shows the expression itself.

export interface Condition {
  field: string
  /** Name of the header, cookie or parameter, for fields that need one. */
  key: string
  op: string
  value: string
}
/** Alternatives, each of which is a list of conditions that must all hold. */
export type Groups = Condition[][]

type Kind = "text" | "choice" | "ip" | "number" | "bool"
interface Field {
  label: string
  kind: Kind
  needsKey?: string
  options?: Record<string, string>
  placeholder?: string
}

const CATEGORIES = { library: "Skrip dan library", headless: "Browser otomatis", scanner: "Scanner celah keamanan", search: "Mesin pencari", impersonator: "Peniru mesin pencari", ai: "Crawler AI", crawler: "Crawler lain", unknown: "Klien tak dikenal" }
const METHODS = Object.fromEntries(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => [m, m]))

export const FIELDS: Record<string, Field> = {
  "http.request.uri.path": { label: "Path URL", kind: "text", placeholder: "/admin" },
  "http.host": { label: "Host", kind: "text", placeholder: "example.com" },
  "http.request.method": { label: "Method", kind: "choice", options: METHODS },
  "http.request.uri.query": { label: "Query string", kind: "text", placeholder: "debug=1" },
  "ip.src": { label: "Alamat IP", kind: "ip", placeholder: "203.0.113.0/24, 198.51.100.7" },
  "ip.src.country": { label: "Negara", kind: "choice", placeholder: "ID, SG" },
  "ip.src.asnum": { label: "ASN (jaringan)", kind: "number", placeholder: "7713" },
  "http.user_agent": { label: "User agent", kind: "text", placeholder: "curl" },
  "http.referer": { label: "Referer", kind: "text", placeholder: "https://example.com/" },
  "http.request.headers": { label: "Header", kind: "text", needsKey: "Nama header" },
  "http.request.cookies": { label: "Cookie", kind: "text", needsKey: "Nama cookie" },
  "http.request.uri.args": { label: "Parameter URL", kind: "text", needsKey: "Nama parameter" },
  "http.request.body.size": { label: "Ukuran body (byte)", kind: "number", placeholder: "1000000" },
  "bot.score": { label: "Skor bot (1-99)", kind: "number", placeholder: "30" },
  "bot.category": { label: "Jenis klien", kind: "choice", options: CATEGORIES },
  "bot.verified": { label: "Mesin pencari terverifikasi", kind: "bool" },
  "bot.ai": { label: "Crawler AI", kind: "bool" },
  ssl: { label: "Memakai HTTPS", kind: "bool" },
}

const TEXT_OPS = { eq: "sama dengan", ne: "tidak sama dengan", starts: "diawali", not_starts: "tidak diawali", ends: "diakhiri", not_ends: "tidak diakhiri", contains: "mengandung", not_contains: "tidak mengandung", in: "salah satu dari", not_in: "bukan salah satu dari", matches: "cocok dengan regex", not_matches: "tidak cocok dengan regex" }
const KEYED_OPS = { eq: "sama dengan", contains: "mengandung", in: "salah satu dari", matches: "cocok dengan regex" }

export const OPS: Record<Kind | "keyed", Record<string, string>> = {
  text: TEXT_OPS,
  keyed: KEYED_OPS,
  choice: { in: "salah satu dari", not_in: "bukan salah satu dari" },
  ip: { in: "salah satu dari", not_in: "bukan salah satu dari", list: "ada di list", not_list: "tidak ada di list" },
  number: { eq: "sama dengan", ne: "tidak sama dengan", lt: "kurang dari", le: "paling banyak", gt: "lebih dari", ge: "paling sedikit" },
  bool: { yes: "ya", no: "tidak" },
}
export const opsFor = (field: string) => OPS[FIELDS[field].needsKey ? "keyed" : FIELDS[field].kind]

export const emptyCondition = (field = "http.request.uri.path"): Condition => ({ field, key: "", op: Object.keys(opsFor(field))[0], value: "" })

const items = (s: string) =>
  s
    .split(/[,\n]+/)
    .map((x) => x.trim())
    .filter(Boolean)
const quote = (s: string) => `"${s.replace(/[\\"]/g, "\\$&")}"`

export function complete(c: Condition) {
  if (FIELDS[c.field].needsKey && !c.key.trim()) return false
  return FIELDS[c.field].kind === "bool" || items(c.value).length > 0
}

function one(c: Condition): string {
  const f = FIELDS[c.field]
  const not = c.op.startsWith("not_")
  const op = not ? c.op.slice(4) : c.op
  const sign = not ? "not " : ""
  if (f.kind === "bool") return (c.op === "no" ? "not " : "") + c.field
  if (f.kind === "number") return `${c.field} ${op} ${c.value.trim()}`
  if (op === "list") return `${sign}${c.field} in $${c.value.trim()}`
  const name = f.needsKey ? `${c.field}[${quote(c.key.trim())}]` : c.field
  const left = f.needsKey ? `any(${name}[*]` : name
  const close = f.needsKey ? ")" : ""
  if (op === "in") {
    const list = items(c.value).map((v) => (f.kind === "ip" ? v : quote(c.field === "ip.src.country" ? v.toUpperCase() : v)))
    return `${sign}${left} in {${list.join(" ")}}${close}`
  }
  if (op === "starts" || op === "ends") return `${sign}${op}_with(${name}, ${quote(c.value)})`
  return `${sign}${left} ${op} ${quote(c.value)}${close}`
}

export function serialize(groups: Groups): string {
  const parts = groups.map((g) => g.map(one).join(" and "))
  return parts.length === 1 ? parts[0] : parts.map((p, i) => (groups[i].length > 1 ? `(${p})` : p)).join(" or ")
}

// --- parsing ---------------------------------------------------------------

type Token = { s: boolean; t: string }
class Unsupported extends Error {}

function lex(src: string): Token[] {
  const out: Token[] = []
  const re = /\s+|"((?:[^"\\]|\\[^])*)"|([A-Za-z0-9._:/$-]+)|(==|!=|<=|>=|&&|\|\||[()[\]{},!<>~*])/y
  while (re.lastIndex < src.length) {
    const at = re.lastIndex
    const m = re.exec(src)
    // A word directly before a quote is a raw string, which the rows do not produce.
    if (!m || (m[2] && src[at + m[0].length] === '"')) throw new Unsupported()
    if (m[1] !== undefined) {
      if (/\\[ntrx]/.test(m[1].replace(/\\\\/g, ""))) throw new Unsupported()
      out.push({ s: true, t: m[1].replace(/\\([\\"])/g, "$1") })
    } else if (m[2] ?? m[3]) out.push({ s: false, t: m[2] ?? m[3] })
  }
  return out
}

const SYMBOLS: Record<string, string> = { "==": "eq", "!=": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge", "~": "matches" }
const NEGATED: Record<string, string> = { contains: "not_contains", matches: "not_matches", starts: "not_starts", ends: "not_ends", in: "not_in", list: "not_list", eq: "ne", yes: "no" }

class Parser {
  private i = 0
  private toks: Token[]
  constructor(toks: Token[]) {
    this.toks = toks
  }
  done = () => this.i >= this.toks.length
  private is = (...t: string[]) => !this.done() && !this.toks[this.i].s && t.includes(this.toks[this.i].t)
  private accept = (...t: string[]) => this.is(...t) && !!++this.i
  private expect(t: string) {
    if (!this.accept(t)) throw new Unsupported()
  }
  private next(string: boolean) {
    const t = this.toks[this.i++]
    if (!t || t.s !== string) throw new Unsupported()
    return t.t
  }

  or(): Groups {
    const out = this.and()
    while (this.accept("or", "||")) out.push(...this.and())
    return out
  }
  /** One alternative, or several if it is nothing but a parenthesized "or". */
  private and(): Groups {
    const parts = [this.term()]
    while (this.accept("and", "&&")) parts.push(this.term())
    if (parts.length === 1) return parts[0]
    if (parts.some((p) => p.length > 1)) throw new Unsupported()
    return [parts.flatMap((p) => p[0])]
  }
  private term(): Groups {
    if (this.accept("not", "!")) {
      const g = this.term()
      if (g.length > 1 || g[0].length > 1) throw new Unsupported()
      const c = g[0][0]
      const op = NEGATED[c.op]
      if (!op || FIELDS[c.field].needsKey || !(op in opsFor(c.field))) throw new Unsupported()
      return [[{ ...c, op }]]
    }
    if (this.accept("(")) {
      const g = this.or()
      this.expect(")")
      return g
    }
    return [[this.condition()]]
  }
  private field(): [string, string] {
    const name = this.next(false)
    if (!(name in FIELDS)) throw new Unsupported()
    if (!FIELDS[name].needsKey) return [name, ""]
    this.expect("[")
    const key = this.next(true)
    this.expect("]")
    return [name, key]
  }
  private condition(): Condition {
    for (const [fn, op] of [["starts_with", "starts"], ["ends_with", "ends"]]) {
      if (!this.accept(fn)) continue
      this.expect("(")
      const [field, key] = this.field()
      this.expect(",")
      const value = this.next(true)
      this.expect(")")
      return this.check({ field, key, op, value })
    }
    if (this.accept("any")) {
      this.expect("(")
      const [field, key] = this.field()
      if (!key) throw new Unsupported()
      this.expect("[")
      this.expect("*")
      this.expect("]")
      const c = this.comparison(field, key)
      this.expect(")")
      return c
    }
    const [field, key] = this.field()
    if (key) throw new Unsupported()
    return this.comparison(field, key)
  }
  private comparison(field: string, key: string): Condition {
    const kind = FIELDS[field].kind
    if (kind === "bool") {
      if (this.done() || this.is("and", "&&", "or", "||", ")")) return { field, key, op: "yes", value: "" }
      throw new Unsupported()
    }
    const word = this.next(false)
    const op = SYMBOLS[word] ?? word
    if (op === "in") {
      if (!this.is("{")) {
        const list = this.next(false)
        if (!list.startsWith("$")) throw new Unsupported()
        return this.check({ field, key, op: "list", value: list.slice(1) })
      }
      this.expect("{")
      const list: string[] = []
      while (!this.accept("}")) if (!this.accept(",")) list.push(this.next(kind !== "ip"))
      if (kind === "number" || list.some((v) => v !== v.trim() || !v || /[,\n]/.test(v))) throw new Unsupported()
      return this.check({ field, key, op, value: list.join(", ") })
    }
    const value = this.next(kind === "text" || kind === "choice")
    // "eq X" and "in {X}" mean the same for fields that only offer the latter.
    if (op === "eq" && (kind === "choice" || kind === "ip")) return this.check({ field, key, op: "in", value })
    if (op === "ne" && (kind === "choice" || kind === "ip")) return this.check({ field, key, op: "not_in", value })
    return this.check({ field, key, op, value })
  }
  private check(c: Condition) {
    if (!(c.op in opsFor(c.field)) || !complete(c)) throw new Unsupported()
    return c
  }
}

export function parse(src: string): Groups | null {
  try {
    const p = new Parser(lex(src))
    const g = p.or()
    return p.done() ? g : null
  } catch (e) {
    if (e instanceof Unsupported) return null
    throw e
  }
}

/** Puts an expression into words, or returns null if it is too complex. */
export function describe(src: string): string[] | null {
  if (src.trim() === "true") return ["Semua request"]
  const groups = parse(src)
  return (
    groups?.map((g) =>
      g
        .map((c) => {
          const f = FIELDS[c.field]
          const name = c.key ? `${f.label} ${c.key}` : f.label
          if (f.kind === "bool") return c.op === "no" ? `bukan: ${f.label}` : f.label
          const value = f.options ? items(c.value).map((v) => f.options![v] ?? v).join(", ") : c.value
          return `${name} ${opsFor(c.field)[c.op]} ${c.op.endsWith("list") ? "$" : ""}${value}`
        })
        .join(" dan ")
    ) ?? null
  )
}
