import { useState } from "react"
import { PlusIcon, WandSparklesIcon } from "lucide-react"

import { ActionBadge, ChoiceField, Columns, DurationField, Expression, FormDialog, Nothing, NumberField, PageHeader, RowActions, Section, SwitchField, TextField } from "@/components/common"
import { ExpressionField } from "@/components/expression-field"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Switch } from "@/components/ui/switch"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import type { Action, Policy, RateLimit, Rule, SecurityEvent } from "@/lib/api"
import { describe, serialize } from "@/lib/expression"
import { ACTIONS, duration, number, PHASES, pick, words } from "@/lib/format"
import { useStore } from "@/lib/store"

function newID(name: string, p: Policy) {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 50) || "rule"
  const taken = new Set([...p.rules, ...p.rate_limits].map((r) => r.id))
  let id = base
  for (let i = 2; taken.has(id); i++) id = `${base}-${i}`
  return id
}

const requireCondition = (e: string) => (e.trim() ? undefined : Promise.reject(new Error("Lengkapi dulu syaratnya.")))

function move<T>(list: T[], i: number, by: number) {
  ;[list[i], list[i + by]] = [list[i + by], list[i]]
}

const blank: Rule = { id: "", name: "", enabled: true, expression: "", action: "block", skip: [], skip_rules: [] }
const TEMPLATES: Omit<Rule, "id" | "enabled" | "skip_rules">[] = [
  { name: "Halaman admin hanya dari IP kantor", action: "block", skip: [], expression: 'starts_with(http.request.uri.path, "/admin") and not ip.src in {203.0.113.0/24}' },
  { name: "Login WordPress hanya dari Indonesia", action: "block", skip: [], expression: 'http.request.uri.path in {"/wp-login.php" "/xmlrpc.php"} and not ip.src.country in {"ID"}' },
  { name: "Tutup xmlrpc.php WordPress", action: "block", skip: [], expression: 'http.request.uri.path eq "/xmlrpc.php"' },
  { name: "Challenge pengunjung luar negeri", action: "challenge", skip: [], expression: 'not ip.src.country in {"ID"} and not bot.verified' },
  { name: "Blokir request tanpa user agent", action: "block", skip: [], expression: 'len(http.user_agent) eq 0' },
  { name: "Blokir skrip dan alat otomatis", action: "block", skip: [], expression: 'bot.category in {"library" "headless" "scanner"}' },
  { name: "Blokir crawler AI", action: "block", skip: [], expression: "bot.ai" },
  { name: "Loloskan webhook dari challenge", action: "skip", skip: ["bots"], expression: 'starts_with(http.request.uri.path, "/webhook/")' },
  { name: "Kecualikan editor konten dari managed rules", action: "skip", skip: ["managed"], expression: 'starts_with(http.request.uri.path, "/admin/artikel") and http.request.method eq "POST"' },
]

function Templates({ list, onPick }: { list: string[]; onPick: (i: number) => void }) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline">
          <WandSparklesIcon data-icon="inline-start" />
          Dari template
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-80">
        {list.map((name, i) => (
          <DropdownMenuItem key={name} onSelect={() => onPick(i)}>
            {name}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** A condition in words, or the expression where words do not suffice. */
function RuleText({ children }: { children: string }) {
  const lines = describe(children)
  if (!lines) return <Expression>{children}</Expression>
  return <div className="max-w-xl min-w-56 text-sm break-words text-muted-foreground">{lines.join(", atau ")}</div>
}

export function RulesPage() {
  const { policy, quick } = useStore()
  const [edit, setEdit] = useState<{ rule: Rule; index: number }>()
  return (
    <>
      <PageHeader title="Rule kustom" description="Dijalankan berurutan dari atas, sebelum rate limit, bot, dan managed rules. Rule pertama yang memblokir atau mengizinkan menghentikan pemeriksaan.">
        <Templates list={TEMPLATES.map((t) => t.name)} onPick={(i) => setEdit({ rule: { ...blank, ...TEMPLATES[i] }, index: -1 })} />
        <Button onClick={() => setEdit({ rule: blank, index: -1 })}>
          <PlusIcon data-icon="inline-start" />
          Buat rule
        </Button>
      </PageHeader>
      <Section>
        {!policy.rules.length ? (
          <Nothing title="Belum ada rule">Mulai dari template, atau tulis ekspresi sendiri.</Nothing>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Aktif</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead>Aksi</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {policy.rules.map((r, i) => (
                <TableRow key={r.id} className={r.enabled ? "" : "opacity-60"}>
                  <TableCell>
                    <Switch checked={r.enabled} aria-label={`Aktifkan ${r.name}`} onCheckedChange={(v) => void quick((p) => void (p.rules[i].enabled = v), v ? "Rule aktif." : "Rule dimatikan.")} />
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <div className="font-medium">{r.name}</div>
                    <RuleText>{r.expression}</RuleText>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <ActionBadge action={r.action} />
                    {r.action === "skip" && <div className="mt-1 min-w-32 text-xs text-muted-foreground">{[...r.skip.map((s) => PHASES[s]), ...(r.skip_rules.length ? [`managed rule ${r.skip_rules.join(", ")}`] : [])].join(", ")}</div>}
                  </TableCell>
                  <TableCell>
                    <RowActions
                      name={r.name}
                      first={i === 0}
                      last={i === policy.rules.length - 1}
                      onMove={(by) => void quick((p) => move(p.rules, i, by), "Urutan diubah.")}
                      onEdit={() => setEdit({ rule: r, index: i })}
                      onDelete={() => quick((p) => void p.rules.splice(i, 1), "Rule dihapus.")}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
      {edit && <RuleForm {...edit} onClose={() => setEdit(undefined)} />}
    </>
  )
}

/** A rule that lets one page through the checks that stopped a legitimate request. */
export function exception(e: SecurityEvent): Rule {
  let path = e.path
  try {
    path = decodeURIComponent(path)
  } catch {
    // keep it as it was sent
  }
  const where = (field: string, value: string) => ({ field, key: "", op: "eq", value })
  return {
    ...blank,
    name: `Pengecualian ${path}`.slice(0, 200),
    action: "skip",
    expression: serialize([[where("http.host", e.host), where("http.request.uri.path", path)]]),
    skip: e.source === "managed" ? [] : [e.source === "rate_limit" ? "rate_limit" : "bots"],
    skip_rules: e.source === "managed" ? [...new Set(e.detail?.matches?.map((m) => m.id).filter((id) => id >= 911000 && id < 957000))] : [],
  }
}

export function RuleForm({ rule, index, onClose, note }: { rule: Rule; index: number; onClose: () => void; note?: string }) {
  const { save } = useStore()
  const [r, setR] = useState(rule)
  const [ids, setIDs] = useState(rule.skip_rules.join(", "))
  const set = (patch: Partial<Rule>) => setR({ ...r, ...patch })
  return (
    <FormDialog
      title={index < 0 ? "Buat rule" : "Ubah rule"}
      onClose={onClose}
      onSubmit={() =>
        requireCondition(r.expression) ??
        save((p) => {
          const next = { ...r, id: r.id || newID(r.name, p), name: r.name.trim(), skip: r.action === "skip" ? r.skip : [], skip_rules: r.action === "skip" && !r.skip.includes("managed") ? words(ids).map(Number) : [] }
          if (index < 0) p.rules.push(next)
          else p.rules[index] = next
        })
      }
    >
      {note && <p className="text-sm text-muted-foreground text-pretty">{note}</p>}
      <TextField label="Nama" required maxLength={200} value={r.name} onValue={(name) => set({ name })} />
      <ExpressionField value={r.expression} onValue={(expression) => set({ expression })} />
      <ChoiceField label="Aksi" options={pick(ACTIONS, "block", "challenge", "log", "skip", "allow")} value={r.action} onValue={(v) => set({ action: v as Action })} hint={r.action === "allow" ? "Melewati semua pemeriksaan berikutnya. Halaman pembuka tetap tampil." : undefined} />
      {r.action === "skip" &&
        Object.entries(PHASES).map(([k, label]) => <SwitchField key={k} label={`Lewati ${label}`} checked={r.skip.includes(k)} onValue={(v) => set({ skip: v ? [...r.skip, k] : r.skip.filter((s) => s !== k) })} />)}
      {r.action === "skip" && !r.skip.includes("managed") && <TextField label="Atau lewati managed rule tertentu saja" value={ids} onValue={setIDs} hint="ID rule dipisah koma. Lebih aman daripada melewati semua managed rules, karena serangan jenis lain tetap diblokir." />}
    </FormDialog>
  )
}

const BY: Record<string, string> = { ip: "IP", host: "host", path: "path", method: "method", country: "negara", asn: "ASN", ua: "user agent" }
const byLabel = (b: string) => BY[b] ?? b.replace(":", " ")
const blankLimit: RateLimit = { id: "", name: "", enabled: true, expression: "", by: ["ip"], requests: 100, period: 60, action: "block", duration: 60, count_status: [] }

const LIMIT_TEMPLATES: Partial<RateLimit>[] = [
  { name: "Percobaan login gagal", expression: 'http.request.method in {"POST"} and http.request.uri.path contains "login"', requests: 5, period: 300, duration: 900, count_status: [401, 403, 422] },
  { name: "Batas API per IP", expression: 'starts_with(http.request.uri.path, "/api/")', requests: 120, period: 60, duration: 60 },
  { name: "Batas pencarian", expression: 'starts_with(http.request.uri.path, "/search")', requests: 20, period: 60, duration: 60, action: "challenge" },
  { name: "Batas formulir dan komentar", expression: 'http.request.method in {"POST"}', requests: 30, period: 60, duration: 300, action: "challenge" },
  { name: "Pemindai halaman yang tidak ada (404)", expression: "true", requests: 30, period: 60, duration: 600, count_status: [404] },
]

export function RateLimitsPage() {
  const { policy, quick } = useStore()
  const [edit, setEdit] = useState<{ rule: RateLimit; index: number }>()
  return (
    <>
      <PageHeader title="Rate limit" description="Membatasi jumlah request per klien. Alamat IPv6 dihitung per blok /64, karena satu pengguna biasanya menguasai seluruh blok itu.">
        <Templates list={LIMIT_TEMPLATES.map((t) => t.name!)} onPick={(i) => setEdit({ rule: { ...blankLimit, ...LIMIT_TEMPLATES[i] }, index: -1 })} />
        <Button onClick={() => setEdit({ rule: blankLimit, index: -1 })}>
          <PlusIcon data-icon="inline-start" />
          Buat rate limit
        </Button>
      </PageHeader>
      <Section>
        {!policy.rate_limits.length ? (
          <Nothing title="Belum ada rate limit" />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Aktif</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead>Batas</TableHead>
                <TableHead>Aksi</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {policy.rate_limits.map((r, i) => (
                <TableRow key={r.id} className={r.enabled ? "" : "opacity-60"}>
                  <TableCell>
                    <Switch checked={r.enabled} aria-label={`Aktifkan ${r.name}`} onCheckedChange={(v) => void quick((p) => void (p.rate_limits[i].enabled = v), v ? "Rate limit aktif." : "Rate limit dimatikan.")} />
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <div className="font-medium">{r.name}</div>
                    <RuleText>{r.expression}</RuleText>
                  </TableCell>
                  <TableCell>
                    {number(r.requests)} per {duration(r.period)}
                    <div className="text-xs text-muted-foreground">
                      per {r.by.map(byLabel).join(" + ")}
                      {r.count_status.length > 0 && `, hanya respons ${r.count_status.join(", ")}`}
                    </div>
                  </TableCell>
                  <TableCell>
                    <ActionBadge action={r.action} />
                    {r.duration > 0 && <div className="mt-1 text-xs text-muted-foreground">selama {duration(r.duration)}</div>}
                  </TableCell>
                  <TableCell>
                    <RowActions
                      name={r.name}
                      first={i === 0}
                      last={i === policy.rate_limits.length - 1}
                      onMove={(by) => void quick((p) => move(p.rate_limits, i, by), "Urutan diubah.")}
                      onEdit={() => setEdit({ rule: r, index: i })}
                      onDelete={() => quick((p) => void p.rate_limits.splice(i, 1), "Rate limit dihapus.")}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
      {edit && <LimitForm {...edit} onClose={() => setEdit(undefined)} />}
    </>
  )
}

function LimitForm({ rule, index, onClose }: { rule: RateLimit; index: number; onClose: () => void }) {
  const { save } = useStore()
  const [r, setR] = useState(rule)
  const [by, setBy] = useState(rule.by.filter((b) => b in BY))
  const [custom, setCustom] = useState(rule.by.filter((b) => !(b in BY)).join(", "))
  const [codes, setCodes] = useState(rule.count_status.join(", "))
  const set = (patch: Partial<RateLimit>) => setR({ ...r, ...patch })
  return (
    <FormDialog
      title={index < 0 ? "Buat rate limit" : "Ubah rate limit"}
      onClose={onClose}
      onSubmit={() =>
        requireCondition(r.expression) ??
        save((p) => {
          const next = { ...r, id: r.id || newID(r.name, p), name: r.name.trim(), by: [...by, ...words(custom)], count_status: words(codes).map(Number) }
          if (index < 0) p.rate_limits.push(next)
          else p.rate_limits[index] = next
        })
      }
    >
      <TextField label="Nama" required maxLength={200} value={r.name} onValue={(name) => set({ name })} />
      <ExpressionField value={r.expression} onValue={(expression) => set({ expression })} />
      <Columns className="lg:grid-cols-2">
        <NumberField label="Jumlah request" min={1} max={10000000} value={r.requests} onValue={(requests) => set({ requests })} />
        <DurationField label="Dalam waktu" max={86400} value={r.period} onValue={(period) => set({ period })} />
        <ChoiceField label="Aksi" options={pick(ACTIONS, "block", "challenge", "log")} value={r.action} onValue={(v) => set({ action: v as Action })} />
        <DurationField label="Lama hukuman" min={0} max={604800} value={r.duration} onValue={(d) => set({ duration: d })} hint="0 berarti hanya menahan kelebihannya." />
      </Columns>
      <div role="group" aria-labelledby="by" className="space-y-2">
        <div id="by" className="text-sm font-medium">
          Dihitung per
        </div>
        <div className="flex flex-wrap gap-1.5">
          {Object.entries(BY).map(([k, label]) => {
            const on = by.includes(k)
            return (
              <Button key={k} type="button" size="sm" variant={on ? "default" : "outline"} aria-pressed={on} onClick={() => setBy(on ? by.filter((b) => b !== k) : [...by, k])}>
                {label[0].toUpperCase() + label.slice(1)}
              </Button>
            )
          })}
        </div>
        <p className="text-sm text-muted-foreground">Pilih lebih dari satu untuk menghitung tiap kombinasinya, misalnya IP dan path.</p>
      </div>
      <TextField label="Header atau cookie (opsional)" value={custom} onValue={setCustom} hint="Contoh: header:X-Api-Key atau cookie:session, supaya dihitung per kunci API atau per sesi." />
      <TextField label="Hanya hitung kode respons (opsional)" value={codes} onValue={setCodes} hint="Contoh: 401, 403 untuk menghitung login yang gagal saja." />
    </FormDialog>
  )
}
