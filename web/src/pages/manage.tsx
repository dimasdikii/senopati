import { useCallback, useEffect, useRef, useState } from "react"
import { CopyIcon, DownloadIcon, PlusIcon, SendIcon, UploadIcon } from "lucide-react"
import { toast } from "sonner"

import { ActionBadge, ChoiceField, Columns, Confirm, FormDialog, Nothing, NumberField, PageHeader, RowActions, SaveButton, Section, SwitchField, TextField } from "@/components/common"
import { GeoCredit } from "@/components/geo-credit"
import { NginxDialog } from "@/components/nginx-dialog"
import { Matches } from "@/pages/events"
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Spinner } from "@/components/ui/spinner"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Textarea } from "@/components/ui/textarea"
import { api, normalize, type Audit, type Level, type ManagedMode, type Notify, type Policy, type Site, type Trace } from "@/lib/api"
import { country, duration, LEVELS, MODES, SOURCES, time, words } from "@/lib/format"
import { useDraft, useStore } from "@/lib/store"

const blankSite: Site = { hosts: [], upstream: "http://127.0.0.1:3000", insecure_skip_verify: false, security_level: "", managed: "" }

export function SitesPage() {
  const { policy, quick, admin } = useStore()
  const [edit, setEdit] = useState<{ site: Site; index: number }>()
  const [nginx, setNginx] = useState<Site>()
  return (
    <>
      <PageHeader title="Situs" description="Host yang dilindungi dan aplikasi di belakangnya. Setiap host juga perlu diarahkan ke SENOPATI WAF di nginx.">
        <Button onClick={() => setEdit({ site: blankSite, index: -1 })}>
          <PlusIcon data-icon="inline-start" />
          Tambah situs
        </Button>
      </PageHeader>
      <Section>
        {!policy.sites.length ? (
          <Nothing title="Belum ada situs">Tambahkan host dan alamat aplikasi Anda untuk mulai melindunginya.</Nothing>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Host</TableHead>
                <TableHead>Aplikasi</TableHead>
                <TableHead>Tingkat keamanan</TableHead>
                <TableHead>Managed rules</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {policy.sites.map((s, i) => (
                <TableRow key={s.hosts[0]}>
                  <TableCell className="font-medium whitespace-normal">{s.hosts.map((h) => (h === "*" ? "* (semua host lain)" : h)).join(", ")}</TableCell>
                  <TableCell>
                    <span className="font-mono text-xs">{s.upstream}</span>
                    {admin && <UpstreamCheck site={s} auto />}
                  </TableCell>
                  <TableCell>{s.security_level ? LEVELS[s.security_level] : <span className="text-muted-foreground">Ikut global</span>}</TableCell>
                  <TableCell>{s.managed ? MODES[s.managed] : <span className="text-muted-foreground">Ikut global</span>}</TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-2">
                      <Button variant="outline" size="sm" onClick={() => setNginx(s)}>
                        Config nginx
                      </Button>
                      <RowActions name={s.hosts[0]} onEdit={() => setEdit({ site: s, index: i })} onDelete={() => quick((p) => void p.sites.splice(i, 1), "Situs dihapus.")} />
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
      {edit && <SiteForm {...edit} onClose={() => setEdit(undefined)} onSaved={edit.index < 0 ? setNginx : undefined} />}
      {nginx && <NginxDialog site={nginx} onClose={() => setNginx(undefined)} />}
    </>
  )
}

/** Tries the connection to an application and reports the outcome in place. */
function UpstreamCheck({ site, auto }: { site: Site; auto?: boolean }) {
  const [state, setState] = useState<{ key: string; ok?: boolean; text: string }>()
  const key = JSON.stringify([site.upstream, site.insecure_skip_verify, site.hosts[0]])
  const latest = useRef("")
  const run = async () => {
    latest.current = key
    setState({ key, text: "Memeriksa..." })
    const next = await api<{ status: number; ms: number }>("upstream", "POST", site).then(
      (r) => ({ key, ok: true, text: r.status < 500 ? `Tersambung, ${r.ms} ms` : `Tersambung, tapi aplikasi membalas error ${r.status}` }),
      (e: Error) => ({ key, ok: false, text: `Tidak tersambung: ${e.message}.` })
    )
    if (latest.current === key) setState(next)
  }
  useEffect(() => {
    if (auto) void run()
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once per address
  }, [auto, key])
  const shown = state?.key === key ? state : undefined
  return (
    <div className="flex flex-wrap items-center gap-2">
      {!auto && (
        <Button type="button" variant="outline" size="sm" disabled={!site.upstream || shown?.text === "Memeriksa..."} onClick={() => void run()}>
          Cek koneksi
        </Button>
      )}
      {shown && (
        <span role="status" className={`max-w-sm text-xs whitespace-normal ${shown.ok === false ? "text-destructive" : "text-muted-foreground"}`}>
          {shown.text}
        </span>
      )}
    </div>
  )
}

function SiteForm({ site, index, onClose, onSaved }: { site: Site; index: number; onClose: () => void; onSaved?: (s: Site) => void }) {
  const { save } = useStore()
  const [s, setS] = useState(site)
  const [hosts, setHosts] = useState(site.hosts.join(", "))
  const set = (patch: Partial<Site>) => setS({ ...s, ...patch })
  return (
    <FormDialog
      title={index < 0 ? "Tambah situs" : "Ubah situs"}
      onClose={onClose}
      onSubmit={() =>
        save((p) => {
          const next = { ...s, hosts: words(hosts) }
          if (index < 0) p.sites.push(next)
          else p.sites[index] = next
        }).then(() => onSaved?.({ ...s, hosts: words(hosts) }))
      }
    >
      <TextField label="Host" required value={hosts} onValue={setHosts} placeholder="example.com, www.example.com" hint="Dipisah koma. Bisa memakai *.example.com, atau * untuk semua host lain." />
      <TextField label="Alamat aplikasi" required value={s.upstream} onValue={(upstream) => set({ upstream })} hint="http://, https://, atau unix:/path/ke.sock. Jangan arahkan ke port nginx yang meneruskan ke SENOPATI WAF, nanti berputar terus." />
      <UpstreamCheck site={{ ...s, hosts: words(hosts) }} />
      {s.upstream.startsWith("https:") && <SwitchField label="Terima sertifikat apa pun" hint="Untuk aplikasi dengan sertifikat self-signed." checked={s.insecure_skip_verify} onValue={(insecure_skip_verify) => set({ insecure_skip_verify })} />}
      <Columns className="lg:grid-cols-2">
        <ChoiceField label="Tingkat keamanan" options={{ "": "Ikut global", ...LEVELS }} value={s.security_level} onValue={(v) => set({ security_level: v as Level | "" })} />
        <ChoiceField label="Managed rules" options={{ "": "Ikut global", ...MODES }} value={s.managed} onValue={(v) => set({ managed: v as ManagedMode | "" })} />
      </Columns>
    </FormDialog>
  )
}

export function PagesPage() {
  const { policy, info, quick } = useStore()
  const [p, set, dirty] = useDraft(policy.pages)
  return (
    <>
      <PageHeader title="Halaman" description="Yang dilihat pengunjung situs Anda." />
      <Section title={`Halaman "Protected by ${info.brand}"`} description={`Selalu tampil dulu saat browser pertama kali membuka situs, lengkap dengan logo dan link ke ${info.url}. Halaman ini tidak bisa dimatikan. Seberapa sering tampil lagi diatur di Bot & serangan.`}>
        <div className="mx-auto max-w-sm rounded-xl border bg-background p-6 text-center">
          <img src="/logo.png" alt="" className="mx-auto mb-3 size-16" />
          <p className="text-sm text-muted-foreground">{policy.sites[0]?.hosts[0] === "*" || !policy.sites.length ? "example.com" : policy.sites[0].hosts[0]}</p>
          <p className="text-lg font-semibold">Protected by {info.brand}</p>
          <p className="mt-1 text-sm text-muted-foreground">Memeriksa keamanan koneksi Anda. Anda akan diteruskan secara otomatis.</p>
          <div className="mt-4 h-1 overflow-hidden rounded-full bg-muted">
            <div className="h-full w-2/3 rounded-full bg-primary" />
          </div>
        </div>
      </Section>
      <Section title="Halaman blokir" description="Tampil saat request ditolak, bersama ID request yang bisa Anda cari di halaman Event." footer={<SaveButton dirty={dirty} onSave={() => quick((x) => void (x.pages = { message: p.message.trim(), contact: p.contact.trim() }))} />}>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="message">Pesan (opsional)</FieldLabel>
            <Textarea id="message" rows={3} maxLength={500} value={p.message} onChange={(e) => set({ message: e.target.value })} placeholder="Permintaan ini diblokir karena terlihat berbahaya bagi situs." />
            <FieldDescription>Kosongkan untuk memakai pesan bawaan dalam bahasa Indonesia dan Inggris.</FieldDescription>
          </Field>
          <TextField label="Kontak (opsional)" value={p.contact} onValue={(contact) => set({ contact })} placeholder="admin@example.com" hint="Email atau URL. Muncul sebagai link supaya pengunjung yang salah blokir bisa menghubungi Anda." />
        </FieldGroup>
      </Section>
    </>
  )
}

const CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36"

export function TracePage() {
  const { policy } = useStore()
  const host = policy.sites[0]?.hosts[0]
  const [f, setF] = useState({
    method: "GET",
    url: `https://${!host || host.startsWith("*") ? "example.com" : host}/?id=1' OR '1'='1`,
    ip: "203.0.113.7",
    headers: `User-Agent: ${CHROME}\nAccept: text/html\nAccept-Language: id\nAccept-Encoding: gzip\nSec-Ch-Ua: "Chromium"\nSec-Fetch-Mode: navigate`,
    body: "",
  })
  const [result, setResult] = useState<Trace>()
  const [error, setError] = useState("")
  const set = (patch: Partial<typeof f>) => setF({ ...f, ...patch })
  const run = async () => {
    setError("")
    const headers = Object.fromEntries(
      f.headers.split("\n").flatMap((l) => {
        const i = l.indexOf(":")
        return i > 0 ? [[l.slice(0, i).trim(), l.slice(i + 1).trim()]] : []
      })
    )
    try {
      // A browser encodes spaces and quotes before sending, so the test does too.
      const url = URL.canParse(f.url) ? new URL(f.url).href : f.url
      setResult(await api<Trace>("trace", "POST", { ...f, url, headers }))
    } catch (e) {
      setResult(undefined)
      setError((e as Error).message)
    }
  }
  return (
    <>
      <PageHeader title="Uji request" description="Lihat bagaimana kebijakan saat ini memperlakukan sebuah request. Tidak ada yang dikirim ke aplikasi dan tidak ada yang tercatat." />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <Section title="Request">
          <form onSubmit={(e) => (e.preventDefault(), void run())}>
            <FieldGroup>
              <TextField label="URL" required value={f.url} onValue={(url) => set({ url })} />
              <Columns className="lg:grid-cols-2">
                <ChoiceField label="Method" options={Object.fromEntries(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => [m, m]))} value={f.method} onValue={(method) => set({ method })} />
                <TextField label="IP pengunjung" required value={f.ip} onValue={(ip) => set({ ip })} />
              </Columns>
              <Field>
                <FieldLabel htmlFor="headers">Header</FieldLabel>
                <Textarea id="headers" rows={6} spellCheck={false} className="font-mono text-xs" value={f.headers} onChange={(e) => set({ headers: e.target.value })} />
                <FieldDescription>Satu per baris, format Nama: nilai.</FieldDescription>
              </Field>
              {!["GET", "HEAD"].includes(f.method) && (
                <Field>
                  <FieldLabel htmlFor="body">Body</FieldLabel>
                  <Textarea id="body" rows={4} spellCheck={false} className="font-mono text-xs" value={f.body} onChange={(e) => set({ body: e.target.value })} />
                  <FieldDescription>Tambahkan header Content-Type supaya isinya dibaca dengan benar.</FieldDescription>
                </Field>
              )}
              {error && <FieldError>{error}</FieldError>}
              <div>
                <Button>Uji</Button>
              </div>
            </FieldGroup>
          </form>
        </Section>
        {result ? <Result t={result} /> : <Section title="Hasil"><Nothing title="Belum ada hasil">Isi request, lalu klik Uji.</Nothing></Section>}
      </div>
    </>
  )
}

const VERDICT: Record<Trace["action"], string> = {
  allow: "Diteruskan ke aplikasi",
  block: "Diblokir",
  challenge: "Dikirimi challenge",
  welcome: "Melihat halaman pembuka, lalu diteruskan",
  log: "Dicatat",
  skip: "Dilewati",
}

function Result({ t }: { t: Trace }) {
  const facts = [
    ["Situs", t.site],
    ["Status HTTP", t.action === "allow" ? "Sesuai aplikasi" : t.status],
    ["Skor bot", `${t.bot_score}${t.bot_category ? ` (${t.bot_category})` : ""}`],
    ["Tingkat keamanan", LEVELS[t.level]],
    ["Negara", t.country && country(t.country)],
    ["ASN", t.asn > 0 && `AS${t.asn}`],
  ]
  return (
    <Section title="Hasil">
      <div className="space-y-5">
        <p className={`text-lg font-semibold ${t.action === "block" ? "text-destructive" : ""}`}>{VERDICT[t.action]}</p>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
          {facts.map(([k, v]) => v && <div key={String(k)} className="contents"><dt className="text-muted-foreground">{k}</dt><dd>{v}</dd></div>)}
        </dl>
        <div className="space-y-2">
          <h3 className="text-sm font-medium">Rule yang cocok, berurutan</h3>
          {!t.steps.length ? (
            <p className="text-sm text-muted-foreground">Tidak ada.</p>
          ) : (
            <ol className="divide-y rounded-lg border">
              {t.steps.map((s, i) => (
                <li key={i} className="flex items-start justify-between gap-3 p-3 text-sm">
                  <div>
                    {s.name || s.id}
                    <div className="text-xs text-muted-foreground">{SOURCES[s.source] ?? "Halaman pembuka"}</div>
                  </div>
                  {s.action ? <ActionBadge action={s.action} /> : <Badge variant="secondary">Tidak ada efek</Badge>}
                </li>
              ))}
            </ol>
          )}
        </div>
        {t.detail?.matches && <Matches list={t.detail.matches} />}
      </div>
    </Section>
  )
}

export function NotifyPage() {
  const { policy, quick } = useStore()
  const [n, set, dirty] = useDraft(policy.notify)
  const [busy, setBusy] = useState(false)
  const [to, setTo] = useState(policy.notify.smtp.to.join(", "))
  const setSMTP = (patch: Partial<Notify["smtp"]>) => set({ smtp: { ...n.smtp, ...patch } })
  const send = async (path: string, done: string) => {
    setBusy(true)
    await api(path, "POST", n).then(
      () => toast.success(done),
      (e: Error) => toast.error(`Gagal mengirim: ${e.message}`)
    )
    setBusy(false)
  }
  return (
    <>
      <PageHeader title="Notifikasi" description="Dapatkan pesan saat situs diserang. Setiap jenis pesan dikirim paling sering sekali per 15 menit." />
      <Section
        footer={
          <>
            {n.type && (
              <>
                {n.weekly && (
                  <Button variant="outline" disabled={busy} onClick={() => void send("report", "Laporan terkirim.")}>
                    Kirim laporan sekarang
                  </Button>
                )}
                <Button variant="outline" disabled={busy} onClick={() => void send("notify/test", "Pesan percobaan terkirim.")}>
                  <SendIcon data-icon="inline-start" />
                  Kirim percobaan
                </Button>
              </>
            )}
            <SaveButton dirty={dirty} onSave={() => quick((p) => void (p.notify = n))} />
          </>
        }
      >
        <FieldGroup>
          <ChoiceField label="Kirim ke" options={{ "": "Tidak dikirim", telegram: "Telegram", email: "Email", discord: "Discord", slack: "Slack", webhook: "Webhook JSON" }} value={n.type} onValue={(v) => set({ type: v as Notify["type"] })} />
          {n.type === "telegram" && (
            <Columns className="lg:grid-cols-2">
              <TextField label="Token bot" type="password" autoComplete="off" value={n.token} onValue={(token) => set({ token })} hint="Buat bot lewat @BotFather." />
              <TextField label="Chat ID" value={n.chat_id} onValue={(chat_id) => set({ chat_id })} hint="ID akun, grup, atau @namachannel." />
            </Columns>
          )}
          {n.type === "email" && (
            <>
              <Columns className="lg:grid-cols-2">
                <TextField label="Server SMTP" value={n.smtp.host} onValue={(host) => setSMTP({ host: host.trim() })} placeholder="smtp.example.com" />
                <NumberField label="Port" min={1} max={65535} value={n.smtp.port || 587} onValue={(port) => setSMTP({ port })} hint="Biasanya 587 atau 465." />
                <TextField label="Nama pengguna" autoComplete="off" value={n.smtp.user} onValue={(user) => setSMTP({ user })} />
                <TextField label="Password" type="password" autoComplete="new-password" value={n.smtp.password} onValue={(password) => setSMTP({ password })} hint="Gmail dan beberapa penyedia lain butuh app password, bukan password biasa." />
                <TextField label="Pengirim" type="email" value={n.smtp.from} onValue={(from) => setSMTP({ from })} placeholder="waf@example.com" />
                <TextField label="Penerima" value={to} onValue={(v) => (setTo(v), setSMTP({ to: words(v) }))} placeholder="admin@example.com" hint="Dipisah koma kalau lebih dari satu." />
              </Columns>
            </>
          )}
          {n.type && n.type !== "telegram" && n.type !== "email" && <TextField label="URL webhook" type="url" value={n.url} onValue={(url) => set({ url })} />}
          {n.type && (
            <>
              <SwitchField label="Serangan" hint="Saat request yang dihentikan melewati ambang di bawah, atau mode sedang diserang aktif otomatis." checked={n.attacks} onValue={(attacks) => set({ attacks })} />
              {n.attacks && <NumberField label="Ambang (request dihentikan per menit)" min={1} max={100000000} value={n.blocked_per_minute} onValue={(blocked_per_minute) => set({ blocked_per_minute })} />}
              <SwitchField label="Ban otomatis" hint="Saat sebuah IP di-ban." checked={n.bans} onValue={(bans) => set({ bans })} />
              <SwitchField label="Laporan mingguan" hint="Setiap Senin pukul 08.00 waktu server: jumlah request, yang diblokir, alasan, dan IP teratas." checked={n.weekly} onValue={(weekly) => set({ weekly })} />
            </>
          )}
        </FieldGroup>
      </Section>
    </>
  )
}

export function AuditPage() {
  const { save, admin } = useStore()
  const [list, setList] = useState<Audit[]>()
  const load = useCallback(() => api<Audit[]>("audit").then(setList, () => {}), [])
  useEffect(() => void load(), [load])
  const restore = async (a: Audit) => {
    try {
      const old = normalize(await api<Policy>(`audit/${a.id}`))
      await save((p) => void Object.assign(p, old), "Pengaturan dikembalikan.")
      await load()
    } catch (e) {
      toast.error((e as Error).message)
    }
  }
  return (
    <>
      <PageHeader title="Riwayat" description="Semua perubahan pengaturan dan login. Anda bisa mengembalikan semua pengaturan ke keadaan setelah perubahan tertentu." />
      <Section>
        {list?.length === 0 ? (
          <Nothing title="Belum ada riwayat" />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Waktu</TableHead>
                <TableHead>Kejadian</TableHead>
                <TableHead>Oleh</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list?.map((a, i) => (
                <TableRow key={a.id}>
                  <TableCell className="text-muted-foreground tabular-nums">{time(a.time)}</TableCell>
                  <TableCell className="min-w-56 whitespace-normal">{a.summary}</TableCell>
                  <TableCell>
                    {a.actor || (a.summary.startsWith("Login gagal") ? "Tidak dikenal" : "Token")}
                    <div className="font-mono text-xs text-muted-foreground">{a.ip}</div>
                  </TableCell>
                  <TableCell className="text-right">
                    {admin && a.restorable && i !== list.findIndex((x) => x.restorable) && (
                      <Confirm title="Kembalikan pengaturan?" text={`Semua pengaturan, termasuk situs dan rule, kembali seperti pada ${time(a.time)}. Perubahan setelahnya dibatalkan.`} confirm="Kembalikan" onConfirm={() => restore(a)}>
                        <Button variant="outline" size="sm">
                          Kembalikan
                        </Button>
                      </Confirm>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
    </>
  )
}

function GeoSection() {
  const { policy, info, quick, refreshInfo } = useStore()
  const [busy, setBusy] = useState(false)
  const enable = async () => {
    setBusy(true)
    try {
      await api("geoip", "POST")
      if (!policy.geoip_auto) await quick((p) => void (p.geoip_auto = true), "Database GeoIP aktif.")
      else toast.success("Database GeoIP sudah yang terbaru.")
    } catch (e) {
      toast.error(`Gagal mengunduh: ${(e as Error).message}`)
    }
    await refreshInfo()
    setBusy(false)
  }
  const g = info.geoip
  return (
    <Section title="Database GeoIP" description="Mengenali negara dan jaringan (ASN) setiap IP, untuk rule negara dan laporan. Diunduh gratis dari DB-IP, sekitar 10 MB per bulan.">
      {!g.managed ? (
        <p className="text-sm">Aktif, memakai file yang diatur di config.yaml.</p>
      ) : (
        <div className="space-y-4">
          {(info.geo_country || policy.geoip_auto) && (
            <>
              <p className="text-sm">{g.month ? `Aktif, edisi ${new Date(g.month + "-15").toLocaleDateString("id-ID", { month: "long", year: "numeric" })}.` : "Belum terunduh."}</p>
              <SwitchField label="Perbarui otomatis setiap bulan" checked={policy.geoip_auto} onValue={(v) => void quick((p) => void (p.geoip_auto = v))} />
            </>
          )}
          {g.error && <p className="text-sm text-destructive">Percobaan terakhir gagal: {g.error}</p>}
          <Button variant={info.geo_country ? "outline" : "default"} disabled={busy} onClick={() => void enable()}>
            {busy ? <Spinner data-icon="inline-start" /> : <DownloadIcon data-icon="inline-start" />}
            {info.geo_country ? "Periksa pembaruan" : "Unduh dan aktifkan"}
          </Button>
          {info.geo_country && <GeoCredit />}
        </div>
      )}
    </Section>
  )
}

export function SystemPage() {
  const { policy, info, save } = useStore()
  const file = useRef<HTMLInputElement>(null)
  const [token, setToken] = useState("")
  const facts = [
    ["Versi", info.version],
    ["Menyala selama", duration(Math.max(60, Math.floor(info.uptime / 60) * 60))],
    ["Alamat untuk nginx", info.listen],
    ["Folder data", info.data_dir],
    ["Event disimpan", `${info.retention_days} hari`],
  ]
  const exportPolicy = () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(policy, null, 2)], { type: "application/json" }))
    const a = Object.assign(document.createElement("a"), { href: url, download: "senopati-pengaturan.json" })
    a.click()
    URL.revokeObjectURL(url)
  }
  const importPolicy = async (f: File) => {
    try {
      const next = normalize(JSON.parse(await f.text()) as Policy)
      await save((p) => void Object.assign(p, next), "Pengaturan diimpor.")
    } catch (e) {
      toast.error(e instanceof SyntaxError || e instanceof TypeError ? "File ini bukan ekspor pengaturan SENOPATI WAF." : (e as Error).message)
    }
  }
  return (
    <>
      <PageHeader title="Sistem" />
      <Section title="Informasi">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-8 gap-y-2 text-sm">
          {facts.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-muted-foreground">{k}</dt>
              <dd className="break-words">{v}</dd>
            </div>
          ))}
        </dl>
      </Section>
      <GeoSection />
      <Section title="Cadangan pengaturan" description="File ekspor berisi semua situs, rule, dan rahasia notifikasi. Simpan di tempat yang aman.">
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" onClick={exportPolicy}>
            <DownloadIcon data-icon="inline-start" />
            Ekspor
          </Button>
          <Button variant="outline" onClick={() => file.current?.click()}>
            <UploadIcon data-icon="inline-start" />
            Impor
          </Button>
          <input
            ref={file}
            type="file"
            accept="application/json"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0]
              e.target.value = ""
              if (f) void importPolicy(f)
            }}
          />
        </div>
      </Section>
      <Section title="Token dashboard" description={info.token_managed ? "Ganti kalau token pernah dibagikan atau bocor. Semua sesi, termasuk yang ini, langsung berakhir. Setelah ada akun, token cukup dipakai untuk keadaan darurat dan API." : "Token diatur lewat environment variable di server, jadi hanya bisa diganti di sana."}>
        {info.token_managed && (
          <Confirm title="Ganti token dashboard?" text="Token lama langsung tidak berlaku dan semua orang harus masuk lagi. Token baru hanya ditampilkan sekali di sini." confirm="Ganti token" onConfirm={() => api<{ token: string }>("token", "POST").then((r) => setToken(r.token), (e: Error) => toast.error(e.message))}>
            <Button variant="destructive">Ganti token</Button>
          </Confirm>
        )}
      </Section>
      {token && (
        <Dialog open onOpenChange={() => location.reload()}>
          <DialogContent className="sm:max-w-xl">
            <DialogHeader>
              <DialogTitle>Token baru</DialogTitle>
              <DialogDescription>Simpan sekarang. Setelah dialog ini ditutup Anda perlu memakainya untuk masuk.</DialogDescription>
            </DialogHeader>
            <Alert>
              <AlertTitle className="sr-only">Token</AlertTitle>
              <AlertDescription className="font-mono text-xs break-all text-foreground">{token}</AlertDescription>
            </Alert>
            <Button onClick={() => void navigator.clipboard.writeText(token).then(() => toast.success("Token disalin."))}>
              <CopyIcon data-icon="inline-start" />
              Salin token
            </Button>
          </DialogContent>
        </Dialog>
      )}
    </>
  )
}
