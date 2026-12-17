import { useState } from "react"

import { ChoiceField, Columns, NumberField, PageHeader, SaveButton, Section, SwitchField, TextField } from "@/components/common"
import { Button } from "@/components/ui/button"
import { FieldGroup, FieldSeparator } from "@/components/ui/field"
import { Switch } from "@/components/ui/switch"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { api, type Action, type Level, type ManagedMode } from "@/lib/api"
import { ACTIONS, LEVELS, MODES, number, pick, time, words } from "@/lib/format"
import { useDraft, useStore } from "@/lib/store"

function Toggle({ options, value, onValue, label }: { options: Record<string, string>; value: string; onValue: (v: string) => void; label: string }) {
  return (
    <ToggleGroup type="single" variant="outline" className="max-w-full flex-wrap" value={value} onValueChange={(v) => v && onValue(v)} aria-label={label}>
      {Object.entries(options).map(([k, v]) => (
        <ToggleGroupItem key={k} value={k}>
          {v}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}

export function ManagedPage() {
  const { policy, info, quick } = useStore()
  const saved = policy.managed
  const [m, set, dirty] = useDraft({
    paranoia: saved.paranoia,
    threshold: saved.threshold,
    max_body_mb: saved.max_body_mb,
    inspect_response: saved.inspect_response,
    methods: saved.allowed_methods.join(" "),
    disabled: saved.disabled_rules.join(", "),
  })
  const groups = Object.entries(info.groups)
  return (
    <>
      <PageHeader title="Managed rules" description="OWASP Core Rule Set: SQL injection, XSS, LFI, RCE, scanner, dan serangan umum lainnya." />
      <Section title="Mode" description="Untuk situs yang baru dipasangi, pakai Catat saja beberapa hari, matikan rule yang salah blokir, lalu pindah ke Blokir.">
        <Toggle label="Mode" options={MODES} value={saved.mode} onValue={(v) => void quick((p) => void (p.managed.mode = v as ManagedMode))} />
      </Section>
      <Section title="Kelompok rule" description="Matikan kelompok yang tidak relevan dengan aplikasi Anda, misalnya PHP pada aplikasi Node.js. Kelompok 950 ke atas hanya bekerja kalau respons ikut diperiksa.">
        <ul className="grid gap-x-8 sm:grid-cols-2 xl:grid-cols-3">
          {groups.map(([id, name]) => {
            const on = !saved.disabled_groups.includes(Number(id))
            const idle = Number(id) >= 950 && !saved.inspect_response
            return (
              <li key={id} className="flex items-center gap-3 border-b py-2.5 text-sm">
                <code className="font-mono text-xs text-muted-foreground">{id}</code>
                <span className={on && !idle ? "flex-1" : "flex-1 text-muted-foreground"}>
                  {name} <span className="text-xs text-muted-foreground">({number(info.rule_counts[id] ?? 0)} rule)</span>
                </span>
                <Switch
                  checked={on}
                  aria-label={name}
                  onCheckedChange={(v) =>
                    void quick((p) => {
                      const g = p.managed.disabled_groups.filter((x) => x !== Number(id))
                      p.managed.disabled_groups = v ? g : [...g, Number(id)]
                    }, v ? `${name} aktif.` : `${name} dimatikan.`)
                  }
                />
              </li>
            )
          })}
        </ul>
      </Section>
      <Section
        title="Pengaturan lanjutan"
        footer={
          <SaveButton
            dirty={dirty}
            onSave={() =>
              quick((p) =>
                void Object.assign(p.managed, {
                  paranoia: m.paranoia,
                  threshold: m.threshold,
                  max_body_mb: m.max_body_mb,
                  inspect_response: m.inspect_response,
                  allowed_methods: words(m.methods.toUpperCase()),
                  disabled_rules: [...new Set(words(m.disabled).map(Number))],
                })
              )
            }
          />
        }
      >
        <FieldGroup>
          <Columns>
            <ChoiceField label="Tingkat paranoia" options={{ 1: "1, standar", 2: "2, ketat", 3: "3, sangat ketat", 4: "4, paranoid" }} value={String(m.paranoia)} onValue={(v) => set({ paranoia: Number(v) })} hint="Makin tinggi, makin banyak serangan tertangkap dan makin sering salah blokir." />
            <NumberField label="Ambang skor anomali" min={1} max={1000} value={m.threshold} onValue={(threshold) => set({ threshold })} hint="5 berarti satu temuan kritis sudah cukup untuk memblokir." />
            <NumberField label="Batas body (MB)" min={1} max={1024} value={m.max_body_mb} onValue={(max_body_mb) => set({ max_body_mb })} hint="Samakan dengan client_max_body_size di nginx." />
          </Columns>
          <TextField label="Method yang diizinkan" value={m.methods} onValue={(methods) => set({ methods })} />
          <TextField label="Rule yang dimatikan" value={m.disabled} onValue={(disabled) => set({ disabled })} hint="ID rule, dipisah koma. Bisa juga dimatikan langsung dari detail event." />
          <SwitchField label="Periksa respons aplikasi" hint="Mencegah pesan error database dan kode sumber bocor ke pengunjung." checked={m.inspect_response} onValue={(inspect_response) => set({ inspect_response })} />
        </FieldGroup>
      </Section>
    </>
  )
}

const LEVEL_TEXT: Record<Level, string> = {
  off: "Tidak ada challenge berdasarkan skor bot.",
  low: "Challenge untuk skor di bawah 10: tanpa user agent, scanner, dan browser palsu.",
  medium: "Challenge untuk skor di bawah 30: ditambah curl, skrip, dan crawler tak dikenal.",
  high: "Challenge untuk skor di bawah 60: ditambah aplikasi non-browser dan browser yang janggal.",
  under_attack: "Challenge untuk semua klien, termasuk API, kecuali mesin pencari terverifikasi.",
}

export function BotsPage() {
  const { policy, info, quick, refreshInfo } = useStore()
  const [c, setC, dirtyC] = useDraft(policy.challenge)
  const [a, setA, dirtyA] = useDraft(policy.auto_attack)
  const actions = pick(ACTIONS, "allow", "challenge", "block", "log")
  const bot = (key: keyof typeof policy.bots, label: string, hint: string) => (
    <ChoiceField label={label} hint={hint} options={actions} value={policy.bots[key]} onValue={(v) => void quick((p) => void (p.bots[key] = v as Action))} />
  )
  return (
    <>
      <PageHeader title="Bot & serangan" description="Setiap request diberi skor 1 (pasti bot) sampai 99 (kemungkinan besar manusia)." />
      <Section title="Tingkat keamanan" description={LEVEL_TEXT[policy.security_level]}>
        <Toggle label="Tingkat keamanan" options={LEVELS} value={policy.security_level} onValue={(v) => void quick((p) => void (p.security_level = v as Level))} />
        <p className="mt-4 max-w-2xl text-sm text-muted-foreground text-pretty">Halaman "Protected by {info.brand}" tetap tampil di semua tingkat. Webhook dan API bisa terkena challenge di tingkat Sedang ke atas; pakai template rule "Loloskan webhook" untuk mengecualikannya.</p>
      </Section>
      <Section title="Jenis bot">
        <Columns>
          {bot("verified", "Mesin pencari terverifikasi", "Google, Bing, Apple, Yandex, dan lainnya, dicek lewat reverse DNS.")}
          {bot("impersonator", "Peniru mesin pencari", "Mengaku Googlebot dan sejenisnya, tapi alamatnya tidak cocok.")}
          {bot("ai", "Crawler AI", "GPTBot, ClaudeBot, CCBot, Bytespider, dan lainnya.")}
        </Columns>
      </Section>
      <Section title="Mode sedang diserang otomatis" description="Menaikkan tingkat keamanan sendiri saat trafik melonjak, lalu menurunkannya lagi." footer={<SaveButton dirty={dirtyA} onSave={() => quick((p) => void (p.auto_attack = a))} />}>
        <FieldGroup>
          {info.auto_attack_until > 0 && (
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/50 p-3 text-sm">
              Sedang aktif sampai {time(info.auto_attack_until * 1000)}.
              <Button variant="outline" size="sm" onClick={() => void api("auto-attack", "DELETE").then(refreshInfo)}>
                Hentikan
              </Button>
            </div>
          )}
          <SwitchField label="Aktifkan otomatis" checked={a.enabled} onValue={(enabled) => setA({ enabled })} />
          <Columns>
            <NumberField label="Ambang (request per menit)" min={10} max={100000000} value={a.requests_per_minute} onValue={(requests_per_minute) => setA({ requests_per_minute })} hint="Gabungan semua situs. Isi beberapa kali lipat dari trafik tersibuk Anda." />
            <NumberField label="Lama aktif (menit)" min={1} max={1440} value={a.minutes} onValue={(minutes) => setA({ minutes })} />
          </Columns>
        </FieldGroup>
      </Section>
      <Section title="Halaman pembuka dan challenge" description="Browser mengerjakan hitungan singkat di latar belakang. Setiap kenaikan 1 tingkat kesulitan menggandakan waktunya." footer={<SaveButton dirty={dirtyC} onSave={() => quick((p) => void (p.challenge = c))} />}>
        <FieldGroup>
          <Columns>
            <NumberField label="Kesulitan normal" min={8} max={24} value={c.difficulty} onValue={(difficulty) => setC({ difficulty })} />
            <NumberField label="Kesulitan saat diserang" min={8} max={24} value={c.under_attack_difficulty} onValue={(under_attack_difficulty) => setC({ under_attack_difficulty })} />
            <NumberField label="Tampil lagi setelah (menit)" min={1} max={43200} value={c.pass_minutes} onValue={(pass_minutes) => setC({ pass_minutes })} hint="1440 menit = sekali sehari per browser." />
          </Columns>
          <SwitchField label="Ikat izin ke alamat IP" hint="Izin yang dicuri tidak bisa dipakai dari IP lain. Pengunjung yang berganti jaringan akan diperiksa lagi." checked={c.bind_ip} onValue={(bind_ip) => setC({ bind_ip })} />
        </FieldGroup>
      </Section>
    </>
  )
}

export function HeadersPage() {
  const { policy, quick } = useStore()
  const [h, setH, dirtyH] = useDraft(policy.headers)
  const [l, setL] = useState({ ext: policy.hotlink.extensions.join(", "), allowed: policy.hotlink.allowed.join(", "), enabled: policy.hotlink.enabled })
  const next = { enabled: l.enabled, extensions: words(l.ext), allowed: words(l.allowed) }
  return (
    <>
      <PageHeader title="Header & hotlink" description="Perlindungan tambahan di sisi browser pengunjung dan untuk file media Anda." />
      <Section title="Header keamanan" description="Hanya ditambahkan kalau aplikasi Anda belum mengirimnya sendiri." footer={<SaveButton dirty={dirtyH} onSave={() => quick((p) => void (p.headers = h))} />}>
        <FieldGroup>
          <SwitchField label="HSTS" hint="Memaksa browser memakai HTTPS selama setahun. Nyalakan hanya kalau HTTPS sudah stabil, karena sulit dibatalkan." checked={h.hsts} onValue={(hsts) => setH({ hsts })} />
          <SwitchField label="Larang browser menebak tipe file" hint="X-Content-Type-Options: nosniff." checked={h.no_sniff} onValue={(no_sniff) => setH({ no_sniff })} />
          <SwitchField label="Sembunyikan identitas server" hint="Menghapus Server, X-Powered-By, dan sejenisnya dari respons aplikasi." checked={h.hide_server} onValue={(hide_server) => setH({ hide_server })} />
          <FieldSeparator />
          <Columns className="lg:grid-cols-2">
            <ChoiceField label="Boleh ditampilkan dalam iframe" options={{ "": "Jangan diatur", SAMEORIGIN: "Hanya oleh situs sendiri", DENY: "Tidak boleh" }} value={h.frame_options} onValue={(frame_options) => setH({ frame_options })} hint="Mencegah clickjacking." />
            <ChoiceField label="Referrer-Policy" options={{ "": "Jangan diatur", "strict-origin-when-cross-origin": "strict-origin-when-cross-origin", "strict-origin": "strict-origin", "same-origin": "same-origin", "no-referrer": "no-referrer" }} value={h.referrer_policy} onValue={(referrer_policy) => setH({ referrer_policy })} />
          </Columns>
        </FieldGroup>
      </Section>
      <Section title="Anti-hotlink" description="Menolak gambar dan video yang disematkan situs lain, supaya bandwidth Anda tidak terpakai." footer={<SaveButton dirty={JSON.stringify(next) !== JSON.stringify(policy.hotlink)} onSave={() => quick((p) => void (p.hotlink = next))} />}>
        <FieldGroup>
          <SwitchField label="Aktifkan anti-hotlink" checked={l.enabled} onValue={(enabled) => setL({ ...l, enabled })} />
          <TextField label="Ekstensi file" value={l.ext} onValue={(ext) => setL({ ...l, ext })} />
          <TextField label="Domain yang tetap boleh (opsional)" value={l.allowed} onValue={(allowed) => setL({ ...l, allowed })} hint="Dipisah koma, subdomain ikut diizinkan. Contoh: google.com, facebook.com." />
        </FieldGroup>
      </Section>
    </>
  )
}
