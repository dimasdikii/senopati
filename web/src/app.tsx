import { useEffect, useState, type ComponentType, type FormEvent } from "react"
import { ActivityIcon, BanIcon, BellIcon, BotIcon, FileTextIcon, FlaskConicalIcon, GaugeIcon, GlobeIcon, HistoryIcon, LayoutDashboardIcon, ListChecksIcon, LogOutIcon, MoonIcon, ServerIcon, ShieldAlertIcon, ShieldCheckIcon, SunIcon, UsersIcon, WrenchIcon } from "lucide-react"
import { useTheme } from "next-themes"

import { Confirm, ReadOnly, TextField } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { FieldError, FieldGroup } from "@/components/ui/field"
import { Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuButton, SidebarMenuItem, SidebarProvider, SidebarTrigger, useSidebar } from "@/components/ui/sidebar"
import { Spinner } from "@/components/ui/spinner"
import { AccessPage } from "@/pages/access"
import { AccountsPage } from "@/pages/accounts"
import { EventsPage } from "@/pages/events"
import { AuditPage, NotifyPage, PagesPage, SitesPage, SystemPage, TracePage } from "@/pages/manage"
import { OverviewPage } from "@/pages/overview"
import { BotsPage, HeadersPage, ManagedPage } from "@/pages/protection"
import { RateLimitsPage, RulesPage } from "@/pages/rules"
import { api, ApiError, setUnauthorizedHandler } from "@/lib/api"
import { time } from "@/lib/format"
import { StoreProvider, useStore } from "@/lib/store"

type Page = { title: string; icon: ComponentType; view: ComponentType<{ params: URLSearchParams }> }
const MENU: [string, Record<string, Page>][] = [
  ["Pantau", {
    ringkasan: { title: "Ringkasan", icon: LayoutDashboardIcon, view: OverviewPage },
    event: { title: "Event", icon: ActivityIcon, view: EventsPage },
    uji: { title: "Uji request", icon: FlaskConicalIcon, view: TracePage },
  }],
  ["Keamanan", {
    rule: { title: "Rule kustom", icon: ListChecksIcon, view: RulesPage },
    "rate-limit": { title: "Rate limit", icon: GaugeIcon, view: RateLimitsPage },
    managed: { title: "Managed rules", icon: ShieldCheckIcon, view: ManagedPage },
    bot: { title: "Bot & serangan", icon: BotIcon, view: BotsPage },
    akses: { title: "Akses IP", icon: BanIcon, view: AccessPage },
    header: { title: "Header & hotlink", icon: WrenchIcon, view: HeadersPage },
  }],
  ["Pengaturan", {
    situs: { title: "Situs", icon: GlobeIcon, view: SitesPage },
    halaman: { title: "Halaman", icon: FileTextIcon, view: PagesPage },
    notifikasi: { title: "Notifikasi", icon: BellIcon, view: NotifyPage },
    akun: { title: "Akun", icon: UsersIcon, view: AccountsPage },
    riwayat: { title: "Riwayat", icon: HistoryIcon, view: AuditPage },
    sistem: { title: "Sistem", icon: ServerIcon, view: SystemPage },
  }],
]
const PAGES: Record<string, Page> = Object.assign({}, ...MENU.map(([, p]) => p))

function useRoute() {
  const [hash, setHash] = useState(location.hash)
  useEffect(() => {
    const f = () => (setHash(location.hash), scrollTo(0, 0))
    addEventListener("hashchange", f)
    return () => removeEventListener("hashchange", f)
  }, [])
  const [name, query] = hash.slice(1).split("?")
  return { name: name in PAGES ? name : "ringkasan", query: query ?? "" }
}

export function App() {
  const [session, setSession] = useState<"unknown" | "in" | "out">("unknown")
  useEffect(() => {
    setUnauthorizedHandler(() => setSession("out"))
    api("status").then(() => setSession("in"), () => setSession("out"))
  }, [])
  const loading = (
    <div className="grid min-h-dvh place-items-center">
      <Spinner className="size-6" />
    </div>
  )
  if (session === "unknown") return loading
  if (session === "out") return <Login onDone={() => setSession("in")} />
  return (
    <StoreProvider fallback={loading}>
      <Shell onLogout={() => void api("logout", "POST").finally(() => setSession("out"))} />
    </StoreProvider>
  )
}

function Login({ onDone }: { onDone: () => void }) {
  const [accounts, setAccounts] = useState<boolean>()
  const [useToken, setUseToken] = useState(false)
  const [f, setF] = useState({ name: "", password: "", code: "", token: "" })
  const [needCode, setNeedCode] = useState(false)
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  useEffect(() => void api<{ accounts: boolean }>("login").then((r) => setAccounts(r.accounts), () => setAccounts(false)), [])
  if (accounts === undefined) return null

  const byToken = !accounts || useToken
  const set = (patch: Partial<typeof f>) => setF({ ...f, ...patch })
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError("")
    try {
      await api("login", "POST", byToken ? { token: f.token } : { name: f.name, password: f.password, code: f.code })
      onDone()
    } catch (x) {
      if (x instanceof ApiError && x.codeRequired) setNeedCode(true)
      else {
        const m = (x as Error).message
        setError(`${m[0].toUpperCase()}${m.slice(1)}${m.endsWith(".") ? "" : "."}`)
      }
      setBusy(false)
    }
  }
  return (
    <main className="grid min-h-dvh place-items-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="justify-items-center text-center">
          <img src="/logo.png" alt="" className="mb-2 size-16" />
          <CardTitle className="text-lg tracking-widest">SENOPATI WAF</CardTitle>
          <CardDescription>Web Application Firewall</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void submit(e)}>
            <FieldGroup>
              {byToken ? (
                <TextField label="Token dashboard" type="password" autoComplete="off" autoFocus required aria-invalid={!!error} value={f.token} onValue={(token) => set({ token })} hint="Jalankan senopati token di server untuk melihatnya." />
              ) : needCode ? (
                <TextField key="code" label="Kode verifikasi" inputMode="text" autoComplete="one-time-code" autoFocus required aria-invalid={!!error} value={f.code} onValue={(code) => set({ code })} hint="6 angka dari aplikasi autentikator, atau salah satu kode cadangan." />
              ) : (
                <>
                  <TextField label="Nama" autoComplete="username" autoCapitalize="none" autoFocus required aria-invalid={!!error} value={f.name} onValue={(name) => set({ name })} />
                  <TextField label="Password" type="password" autoComplete="current-password" required aria-invalid={!!error} value={f.password} onValue={(password) => set({ password })} />
                </>
              )}
              {error && <FieldError>{error}</FieldError>}
              <Button disabled={busy}>
                {busy && <Spinner data-icon="inline-start" />}
                Masuk
              </Button>
              {accounts && (
                <Button
                  type="button"
                  variant="link"
                  className="text-muted-foreground"
                  onClick={() => {
                    setUseToken(!useToken && !needCode)
                    setNeedCode(false)
                    setError("")
                    set({ password: "", code: "", token: "" })
                  }}
                >
                  {needCode ? "Kembali" : useToken ? "Masuk dengan akun" : "Tidak bisa masuk? Pakai token"}
                </Button>
              )}
            </FieldGroup>
          </form>
        </CardContent>
      </Card>
    </main>
  )
}

/** Pages that work the same for everyone; on all others a viewer can only look. */
const OPEN_PAGES = ["ringkasan", "event", "uji", "akun"]

function Shell({ onLogout }: { onLogout: () => void }) {
  const { admin } = useStore()
  const { name, query } = useRoute()
  const View = PAGES[name].view
  return (
    <SidebarProvider>
      <Menu current={name} onLogout={onLogout} />
      <SidebarInset className="min-w-0">
        <TopBar />
        <main className="mx-auto w-full max-w-6xl space-y-5 p-4 pb-16 md:p-6 md:pb-16">
          <ReadOnly value={!admin && !OPEN_PAGES.includes(name)}>
            <View key={name + query} params={new URLSearchParams(query)} />
          </ReadOnly>
        </main>
      </SidebarInset>
    </SidebarProvider>
  )
}

function Menu({ current, onLogout }: { current: string; onLogout: () => void }) {
  const { info, me } = useStore()
  const { setOpenMobile } = useSidebar()
  return (
    <Sidebar>
      <SidebarHeader>
        <a href={info.url} target="_blank" rel="noopener" className="flex items-center gap-2.5 rounded-md p-2 font-semibold tracking-widest">
          <img src="/logo.png" alt="" className="size-8" />
          {info.brand}
        </a>
      </SidebarHeader>
      <SidebarContent>
        {MENU.map(([group, pages]) => (
          <SidebarGroup key={group}>
            <SidebarGroupLabel>{group}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {Object.entries(pages).map(([key, p]) => (
                  <SidebarMenuItem key={key}>
                    <SidebarMenuButton asChild isActive={key === current}>
                      <a href={`#${key}`} aria-current={key === current ? "page" : undefined} onClick={() => setOpenMobile(false)}>
                        <p.icon />
                        {p.title}
                      </a>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>
      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton onClick={onLogout}>
              <LogOutIcon />
              Keluar{me.name && ` (${me.name})`}
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
    </Sidebar>
  )
}

function TopBar() {
  const { policy, info, quick, admin } = useStore()
  const { resolvedTheme, setTheme } = useTheme()
  const manual = policy.security_level === "under_attack"
  const until = info.auto_attack_until
  return (
    <header className="sticky top-0 z-10 flex min-h-13 flex-wrap items-center gap-2 border-b bg-background/95 px-4 py-2 md:px-6">
      <SidebarTrigger className="-ml-1.5" aria-label="Buka atau tutup menu" />
      {(manual || until > 0) && (
        <p role="status" className="flex items-center gap-1.5 text-sm font-medium text-destructive">
          <ShieldAlertIcon className="size-4" />
          {manual ? "Mode sedang diserang aktif" : `Mode serangan otomatis sampai ${time(until * 1000)}`}
        </p>
      )}
      <div className="ml-auto flex items-center gap-2">
        {!admin ? (
          <span className="text-sm text-muted-foreground">Hanya melihat</span>
        ) : manual ? (
          <Button variant="outline" size="sm" onClick={() => void quick((p) => void (p.security_level = "low"), "Mode serangan dimatikan. Tingkat keamanan kembali ke Rendah.")}>
            Matikan mode serangan
          </Button>
        ) : (
          <Confirm
            title="Aktifkan mode sedang diserang?"
            text="Semua klien, termasuk API dan aplikasi mobile, harus lolos challenge JavaScript. Hanya mesin pencari terverifikasi dan klien yang Anda izinkan yang lewat langsung."
            confirm="Aktifkan"
            onConfirm={() => quick((p) => void (p.security_level = "under_attack"), "Mode sedang diserang aktif.")}
          >
            <Button variant="destructive" size="sm">
              <ShieldAlertIcon data-icon="inline-start" />
              Sedang diserang?
            </Button>
          </Confirm>
        )}
        <Button variant="ghost" size="icon-sm" aria-label="Ganti tema" onClick={() => setTheme(resolvedTheme === "dark" ? "light" : "dark")}>
          {resolvedTheme === "dark" ? <SunIcon /> : <MoonIcon />}
        </Button>
      </div>
    </header>
  )
}
