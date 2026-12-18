import { useEffect, useState, type ReactNode } from "react"
import { CircleAlertIcon, CircleCheckIcon, CircleDashedIcon, ShieldCheckIcon } from "lucide-react"

import { NginxDialog } from "@/components/nginx-dialog"
import { Section } from "@/components/common"
import { Button } from "@/components/ui/button"
import { api, type Overview } from "@/lib/api"
import { useStore } from "@/lib/store"

interface Item {
  state: "done" | "todo" | "problem"
  title: string
  text?: ReactNode
  action?: ReactNode
}

const ICONS = { done: CircleCheckIcon, todo: CircleDashedIcon, problem: CircleAlertIcon }
const COLORS = { done: "text-primary", todo: "text-muted-foreground", problem: "text-destructive" }
const link = (to: string, label: string) => (
  <Button variant="outline" size="sm" asChild>
    <a href={`#${to}`}>{label}</a>
  </Button>
)

/** What still has to be done before the sites are protected, or one line saying that all is well. */
export function Setup() {
  const { policy, info, me } = useStore()
  const [visited, setVisited] = useState<boolean>()
  const [down, setDown] = useState<{ host: string; error: string }[]>()
  const [nginx, setNginx] = useState(false)
  const sites = JSON.stringify(policy.sites)

  useEffect(() => {
    let current = true
    api<Overview>("overview?range=30d&site=").then((o) => current && setVisited(Object.values(o.totals).some((n) => n > 0)), () => {})
    Promise.all(
      policy.sites.map((s) =>
        api("upstream", "POST", s).then(
          () => [],
          (e: Error) => [{ host: s.hosts[0] === "*" ? s.upstream : s.hosts[0], error: e.message }]
        )
      )
    ).then((r) => current && setDown(r.flat()))
    return () => {
      current = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps -- the sites by value
  }, [sites])

  if (visited === undefined || !down) return null
  const items: Item[] = [
    policy.sites.length ? { state: "done", title: "Situs sudah ditambahkan" } : { state: "todo", title: "Tambahkan situs pertama", text: "Isi nama host dan alamat aplikasi di belakangnya.", action: link("situs", "Tambah situs") },
    ...(down.length
      ? down.map<Item>((d) => ({ state: "problem", title: `Aplikasi ${d.host} tidak bisa dihubungi`, text: `${d.error[0].toUpperCase()}${d.error.slice(1)}.`, action: link("situs", "Buka situs") }))
      : policy.sites.length
        ? [{ state: "done", title: "Aplikasi bisa dihubungi" } as Item]
        : []),
    visited
      ? { state: "done", title: "Pengunjung sudah lewat SENOPATI WAF" }
      : {
          state: "todo",
          title: "Arahkan nginx ke SENOPATI WAF",
          text: "Belum ada request yang masuk, jadi situs Anda belum terlindungi.",
          action: policy.sites.length > 0 && (
            <Button variant="outline" size="sm" onClick={() => setNginx(true)}>
              Lihat config nginx
            </Button>
          ),
        },
  ]
  if (visited && info.missing_client_ip)
    items.push({
      state: "problem",
      title: "nginx tidak mengirim IP pengunjung",
      text: "Semua orang terlihat sebagai satu IP, jadi rate limit dan ban bisa salah sasaran. Tambahkan baris proxy_set_header X-Real-IP di nginx.",
      action: (
        <Button variant="outline" size="sm" onClick={() => setNginx(true)}>
          Lihat config nginx
        </Button>
      ),
    })
  if (policy.managed.mode !== "block")
    items.push({
      state: "todo",
      title: policy.managed.mode === "log" ? "Managed rules baru mencatat, belum memblokir" : "Managed rules dimatikan",
      text: policy.managed.mode === "log" ? "Kalau di halaman Event sudah tidak ada request sah yang tercatat, pindahkan ke Blokir." : "SQL injection, XSS, dan serangan umum lain tidak diperiksa.",
      action: link("managed", "Ubah mode"),
    })
  const broken = info.lists.filter((l) => l.error)
  if (broken.length) items.push({ state: "problem", title: `List ${broken.map((l) => `$${l.name}`).join(", ")} gagal diperbarui`, text: "Isi terakhir yang berhasil diambil masih dipakai.", action: link("akses", "Buka list") })
  if (!policy.notify.type) items.push({ state: "todo", title: "Nyalakan notifikasi (opsional)", text: "Dapatkan pesan di Telegram, email, atau Discord saat diserang.", action: link("notifikasi", "Atur") })

  if (!me.accounts) items.push({ state: "todo", title: "Buat akun Anda", text: "Supaya masuk cukup dengan nama dan password, bisa memakai verifikasi dua langkah, dan Riwayat mencatat siapa yang mengubah.", action: link("akun", "Buat akun") })
  if (!info.geo_country && info.geoip.managed) items.push({ state: "todo", title: "Aktifkan database negara (opsional)", text: "Supaya rule negara bisa dipakai dan asal serangan terlihat.", action: link("sistem", "Aktifkan") })
  const open = items.filter((i) => i.state !== "done")
  const dialog = nginx && <NginxDialog site={policy.sites[0]} onClose={() => setNginx(false)} />
  const started = policy.sites.length > 0 && visited
  if (!open.length)
    return (
      <p className="flex items-center gap-2 text-sm">
        <ShieldCheckIcon className="size-4 text-primary" />
        Semua beres. {policy.sites.length} situs terlindungi.
      </p>
    )
  return (
    <Section title={started ? "Yang bisa dibereskan" : "Mulai di sini"}>
      <ul className="divide-y">
        {(started ? open : items).map((i) => {
          const Icon = ICONS[i.state]
          return (
            <li key={i.title} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-3 first:pt-0 last:pb-0">
              <Icon className={`size-5 shrink-0 ${COLORS[i.state]}`} />
              <div className="min-w-0 flex-1 basis-48 text-sm">
                <div className={i.state === "done" ? "text-muted-foreground" : "font-medium"}>{i.title}</div>
                {i.text && <div className="text-muted-foreground text-pretty break-words">{i.text}</div>}
              </div>
              {i.action}
            </li>
          )
        })}
      </ul>
      {dialog}
    </Section>
  )
}
