import { useCallback, useEffect, useRef, useState } from "react"
import { DownloadIcon, PauseIcon, PlayIcon, SearchIcon } from "lucide-react"

import { ActionBadge, Choice, Expression, Nothing, PageHeader, Section } from "@/components/common"
import { GeoCredit } from "@/components/geo-credit"
import { AccessForm } from "@/pages/access"
import { exception, RuleForm } from "@/pages/rules"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Access, type Info, type Match, type Rule, type SecurityEvent } from "@/lib/api"
import { ACTIONS, country, explain, pick, SOURCES, time } from "@/lib/format"
import { useStore } from "@/lib/store"

const PERIODS = { "": "Semua waktu", "1": "1 jam terakhir", "24": "24 jam terakhir", "168": "7 hari terakhir" }

/** A short reason in Indonesian. Managed rules themselves only have English messages. */
const reason = (e: SecurityEvent, info: Info) => (e.source === "managed" && info.groups[e.rule_id.slice(0, 3)]) || e.rule_name || e.rule_id

export function EventsPage({ params }: { params: URLSearchParams }) {
  const { policy, info } = useStore()
  const [filter, setFilter] = useState({ q: params.get("q") ?? "", action: "", source: "", site: "", hours: "" })
  const [list, setList] = useState<SecurityEvent[]>()
  const [more, setMore] = useState(false)
  const [open, setOpen] = useState<SecurityEvent>()
  const [access, setAccess] = useState<Access>()
  const [rule, setRule] = useState<Rule>()
  const [live, setLive] = useState(true)
  const latest = useRef(0)
  const query = new URLSearchParams(filter).toString()

  const load = useCallback(
    async (before?: number) => {
      const id = ++latest.current
      const page = await api<SecurityEvent[]>(`events?${query}${before ? `&before=${before}` : ""}`).catch(() => undefined)
      if (!page || id !== latest.current) return
      setList((old) => (before && old ? [...old, ...page] : page))
      setMore(page.length === 50)
    },
    [query]
  )
  useEffect(() => {
    const t = setTimeout(() => void load(), 200)
    return () => clearTimeout(t)
  }, [load])

  // Following new events would throw away older pages, so it stops once those are loaded.
  const following = live && !!list && list.length <= 50
  useEffect(() => {
    if (!following) return
    const t = setInterval(() => !document.hidden && void load(), 5000)
    return () => clearInterval(t)
  }, [following, load])

  const set = (k: keyof typeof filter) => (v: string) => setFilter({ ...filter, [k]: v })
  return (
    <>
      <PageHeader title="Event" description="Setiap request yang diblokir, dikirimi challenge, atau dicatat.">
        <Button variant="outline" asChild>
          <a href={`/api/events.csv?${query}`} download>
            <DownloadIcon data-icon="inline-start" />
            Ekspor CSV
          </a>
        </Button>
        <Button variant="outline" aria-pressed={following} onClick={() => (following ? setLive(false) : (setLive(true), void load()))}>
          {following ? <PauseIcon data-icon="inline-start" /> : <PlayIcon data-icon="inline-start" />}
          {following ? "Jeda" : "Ikuti langsung"}
        </Button>
      </PageHeader>
      <Section>
        <div className="mb-4 flex flex-wrap gap-2">
          <InputGroup className="min-w-60 flex-1">
            <InputGroupAddon>
              <SearchIcon />
            </InputGroupAddon>
            <InputGroupInput type="search" aria-label="Cari" placeholder="IP, ID request, path, host, negara, ID rule" value={filter.q} onChange={(e) => set("q")(e.target.value)} />
          </InputGroup>
          <Choice aria-label="Aksi" options={{ "": "Semua aksi", ...pick(ACTIONS, "block", "challenge", "log") }} value={filter.action} onValue={set("action")} />
          <Choice aria-label="Sumber" options={{ "": "Semua sumber", ...SOURCES }} value={filter.source} onValue={set("source")} />
          <Choice aria-label="Waktu" options={PERIODS} value={filter.hours} onValue={set("hours")} />
          {policy.sites.length > 1 && <Choice aria-label="Situs" options={{ "": "Semua situs", ...Object.fromEntries(policy.sites.map((s) => [s.hosts[0], s.hosts[0]])) }} value={filter.site} onValue={set("site")} />}
        </div>
        {list?.length === 0 ? (
          <Nothing title="Tidak ada event yang cocok">Ubah filter, atau tunggu sampai ada request yang ditahan.</Nothing>
        ) : (
          <>
            <ul className="divide-y md:hidden">
              {list?.map((e) => (
                <li key={e.id}>
                  <button type="button" className="w-full space-y-1 py-3 text-left text-sm" onClick={() => setOpen(e)}>
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-medium">{reason(e, info)}</span>
                      <ActionBadge action={e.action} />
                    </span>
                    <span className="block font-mono text-xs break-all">
                      {e.method} {e.path}
                    </span>
                    <span className="block text-xs text-muted-foreground">
                      {[e.ip, e.country, time(e.time)].filter(Boolean).join(", ")}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            <div className="hidden md:block">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Waktu</TableHead>
                    <TableHead>Aksi</TableHead>
                    <TableHead>IP</TableHead>
                    <TableHead>Request</TableHead>
                    <TableHead>Alasan</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {list?.map((e) => (
                    <TableRow key={e.id} tabIndex={0} className="cursor-pointer" onClick={() => setOpen(e)} onKeyDown={(k) => k.key === "Enter" && setOpen(e)}>
                      <TableCell className="text-muted-foreground tabular-nums">{time(e.time)}</TableCell>
                      <TableCell>
                        <ActionBadge action={e.action} />
                      </TableCell>
                      <TableCell>
                        {e.ip} {e.country && <span className="text-muted-foreground">{e.country}</span>}
                      </TableCell>
                      <TableCell className="max-w-72 min-w-40 font-mono text-xs break-all whitespace-normal">
                        {e.method} {e.path}
                      </TableCell>
                      <TableCell className="min-w-48 whitespace-normal">
                        {reason(e, info)}
                        <div className="text-xs text-muted-foreground">{SOURCES[e.source] ?? e.source}</div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </>
        )}
        {more && (
          <div className="mt-4 text-center">
            <Button variant="outline" onClick={() => void load(list!.at(-1)!.id)}>
              Muat lebih banyak
            </Button>
          </div>
        )}
      </Section>
      {open && (
        <Detail
          event={open}
          onClose={() => setOpen(undefined)}
          onAccess={(action) => {
            setAccess({ value: open.ip, action, note: `Dari event ${open.ray}` })
            setOpen(undefined)
          }}
          onException={() => {
            setRule(exception(open))
            setOpen(undefined)
          }}
        />
      )}
      {rule && (
        <RuleForm
          rule={rule}
          index={-1}
          onClose={() => setRule(undefined)}
          note={rule.skip_rules.length ? "Hanya rule yang salah blokir yang dilewati, dan hanya di halaman ini. Serangan jenis lain tetap diblokir. Ganti \"sama dengan\" menjadi \"diawali\" kalau mau mencakup halaman di bawahnya juga." : "Pemeriksaan ini dilewati hanya di halaman di bawah."}
        />
      )}
      {access && <AccessForm initial={access} onClose={() => setAccess(undefined)} />}
    </>
  )
}

/** What to do when a request of this kind should not have been stopped. */
const FIX: Record<string, [string, string]> = { rule: ["rule", "Ubah rule ini"], access: ["akses", "Buka Akses IP"], ban: ["akses", "Buka Akses IP"], hotlink: ["header", "Buka Anti-hotlink"] }

function Detail({ event: e, onClose, onAccess, onException }: { event: SecurityEvent; onClose: () => void; onAccess: (a: "allow" | "block") => void; onException: () => void }) {
  const { info, admin } = useStore()
  const exemptable = e.source === "managed" ? !!e.detail?.matches?.some((m) => info.groups[String(m.id).slice(0, 3)]) : ["rate_limit", "bots", "level", "challenge"].includes(e.source)
  const rows: [string, React.ReactNode][] = [
    ["ID request", e.ray],
    ["Waktu", time(e.time)],
    ["Aksi", <ActionBadge key="a" action={e.action} />],
    ["Rule", `${e.rule_name || e.rule_id} (${SOURCES[e.source] ?? e.source})`],
    ["IP", e.ip],
    ["Negara", e.country && country(e.country)],
    ["ASN", e.asn > 0 && `AS${e.asn}`],
    ["Host", e.host],
    ["Request", `${e.method} ${e.path}`],
    ["Query", e.query],
    ["User agent", e.ua || "(kosong)"],
    ["Skor bot", e.bot_score || ""],
    ["Skor anomali", e.detail?.score || ""],
  ]
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{reason(e, info)}</DialogTitle>
        </DialogHeader>
        <div className="space-y-3 rounded-lg bg-muted p-3 text-sm">
          <p>{explain(e.source, e.rule_id)}</p>
          {!admin ? null : exemptable ? (
            <Button variant="outline" size="sm" onClick={onException}>
              Ini salah blokir
            </Button>
          ) : (
            FIX[e.source] && (
              <Button variant="outline" size="sm" asChild>
                <a href={`#${FIX[e.source][0]}`}>{FIX[e.source][1]}</a>
              </Button>
            )
          )}
        </div>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
          {rows.map(
            ([k, v]) =>
              v && (
                <div key={k} className="contents">
                  <dt className="text-muted-foreground">{k}</dt>
                  <dd className="break-words">{v}</dd>
                </div>
              )
          )}
        </dl>
        {e.detail?.matches && <Matches list={e.detail.matches} />}
        {e.country && <GeoCredit />}
        <DialogFooter>
          {admin && (
            <>
              <Button variant="outline" onClick={() => onAccess("allow")}>
                Izinkan IP
              </Button>
              <Button variant="destructive" onClick={() => onAccess("block")}>
                Blokir IP
              </Button>
            </>
          )}
          <Button onClick={onClose}>Tutup</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Managed rules that matched, each with a way to switch it off. */
export function Matches({ list }: { list: Match[] }) {
  const { policy, quick, admin } = useStore()
  return (
    <div className="space-y-2">
      <h3 className="text-sm font-medium">Managed rules yang cocok</h3>
      <ul className="divide-y rounded-lg border">
        {list.map((m, i) => (
          <li key={i} className="flex items-start gap-3 p-3 text-sm">
            <code className="font-mono text-xs leading-5">{m.id}</code>
            <div className="min-w-0 flex-1">
              {m.message}
              {m.data && <Expression>{m.data}</Expression>}
            </div>
            {admin &&
              m.id > 0 &&
              (policy.managed.disabled_rules.includes(m.id) ? (
                <span className="text-xs text-muted-foreground">Sudah dimatikan</span>
              ) : (
                <Button variant="outline" size="sm" onClick={() => void quick((p) => p.managed.disabled_rules.push(m.id), `Rule ${m.id} dimatikan.`)}>
                  Matikan di semua situs
                </Button>
              ))}
          </li>
        ))}
      </ul>
    </div>
  )
}
