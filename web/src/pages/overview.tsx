import { useCallback, useEffect, useState } from "react"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"
import { ChartColumnIcon, TableIcon } from "lucide-react"

import { GeoCredit } from "@/components/geo-credit"
import { Setup } from "@/components/setup"
import { Choice, Nothing, PageHeader, Section } from "@/components/common"
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group"
import { Card, CardContent } from "@/components/ui/card"
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart"
import { Skeleton } from "@/components/ui/skeleton"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Overview, type Top } from "@/lib/api"
import { country, number, short } from "@/lib/format"
import { useStore } from "@/lib/store"

const RANGES = { "1h": "1 jam", "24h": "24 jam", "7d": "7 hari", "30d": "30 hari" }
type Range = keyof typeof RANGES

const chart = {
  challenged: { label: "Challenge", color: "var(--chart-1)" },
  blocked: { label: "Diblokir", color: "var(--chart-2)" },
} satisfies ChartConfig

const TILES = [
  ["Total request", ["allowed", "welcomed", "blocked", "challenged"]],
  ["Diteruskan", ["allowed"]],
  ["Halaman pembuka", ["welcomed"]],
  ["Diblokir", ["blocked"]],
  ["Dikirimi challenge", ["challenged"]],
  ["Lolos pemeriksaan", ["solved"]],
] as const

function stamp(t: number, range: Range) {
  const d = new Date(t * 1000)
  const clock = d.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" })
  const day = d.toLocaleDateString("id-ID", { day: "numeric", month: "short" })
  return range === "1h" || range === "24h" ? clock : range === "7d" ? `${day} ${clock}` : day
}

export function OverviewPage() {
  const { policy, info, admin } = useStore()
  const [range, setRange] = useState<Range>("24h")
  const [site, setSite] = useState("")
  const [view, setView] = useState("grafik")
  const [data, setData] = useState<Overview>()

  const load = useCallback(() => api<Overview>(`overview?${new URLSearchParams({ range, site })}`).then(setData, () => {}), [range, site])
  useEffect(() => {
    void load()
    const t = setInterval(() => !document.hidden && void load(), 15000)
    return () => clearInterval(t)
  }, [load])

  const sites = Object.fromEntries([["", "Semua situs"], ...policy.sites.map((s) => [s.hosts[0], s.hosts[0]])])
  const rows = data?.series.map((b) => ({ time: stamp(b.time, range), blocked: b.counts.blocked ?? 0, challenged: b.counts.challenged ?? 0 })) ?? []
  const stopped = rows.filter((r) => r.blocked + r.challenged > 0)

  return (
    <>
      <PageHeader title="Ringkasan">
        {policy.sites.length > 1 && <Choice options={sites} value={site} onValue={setSite} aria-label="Situs" />}
        <ToggleGroup type="single" variant="outline" value={range} onValueChange={(v) => v && setRange(v as Range)} aria-label="Rentang waktu">
          {Object.entries(RANGES).map(([k, v]) => (
            <ToggleGroupItem key={k} value={k}>
              {v}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </PageHeader>

      {admin && <Setup />}

      <Card className="py-0">
        <CardContent className="grid grid-cols-2 gap-px bg-border p-0 md:grid-cols-3 xl:grid-cols-6">
          {TILES.map(([label, keys]) => (
            <div key={label} className="space-y-1 bg-card px-5 py-4">
              <div className="text-sm text-muted-foreground">{label}</div>
              {data ? <div className="text-2xl font-semibold tracking-tight">{short(keys.reduce((n, k) => n + (data.totals[k] ?? 0), 0))}</div> : <Skeleton className="h-8 w-16" />}
            </div>
          ))}
        </CardContent>
      </Card>

      <Section
        title="Request yang dihentikan"
        description="Halaman pembuka tidak dihitung di sini, karena itu bagian dari kunjungan normal."
        action={
          <ToggleGroup type="single" variant="outline" size="sm" value={view} onValueChange={(v) => v && setView(v)} aria-label="Tampilan">
            <ToggleGroupItem value="grafik" aria-label="Grafik">
              <ChartColumnIcon />
            </ToggleGroupItem>
            <ToggleGroupItem value="tabel" aria-label="Tabel">
              <TableIcon />
            </ToggleGroupItem>
          </ToggleGroup>
        }
      >
        {!data ? (
          <Skeleton className="h-60 w-full" />
        ) : !stopped.length ? (
          <div className="grid h-60 place-items-center">
            <Nothing title="Belum ada yang dihentikan">Serangan dan bot yang ditahan akan muncul di sini.</Nothing>
          </div>
        ) : view === "grafik" ? (
          <ChartContainer config={chart} className="aspect-auto h-60 w-full">
            <BarChart data={rows} margin={{ left: 0, right: 0, top: 8 }} maxBarSize={24}>
              <CartesianGrid vertical={false} />
              <XAxis dataKey="time" tickLine={false} axisLine={false} tickMargin={8} minTickGap={48} />
              <YAxis width={44} tickLine={false} axisLine={false} allowDecimals={false} tickFormatter={short} />
              <ChartTooltip content={<ChartTooltipContent />} />
              <ChartLegend content={<ChartLegendContent />} />
              <Bar dataKey="challenged" stackId="a" fill="var(--color-challenged)" stroke="var(--card)" strokeWidth={1} isAnimationActive={false} />
              <Bar dataKey="blocked" stackId="a" fill="var(--color-blocked)" stroke="var(--card)" strokeWidth={1} radius={[4, 4, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ChartContainer>
        ) : (
          <div className="max-h-60 overflow-y-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Waktu</TableHead>
                  <TableHead className="text-right">Challenge</TableHead>
                  <TableHead className="text-right">Diblokir</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {stopped.toReversed().map((r, i) => (
                  <TableRow key={i}>
                    <TableCell>{r.time}</TableCell>
                    <TableCell className="text-right tabular-nums">{number(r.challenged)}</TableCell>
                    <TableCell className="text-right tabular-nums">{number(r.blocked)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </Section>

      <div className="grid gap-5 lg:grid-cols-2">
        <TopList title="Alasan teratas" list={data?.top.rules} label={(t) => info.groups[t.value.slice(0, 3)] && /^\d{6}$/.test(t.value) ? `${info.groups[t.value.slice(0, 3)]} (${t.value})` : t.label || t.value} query={(t) => t.value} />
        <TopList title="IP teratas" list={data?.top.ips} label={(t) => t.value + (t.label ? ` (${t.label})` : "")} />
        <TopList title="Path teratas" list={data?.top.paths} />
        {info.geo_country ? <TopList title="Negara teratas" list={data?.top.countries} label={(t) => country(t.value)} /> : <TopList title="User agent teratas" list={data?.top.agents} label={(t) => t.value || "(kosong)"} />}
      </div>
      {info.geo_country && <GeoCredit />}
      {!!data?.dropped && <p className="text-sm text-muted-foreground">{number(data.dropped)} event tidak tercatat karena antrean penuh.</p>}
    </>
  )
}

function TopList({ title, list, label = (t) => t.value, query = (t) => t.value }: { title: string; list?: Top[]; label?: (t: Top) => string; query?: (t: Top) => string }) {
  return (
    <Section title={title}>
      {!list ? (
        <Skeleton className="h-32 w-full" />
      ) : !list.length ? (
        <Nothing title="Belum ada data" />
      ) : (
        <ul className="space-y-3">
          {list.map((t) => (
            <li key={t.value + t.label}>
              <a href={`#event?q=${encodeURIComponent(query(t))}`} title={label(t)} className="group grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-1 rounded-sm text-sm outline-offset-4">
                <span className="truncate group-hover:underline">{label(t)}</span>
                <span className="tabular-nums">{number(t.count)}</span>
                <span className="col-span-2 h-1.5 min-w-0.5 rounded-r-full bg-chart-1" style={{ width: `${(t.count / list[0].count) * 100}%` }} />
              </a>
            </li>
          ))}
        </ul>
      )}
    </Section>
  )
}
