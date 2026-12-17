import { useCallback, useEffect, useState } from "react"
import { PlusIcon } from "lucide-react"
import { toast } from "sonner"

import { ActionBadge, ChoiceField, Columns, FormDialog, Nothing, NumberField, PageHeader, RowActions, SaveButton, Section, SwitchField, TextField } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Textarea } from "@/components/ui/textarea"
import { api, type Access, type Action, type Ban, type IPList } from "@/lib/api"
import { ACTIONS, number, pick, time, words } from "@/lib/format"
import { useDraft, useStore } from "@/lib/store"

export function AccessPage() {
  const [tab, setTab] = useState("aturan")
  const [form, setForm] = useState<Access>()
  const [list, setList] = useState<{ list: IPList; index: number }>()
  return (
    <>
      <PageHeader title="Akses IP" description="Berlaku sebelum semua pemeriksaan lain. Klien yang diizinkan tidak diperiksa lagi, hanya melihat halaman pembuka.">
        {tab === "aturan" && (
          <Button onClick={() => setForm({ value: "", action: "block", note: "" })}>
            <PlusIcon data-icon="inline-start" />
            Tambah aturan
          </Button>
        )}
        {tab === "list" && (
          <Button onClick={() => setList({ list: { name: "", items: [], url: "", refresh_hours: 24 }, index: -1 })}>
            <PlusIcon data-icon="inline-start" />
            Buat list
          </Button>
        )}
      </PageHeader>
      <Tabs value={tab} onValueChange={setTab} className="gap-5">
        <TabsList>
          <TabsTrigger value="aturan">Aturan</TabsTrigger>
          <TabsTrigger value="list">List IP</TabsTrigger>
          <TabsTrigger value="ban">Ban otomatis</TabsTrigger>
        </TabsList>
        <TabsContent value="aturan">
          <Rules />
        </TabsContent>
        <TabsContent value="list">
          <Lists onEdit={(l, index) => setList({ list: l, index })} />
        </TabsContent>
        <TabsContent value="ban" className="space-y-5">
          <Bans />
        </TabsContent>
      </Tabs>
      {form && <AccessForm initial={form} onClose={() => setForm(undefined)} />}
      {list && <ListForm {...list} onClose={() => setList(undefined)} />}
    </>
  )
}

function Rules() {
  const { policy, info, quick } = useStore()
  return (
    <Section>
      {!policy.access.length ? (
        <Nothing title="Belum ada aturan">Tambahkan IP kantor Anda supaya tidak pernah terblokir.</Nothing>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>IP, CIDR, ASN, atau negara</TableHead>
              <TableHead>Aksi</TableHead>
              <TableHead>Catatan</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {policy.access.map((a, i) => (
              <TableRow key={a.value}>
                <TableCell className="font-mono text-xs">{a.value}</TableCell>
                <TableCell>
                  <ActionBadge action={a.action} />
                </TableCell>
                <TableCell className="whitespace-normal text-muted-foreground">{a.note}</TableCell>
                <TableCell>
                  <RowActions name={a.value} onDelete={() => quick((p) => void p.access.splice(i, 1), "Aturan dihapus.")} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {!info.geo_country && <p className="mt-4 text-sm text-muted-foreground">Aturan negara belum berfungsi karena database GeoIP belum diisi di config.yaml.</p>}
    </Section>
  )
}

export function AccessForm({ initial, onClose }: { initial: Access; onClose: () => void }) {
  const { save } = useStore()
  const [a, setA] = useState(initial)
  const set = (patch: Partial<Access>) => setA({ ...a, ...patch })
  return (
    <FormDialog
      title="Tambah aturan akses"
      onClose={onClose}
      onSubmit={() =>
        save((p) => {
          const value = a.value.trim().toUpperCase()
          p.access = [...p.access.filter((x) => x.value !== value), { ...a, value, note: a.note.trim() }]
        })
      }
    >
      <TextField label="IP, CIDR, ASN, atau negara" required value={a.value} onValue={(value) => set({ value })} hint="Contoh: 203.0.113.7, 203.0.113.0/24, AS7713, ID." />
      <ChoiceField label="Aksi" options={pick(ACTIONS, "block", "challenge", "allow", "log")} value={a.action} onValue={(v) => set({ action: v as Action })} />
      <TextField label="Catatan (opsional)" maxLength={200} value={a.note} onValue={(note) => set({ note })} />
    </FormDialog>
  )
}

function Lists({ onEdit }: { onEdit: (l: IPList, i: number) => void }) {
  const { policy, info, quick } = useStore()
  return (
    <Section title="List IP" description="Dipakai di ekspresi rule, misalnya: ip.src in $daftar_hitam. Isinya bisa diketik atau diambil berkala dari URL.">
      {!policy.lists.length ? (
        <Nothing title="Belum ada list" />
      ) : (
        <Table>
          <TableBody>
            {policy.lists.map((l, i) => {
              const s = info.lists.find((x) => x.name === l.name)
              return (
                <TableRow key={l.name}>
                  <TableCell className="font-mono text-xs">${l.name}</TableCell>
                  <TableCell>
                    {number(s?.entries ?? 0)} entri
                    {s?.error && <div className="text-xs text-destructive">Gagal diperbarui: {s.error}</div>}
                    {s?.updated && !s.error && <div className="text-xs text-muted-foreground">diperbarui {time(s.updated * 1000)}</div>}
                  </TableCell>
                  <TableCell className="max-w-72 text-xs break-all whitespace-normal text-muted-foreground">{l.url}</TableCell>
                  <TableCell>
                    <RowActions name={`$${l.name}`} onEdit={() => onEdit(l, i)} onDelete={() => quick((p) => void p.lists.splice(i, 1), "List dihapus.")} />
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}
    </Section>
  )
}

function ListForm({ list, index, onClose }: { list: IPList; index: number; onClose: () => void }) {
  const { save } = useStore()
  const [l, setL] = useState(list)
  const [items, setItems] = useState(list.items.join("\n"))
  const set = (patch: Partial<IPList>) => setL({ ...l, ...patch })
  return (
    <FormDialog
      title={index < 0 ? "Buat list" : "Ubah list"}
      onClose={onClose}
      onSubmit={() =>
        save((p) => {
          const next = { ...l, items: words(items), url: l.url.trim() }
          if (index < 0) p.lists.push(next)
          else p.lists[index] = next
        })
      }
    >
      <TextField label="Nama" required pattern="[a-z0-9_]{1,50}" disabled={index >= 0} value={l.name} onValue={(name) => set({ name })} hint="Huruf kecil, angka, dan garis bawah." />
      <Field>
        <FieldLabel htmlFor="items">IP atau CIDR</FieldLabel>
        <Textarea id="items" rows={6} className="font-mono text-xs" value={items} onChange={(e) => setItems(e.target.value)} />
        <FieldDescription>Satu per baris.</FieldDescription>
      </Field>
      <TextField label="URL (opsional)" type="url" value={l.url} onValue={(url) => set({ url })} hint="File teks berisi satu IP atau CIDR per baris, misalnya Spamhaus DROP." />
      {l.url && <NumberField label="Perbarui tiap (jam)" min={1} max={720} value={l.refresh_hours || 24} onValue={(refresh_hours) => set({ refresh_hours })} />}
    </FormDialog>
  )
}

function Bans() {
  const { policy, quick } = useStore()
  const [b, set, dirty] = useDraft(policy.auto_ban)
  const [bans, setBans] = useState<Ban[]>([])
  const load = useCallback(() => api<Ban[]>("bans").then(setBans, () => {}), [])
  useEffect(() => void load(), [load])
  return (
    <>
      <Section title="Ban otomatis" description="Nyalakan setelah Anda yakin tidak ada request sah yang ikut terblokir." footer={<SaveButton dirty={dirty} onSave={() => quick((p) => void (p.auto_ban = b))} />}>
        <FieldGroup>
          <SwitchField label="Ban IP yang berulang kali diblokir" hint="IP yang di-ban ditolak langsung tanpa pemeriksaan lain." checked={b.enabled} onValue={(enabled) => set({ enabled })} />
          <Columns>
            <NumberField label="Jumlah blokir" min={1} max={100000} value={b.blocks} onValue={(blocks) => set({ blocks })} />
            <NumberField label="Dalam (detik)" min={1} max={86400} value={b.period} onValue={(period) => set({ period })} />
            <NumberField label="Lama ban (detik)" min={1} max={2592000} value={b.duration} onValue={(duration) => set({ duration })} />
          </Columns>
        </FieldGroup>
      </Section>
      <Section title="IP yang sedang di-ban">
        {!bans.length ? (
          <Nothing title="Tidak ada" />
        ) : (
          <Table>
            <TableBody>
              {bans.map((x) => (
                <TableRow key={x.ip}>
                  <TableCell className="font-mono text-xs">{x.ip}</TableCell>
                  <TableCell>{x.reason}</TableCell>
                  <TableCell className="text-muted-foreground">sampai {time(x.until * 1000)}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() =>
                        api(`bans/${encodeURIComponent(x.ip)}`, "DELETE").then(
                          () => (toast.success("Ban dicabut."), load()),
                          (e: Error) => toast.error(e.message)
                        )
                      }
                    >
                      Cabut
                    </Button>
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
