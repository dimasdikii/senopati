import { useCallback, useEffect, useState } from "react"
import { CopyIcon, PlusIcon } from "lucide-react"
import { QRCodeSVG } from "qrcode.react"
import { toast } from "sonner"

import { ChoiceField, Confirm, FormDialog, PageHeader, Section, SwitchField, TextField } from "@/components/common"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { api, type Account } from "@/lib/api"
import { ROLES, time } from "@/lib/format"
import { useStore } from "@/lib/store"

const ROLE_HINT = "Admin bisa mengubah semuanya. Pemantau hanya bisa melihat, tanpa rahasia seperti token notifikasi."

export function AccountsPage() {
  const { me, admin, refreshMe } = useStore()
  const [list, setList] = useState<Account[]>([])
  const [form, setForm] = useState<"new" | Account>()
  const load = useCallback(() => (admin ? api<Account[]>("users").then(setList, () => {}) : Promise.resolve()), [admin])
  useEffect(() => void load(), [load])
  const first = !me.accounts
  return (
    <>
      <PageHeader title="Akun" description={first ? "Anda masuk dengan token. Buat akun untuk diri sendiri dulu, lalu masuk lagi dengan akun itu." : undefined}>
        {admin && (
          <Button onClick={() => setForm("new")}>
            <PlusIcon data-icon="inline-start" />
            {first ? "Buat akun pertama" : "Tambah akun"}
          </Button>
        )}
      </PageHeader>
      {me.name && <Mine />}
      {admin && list.length > 0 && (
        <Section title="Semua akun" description={ROLE_HINT}>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Nama</TableHead>
                <TableHead>Peran</TableHead>
                <TableHead>Verifikasi dua langkah</TableHead>
                <TableHead>Terakhir masuk</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((a) => (
                <TableRow key={a.name}>
                  <TableCell className="font-medium">
                    {a.name} {a.name === me.name && <span className="font-normal text-muted-foreground">(Anda)</span>}
                  </TableCell>
                  <TableCell>{ROLES[a.role]}</TableCell>
                  <TableCell>{a.totp ? <Badge>Aktif</Badge> : <span className="text-muted-foreground">Belum aktif</span>}</TableCell>
                  <TableCell className="text-muted-foreground">{a.last_login ? time(a.last_login * 1000) : "Belum pernah"}</TableCell>
                  <TableCell className="text-right">
                    {a.name !== me.name && (
                      <div className="flex justify-end gap-2">
                        <Button variant="outline" size="sm" onClick={() => setForm(a)}>
                          Ubah
                        </Button>
                        <Confirm
                          title={`Hapus akun ${a.name}?`}
                          text="Orang ini langsung keluar dari dashboard dan tidak bisa masuk lagi."
                          confirm="Hapus"
                          onConfirm={() =>
                            api(`users/${a.name}`, "DELETE").then(
                              () => (toast.success("Akun dihapus."), void load(), refreshMe()),
                              (e: Error) => toast.error(e.message)
                            )
                          }
                        >
                          <Button variant="outline" size="sm">
                            Hapus
                          </Button>
                        </Confirm>
                      </div>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Section>
      )}
      {form && (
        <AccountForm
          account={form === "new" ? undefined : form}
          first={first}
          onClose={() => setForm(undefined)}
          onSaved={async () => {
            toast.success(first ? "Akun dibuat. Keluar, lalu masuk dengan akun itu." : "Akun disimpan.")
            await Promise.all([load(), refreshMe()])
          }}
        />
      )}
    </>
  )
}

function AccountForm({ account, first, onClose, onSaved }: { account?: Account; first: boolean; onClose: () => void; onSaved: () => Promise<void> }) {
  const [name, setName] = useState("")
  const [password, setPassword] = useState("")
  const [role, setRole] = useState<string>(account?.role ?? "admin")
  const [reset, setReset] = useState(false)
  return (
    <FormDialog
      title={account ? `Ubah akun ${account.name}` : first ? "Buat akun pertama" : "Tambah akun"}
      onClose={onClose}
      onSubmit={async () => {
        if (account) await api(`users/${account.name}`, "PATCH", { role: role === account.role ? "" : role, password, reset_totp: reset })
        else await api("users", "POST", { name, password, role })
        await onSaved()
      }}
    >
      {!account && <TextField label="Nama" required autoComplete="off" autoCapitalize="none" value={name} onValue={setName} hint="Huruf kecil, angka, titik, garis bawah, dan strip." />}
      <TextField label={account ? "Password baru (opsional)" : "Password"} type="password" autoComplete="new-password" required={!account} minLength={10} value={password} onValue={setPassword} hint="Minimal 10 karakter. Beberapa kata acak lebih kuat dan lebih mudah diingat." />
      {!first && <ChoiceField label="Peran" options={ROLES} value={role} onValue={setRole} hint={ROLE_HINT} />}
      {account?.totp && <SwitchField label="Matikan verifikasi dua langkah" hint="Untuk orang yang kehilangan HP dan kode cadangannya. Pastikan dulu permintaannya memang dari orang itu." checked={reset} onValue={setReset} />}
    </FormDialog>
  )
}

function Mine() {
  const { me, refreshMe } = useStore()
  const [open, setOpen] = useState<"password" | "enable" | "disable">()
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [setup, setSetup] = useState<{ secret: string; uri: string }>()
  const [code, setCode] = useState("")
  const [recovery, setRecovery] = useState<string[]>()
  const close = () => {
    setOpen(undefined)
    setCurrent("")
    setNext("")
  }
  return (
    <Section title="Akun saya" description={`Anda masuk sebagai ${me.name} (${ROLES[me.role]}).`}>
      <ul className="divide-y">
        <li className="flex flex-wrap items-center justify-between gap-3 pb-4">
          <div className="text-sm">
            <div className="font-medium">Password</div>
            <div className="text-muted-foreground">Setelah diganti, perangkat lain harus masuk lagi.</div>
          </div>
          <Button variant="outline" onClick={() => setOpen("password")}>
            Ganti password
          </Button>
        </li>
        <li className="flex flex-wrap items-center justify-between gap-3 pt-4">
          <div className="max-w-xl text-sm">
            <div className="flex items-center gap-2 font-medium">Verifikasi dua langkah {me.totp && <Badge>Aktif</Badge>}</div>
            <div className="text-muted-foreground">
              {me.totp ? `Sisa kode cadangan: ${me.recovery_left}.` : "Selain password, butuh kode dari aplikasi di HP seperti Google Authenticator atau Aegis. Password yang bocor jadi tidak cukup untuk masuk."}
            </div>
          </div>
          <Button variant={me.totp ? "outline" : "default"} onClick={() => setOpen(me.totp ? "disable" : "enable")}>
            {me.totp ? "Matikan" : "Aktifkan"}
          </Button>
        </li>
      </ul>
      {open === "password" && (
        <FormDialog title="Ganti password" onClose={close} onSubmit={() => api("me/password", "POST", { current, new: next }).then(() => void toast.success("Password diganti."))}>
          <TextField label="Password sekarang" type="password" autoComplete="current-password" required value={current} onValue={setCurrent} />
          <TextField label="Password baru" type="password" autoComplete="new-password" required minLength={10} value={next} onValue={setNext} hint="Minimal 10 karakter." />
        </FormDialog>
      )}
      {(open === "enable" || open === "disable") && (
        <FormDialog
          title={open === "enable" ? "Aktifkan verifikasi dua langkah" : "Matikan verifikasi dua langkah"}
          onClose={close}
          onSubmit={async () => {
            if (open === "enable") return setSetup(await api("me/totp", "POST", { password: current }))
            await api("me/totp", "DELETE", { password: current })
            await refreshMe()
          }}
        >
          <TextField label="Password" type="password" autoComplete="current-password" required value={current} onValue={setCurrent} hint="Untuk memastikan ini memang Anda." />
        </FormDialog>
      )}
      {setup && (
        <FormDialog
          title="Pindai dengan aplikasi autentikator"
          onClose={() => (setSetup(undefined), setCode(""))}
          onSubmit={async () => {
            const r = await api<{ recovery: string[] }>("me/totp", "PUT", { code })
            setRecovery(r.recovery)
            await refreshMe()
          }}
        >
          <div className="mx-auto rounded-lg bg-white p-4">
            <QRCodeSVG value={setup.uri} size={192} title="Kode QR untuk aplikasi autentikator" />
          </div>
          <p className="text-center text-sm text-muted-foreground">
            Tidak bisa memindai? Ketik kunci ini di aplikasi:
            <code className="mt-1 block font-mono text-xs break-all text-foreground">{setup.secret.match(/.{4}/g)!.join(" ")}</code>
          </p>
          <TextField label="Kode 6 angka dari aplikasi" required inputMode="numeric" autoComplete="one-time-code" value={code} onValue={setCode} />
        </FormDialog>
      )}
      {recovery && (
        <Dialog open onOpenChange={() => setRecovery(undefined)}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Simpan kode cadangan ini</DialogTitle>
              <DialogDescription>Kalau HP Anda hilang, masuk dengan salah satu kode ini. Tiap kode hanya bisa dipakai sekali, dan daftar ini tidak akan ditampilkan lagi.</DialogDescription>
            </DialogHeader>
            <ul className="grid gap-1 rounded-lg border bg-muted p-3 text-center font-mono text-sm sm:grid-cols-2">
              {recovery.map((c) => (
                <li key={c}>{c}</li>
              ))}
            </ul>
            <Button
              onClick={() =>
                void navigator.clipboard.writeText(recovery.join("\n")).then(
                  () => toast.success("Kode disalin."),
                  () => toast.error("Browser menolak menyalin. Catat kodenya secara manual.")
                )
              }
            >
              <CopyIcon data-icon="inline-start" />
              Salin semua
            </Button>
          </DialogContent>
        </Dialog>
      )}
    </Section>
  )
}
