import { Fragment, useEffect, useId, useRef, useState } from "react"
import { ChevronDownIcon, PlusIcon, XIcon } from "lucide-react"

import { Choice } from "@/components/common"
import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { complete, emptyCondition, FIELDS, opsFor, parse, serialize, type Condition, type Groups } from "@/lib/expression"
import { country } from "@/lib/format"
import { useStore } from "@/lib/store"

const FIELD_NAMES = Object.fromEntries(Object.entries(FIELDS).map(([k, f]) => [k, f.label]))

/** The condition of a rule, filled in as rows or written as an expression. */
export function ExpressionField({ value, onValue }: { value: string; onValue: (v: string) => void }) {
  const all = value.trim() === "true"
  const [mode, setMode] = useState<"rows" | "text">(() => (!value || all || parse(value) ? "rows" : "text"))
  const [groups, setGroups] = useState<Groups>(() => parse(value) ?? [[emptyCondition()]])
  const id = useId()
  const convertible = !value.trim() || all || parse(value) !== null

  const change = (g: Groups) => {
    setGroups(g)
    onValue(g.every((x) => x.every(complete)) ? serialize(g) : "")
  }
  return (
    <div role="group" aria-labelledby={id} className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span id={id} className="text-sm font-medium">
          Berlaku untuk request yang
        </span>
        {mode === "rows" ? (
          <Button type="button" variant="ghost" size="sm" onClick={() => setMode("text")}>
            Tulis sebagai ekspresi
          </Button>
        ) : (
          convertible && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setGroups(parse(value) ?? [[emptyCondition()]])
                setMode("rows")
              }}
            >
              Pakai form
            </Button>
          )
        )}
      </div>
      {mode === "text" ? (
        <>
          {!convertible && <p className="text-sm text-muted-foreground">Syarat ini terlalu rumit untuk ditampilkan sebagai form, jadi hanya bisa diubah sebagai ekspresi.</p>}
          <ExpressionText value={value} onValue={onValue} />
        </>
      ) : all ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border p-3 text-sm">
          Semua request, tanpa syarat.
          <Button type="button" variant="outline" size="sm" onClick={() => change([[emptyCondition()]])}>
            Tambah syarat
          </Button>
        </div>
      ) : (
        <Rows groups={groups} onChange={change} onAll={() => onValue("true")} />
      )}
    </div>
  )
}

function Rows({ groups, onChange, onAll }: { groups: Groups; onChange: (g: Groups) => void; onAll: () => void }) {
  const edit = (g: number, next: Condition[]) => onChange(next.length ? groups.with(g, next) : groups.toSpliced(g, 1))
  const single = groups.length === 1 && groups[0].length === 1
  return (
    <div className="space-y-2">
      {groups.map((rows, g) => (
        <Fragment key={g}>
          {g > 0 && <p className="text-sm font-medium text-muted-foreground">atau</p>}
          <div className="space-y-3 rounded-lg border p-3">
            {rows.map((c, i) => (
              <Fragment key={i}>
                {i > 0 && <p className="text-xs font-medium text-muted-foreground">dan</p>}
                <Row value={c} onValue={(v) => edit(g, rows.with(i, v))} onRemove={single ? undefined : () => edit(g, rows.toSpliced(i, 1))} />
              </Fragment>
            ))}
            <Button type="button" variant="outline" size="sm" onClick={() => edit(g, [...rows, emptyCondition()])}>
              <PlusIcon data-icon="inline-start" />
              Dan
            </Button>
          </div>
        </Fragment>
      ))}
      <div className="flex flex-wrap gap-2">
        <Button type="button" variant="outline" size="sm" onClick={() => onChange([...groups, [emptyCondition()]])}>
          <PlusIcon data-icon="inline-start" />
          Atau
        </Button>
        {single && (
          <Button type="button" variant="ghost" size="sm" onClick={onAll}>
            Semua request
          </Button>
        )}
      </div>
    </div>
  )
}

function Row({ value: c, onValue, onRemove }: { value: Condition; onValue: (c: Condition) => void; onRemove?: () => void }) {
  const { policy, info } = useStore()
  const f = FIELDS[c.field]
  const ops = opsFor(c.field)
  const many = c.op.endsWith("in")
  const chosen = c.value.split(/[,\s]+/).filter(Boolean)
  const lists = Object.fromEntries(policy.lists.map((l) => [l.name, `$${l.name}`]))
  const set = (patch: Partial<Condition>) => onValue({ ...c, ...patch })
  const changeField = (field: string) => {
    const same = FIELDS[field].kind === f.kind && !FIELDS[field].options && !f.options
    const op = c.op in opsFor(field) ? c.op : Object.keys(opsFor(field))[0]
    onValue({ field, key: "", op, value: same ? c.value : "" })
  }
  let hint = ""
  if (c.field === "ip.src.country") hint = chosen.length ? chosen.map((v) => (/^[a-z]{2}$/i.test(v) ? country(v.toUpperCase()) : v)).join(", ") : "Kode dua huruf, dipisah koma."
  else if (many && !f.options) hint = "Pisahkan dengan koma."
  if (c.field.startsWith("ip.src.") && !(c.field === "ip.src.country" ? info.geo_country : info.geo_asn)) hint = "Belum berfungsi karena database GeoIP belum diisi di config.yaml."

  return (
    <div className="flex items-start gap-2">
      <div className="grid min-w-0 flex-1 gap-2 sm:grid-cols-2">
        <Choice className="w-full" aria-label="Yang diperiksa" options={FIELD_NAMES} value={c.field} onValue={changeField} />
        <Choice className="w-full" aria-label="Perbandingan" options={ops} value={c.op} onValue={(op) => set({ op, value: op.endsWith("list") !== c.op.endsWith("list") ? "" : c.value })} />
        {f.needsKey && <Input aria-label={f.needsKey} placeholder={f.needsKey} required value={c.key} onChange={(e) => set({ key: e.target.value })} />}
        {f.kind === "bool" ? null : c.op.endsWith("list") ? (
          policy.lists.length ? (
            <Choice className="w-full sm:col-span-2" aria-label="List" options={{ ...(c.value ? {} : { "": "Pilih list" }), ...lists }} value={c.value} onValue={(v) => set({ value: v })} />
          ) : (
            <p className="text-sm text-muted-foreground sm:col-span-2">Belum ada list. Buat dulu di Akses IP, tab List IP.</p>
          )
        ) : f.options ? (
          <div className="flex flex-wrap gap-1.5 sm:col-span-2">
            {Object.entries(f.options).map(([k, label]) => {
              const on = chosen.includes(k)
              return (
                <Button key={k} type="button" size="sm" variant={on ? "default" : "outline"} aria-pressed={on} onClick={() => set({ value: (on ? chosen.filter((x) => x !== k) : [...chosen, k]).join(", ") })}>
                  {label}
                </Button>
              )
            })}
          </div>
        ) : (
          <div className={f.needsKey ? "space-y-1" : "space-y-1 sm:col-span-2"}>
            <Input aria-label="Nilai" placeholder={f.placeholder ?? "Nilai"} required inputMode={f.kind === "number" ? "numeric" : undefined} pattern={f.kind === "number" ? "\\d+" : undefined} value={c.value} onChange={(e) => set({ value: e.target.value })} />
            {hint && <FieldDescription>{hint}</FieldDescription>}
          </div>
        )}
      </div>
      {onRemove && (
        <Button type="button" variant="ghost" size="icon" aria-label="Hapus syarat" onClick={onRemove}>
          <XIcon />
        </Button>
      )}
    </div>
  )
}

/** The expression as text, checked by the server while typing. */
function ExpressionText({ value, onValue }: { value: string; onValue: (v: string) => void }) {
  const { info } = useStore()
  const id = useId()
  const ref = useRef<HTMLTextAreaElement>(null)
  const [error, setError] = useState("")

  useEffect(() => {
    let current = true
    const t = setTimeout(() => {
      const check = value.trim() ? api("expression", "POST", { expression: value }) : Promise.resolve()
      check.then(
        () => current && setError(""),
        (e: Error) => current && setError(e.message)
      )
    }, 300)
    return () => {
      current = false
      clearTimeout(t)
    }
  }, [value])

  const insert = (text: string) => {
    const el = ref.current!
    el.setRangeText(text, el.selectionStart, el.selectionEnd, "end")
    onValue(el.value)
    el.focus()
  }

  return (
    <Field data-invalid={!!error}>
      <FieldLabel htmlFor={id} className="sr-only">
        Ekspresi
      </FieldLabel>
      <Textarea id={id} ref={ref} required spellCheck={false} rows={4} aria-invalid={!!error} className="font-mono text-xs" value={value} onChange={(e) => onValue(e.target.value)} />
      {error && <FieldError>{error}</FieldError>}
      <Collapsible>
        <CollapsibleTrigger asChild>
          <Button type="button" variant="ghost" size="sm" className="text-muted-foreground">
            Field dan operator
            <ChevronDownIcon data-icon="inline-end" />
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-3 pt-2">
          <p className="text-sm text-muted-foreground text-pretty">
            Sintaksnya mengikuti custom rules Cloudflare. Operator: eq, ne, lt, le, gt, ge, contains, matches, wildcard, in {"{…}"}, and, or, not. Fungsi: lower, upper, len, starts_with, ends_with, url_decode, any. Klik field untuk menyisipkannya.
          </p>
          <div className="flex flex-wrap gap-1.5">
            {info.fields.map((f) => (
              <Button key={f} type="button" variant="secondary" size="xs" className="font-mono" onClick={() => insert(f)}>
                {f}
              </Button>
            ))}
          </div>
        </CollapsibleContent>
      </Collapsible>
    </Field>
  )
}
