import { createContext, use, useId, useState, type ComponentProps, type ReactNode } from "react"
import { ArrowDownIcon, ArrowUpIcon, PencilIcon, Trash2Icon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/ui/alert"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog"
import { Badge } from "@/components/ui/badge"
import { Button } from "@/components/ui/button"
import { Card, CardAction, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import type { Action } from "@/lib/api"
import { ACTIONS, UNITS, unitOf } from "@/lib/format"
import { cn } from "@/lib/utils"

/** Set on pages whose controls a viewer account may look at but not use. */
export const ReadOnly = createContext(false)
function Controls({ children }: { children: ReactNode }) {
  return use(ReadOnly) ? (
    <fieldset disabled className="contents">
      {children}
    </fieldset>
  ) : (
    children
  )
}

export function PageHeader({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <div className="max-w-2xl space-y-1">
        <h1 className="text-xl font-semibold tracking-tight text-balance">{title}</h1>
        {description && <p className="text-sm text-muted-foreground text-pretty">{description}</p>}
      </div>
      {children && (
        <Controls>
          <div className="flex flex-wrap items-center gap-2">{children}</div>
        </Controls>
      )}
    </div>
  )
}

export function Section({
  title,
  description,
  action,
  footer,
  children,
  className,
}: {
  title?: ReactNode
  description?: ReactNode
  action?: ReactNode
  footer?: ReactNode
  children?: ReactNode
  className?: string
}) {
  return (
    <Card className={className}>
      {title && (
        <CardHeader>
          <CardTitle>{title}</CardTitle>
          {description && <CardDescription className="max-w-2xl text-pretty">{description}</CardDescription>}
          {action && <CardAction>{action}</CardAction>}
        </CardHeader>
      )}
      {children && (
        <Controls>
          <CardContent>{children}</CardContent>
        </Controls>
      )}
      {footer && !use(ReadOnly) && <CardFooter className="justify-end gap-2">{footer}</CardFooter>}
    </Card>
  )
}

export function ActionBadge({ action }: { action: Action }) {
  const variant = action === "block" ? "destructive" : action === "allow" ? "default" : action === "challenge" ? "outline" : "secondary"
  return <Badge variant={variant}>{ACTIONS[action] ?? action}</Badge>
}

export function Nothing({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <Empty className="py-8">
      <EmptyHeader>
        <EmptyTitle>{title}</EmptyTitle>
        {children && <EmptyDescription>{children}</EmptyDescription>}
      </EmptyHeader>
    </Empty>
  )
}

export function Expression({ children }: { children: string }) {
  return <code className="block max-w-xl min-w-56 font-mono text-xs break-words whitespace-pre-wrap text-muted-foreground">{children}</code>
}

type FieldProps = { label: string; hint?: ReactNode }

export function TextField({ label, hint, onValue, ...props }: FieldProps & { onValue: (v: string) => void } & Omit<ComponentProps<typeof Input>, "onChange">) {
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input id={id} {...props} onChange={(e) => onValue(e.target.value)} />
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

/** Keeps what was typed until it is a number, so the field can be cleared while editing. */
export function NumberField({ label, hint, value, onValue, min, max }: FieldProps & { value: number; onValue: (v: number) => void; min: number; max: number }) {
  const id = useId()
  const [text, setText] = useState(String(value))
  const shown = text !== "" && Number(text) !== value ? String(value) : text
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
        type="number"
        required
        min={min}
        max={max}
        value={shown}
        onChange={(e) => {
          setText(e.target.value)
          if (e.target.value !== "") onValue(Number(e.target.value))
        }}
      />
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

/** Edits a duration in its natural unit. base is the number of seconds the stored value counts in. */
export function DurationField({ label, hint, value, onValue, min = 1, max, base = 1 }: FieldProps & { value: number; onValue: (v: number) => void; min?: number; max: number; base?: 1 | 60 }) {
  const id = useId()
  const [unit, setUnit] = useState(Math.max(unitOf(value * base), base))
  const [text, setText] = useState(String((value * base) / unit))
  const seconds = Number(text) * unit
  // Follow a value that changed elsewhere, such as after a rollback.
  const stale = text !== "" && seconds !== value * base
  const u = stale ? Math.max(unitOf(value * base), base) : unit
  const change = (t: string, next: number) => {
    setText(t)
    setUnit(next)
    if (t !== "") onValue((Number(t) * next) / base)
  }
  const shown = stale ? String((value * base) / u) : text
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="flex gap-2">
        <Input id={id} type="number" required min={Math.ceil((min * base) / u)} max={Math.floor((max * base) / u)} value={shown} onChange={(e) => change(e.target.value, u)} />
        <Choice aria-label={`Satuan ${label}`} options={Object.fromEntries(Object.entries(UNITS).filter(([k]) => Number(k) >= base))} value={String(u)} onValue={(v) => change(shown, Number(v))} />
      </div>
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

/** Radix reserves the empty string, so it travels under another name. */
const NONE = "__none"
export function Choice({
  options,
  value,
  onValue,
  ...props
}: { options: Record<string, string>; value: string; onValue: (v: string) => void } & Omit<ComponentProps<typeof SelectTrigger>, "value">) {
  return (
    <Select value={value || NONE} onValueChange={(v) => onValue(v === NONE ? "" : v)}>
      <SelectTrigger {...props}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {Object.entries(options).map(([k, v]) => (
          <SelectItem key={k} value={k || NONE}>
            {v}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

export function ChoiceField({ label, hint, ...props }: FieldProps & { options: Record<string, string>; value: string; onValue: (v: string) => void }) {
  const id = useId()
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Choice id={id} className="w-full" {...props} />
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

export function SwitchField({ label, hint, checked, onValue }: FieldProps & { checked: boolean; onValue: (v: boolean) => void }) {
  const id = useId()
  return (
    <Field orientation="horizontal">
      <FieldContent>
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        {hint && <FieldDescription>{hint}</FieldDescription>}
      </FieldContent>
      <Switch id={id} checked={checked} onCheckedChange={onValue} />
    </Field>
  )
}

export function Columns({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("grid items-start gap-5 sm:grid-cols-2 lg:grid-cols-3", className)}>{children}</div>
}

/** The save button of a settings card. */
export function SaveButton({ dirty, onSave }: { dirty: boolean; onSave: () => Promise<unknown> }) {
  const [busy, setBusy] = useState(false)
  return (
    <Button disabled={!dirty || busy} onClick={() => (setBusy(true), void onSave().finally(() => setBusy(false)))}>
      {busy && <Spinner data-icon="inline-start" />}
      Simpan
    </Button>
  )
}

export function FormDialog({ title, onClose, onSubmit, children }: { title: string; onClose: () => void; onSubmit: () => Promise<unknown>; children: ReactNode }) {
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent aria-describedby={undefined} className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
        </DialogHeader>
        <form
          className="space-y-5"
          onSubmit={async (e) => {
            e.preventDefault()
            setError("")
            setBusy(true)
            try {
              await onSubmit()
              onClose()
            } catch (x) {
              setError((x as Error).message)
              setBusy(false)
            }
          }}
        >
          <FieldGroup>{children}</FieldGroup>
          {error && (
            <Alert variant="destructive">
              <AlertDescription className="break-words">{error}</AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              Batal
            </Button>
            <Button disabled={busy}>
              {busy && <Spinner data-icon="inline-start" />}
              Simpan
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function Confirm({ title, text, confirm, onConfirm, children }: { title: string; text: string; confirm: string; onConfirm: () => unknown; children: ReactNode }) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>{children}</AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{text}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Batal</AlertDialogCancel>
          <AlertDialogAction onClick={() => void onConfirm()}>{confirm}</AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

export function RowActions({
  name,
  onEdit,
  onDelete,
  onMove,
  first,
  last,
}: {
  name: string
  onEdit?: () => void
  onDelete: () => unknown
  onMove?: (by: -1 | 1) => void
  first?: boolean
  last?: boolean
}) {
  return (
    <div className="flex justify-end gap-1">
      {onMove && (
        <>
          <Button variant="ghost" size="icon-sm" aria-label={`Naikkan ${name}`} disabled={first} onClick={() => onMove(-1)}>
            <ArrowUpIcon />
          </Button>
          <Button variant="ghost" size="icon-sm" aria-label={`Turunkan ${name}`} disabled={last} onClick={() => onMove(1)}>
            <ArrowDownIcon />
          </Button>
        </>
      )}
      {onEdit && (
        <Button variant="ghost" size="icon-sm" aria-label={`Ubah ${name}`} onClick={onEdit}>
          <PencilIcon />
        </Button>
      )}
      <Confirm title={`Hapus ${name}?`} text="Perubahan langsung berlaku. Versi sebelumnya bisa dikembalikan dari halaman Riwayat." confirm="Hapus" onConfirm={onDelete}>
        <Button variant="ghost" size="icon-sm" aria-label={`Hapus ${name}`}>
          <Trash2Icon />
        </Button>
      </Confirm>
    </div>
  )
}
