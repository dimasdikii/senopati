import { useEffect, useId, useRef, useState } from "react"
import { ChevronDownIcon } from "lucide-react"

import { Button } from "@/components/ui/button"
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible"
import { Field, FieldError, FieldLabel } from "@/components/ui/field"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { useStore } from "@/lib/store"

/** An expression editor that is checked by the server while typing. */
export function ExpressionField({ value, onValue }: { value: string; onValue: (v: string) => void }) {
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
      <FieldLabel htmlFor={id}>Ekspresi</FieldLabel>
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
