import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react"
import { toast } from "sonner"

import { api, ApiError, normalize, type Info, type Me, type Policy } from "@/lib/api"

interface Store {
  policy: Policy
  info: Info
  me: Me
  admin: boolean
  refreshMe: () => Promise<void>
  refreshInfo: () => Promise<void>
  /** Applies a change to a copy of the policy and activates it. Throws with a readable message. */
  save: (edit: (p: Policy) => void, message?: string) => Promise<void>
  /** Like save, but reports a failure as a toast. */
  quick: (edit: (p: Policy) => void, message?: string) => Promise<void>
}

const Context = createContext<Store | null>(null)

export function useStore() {
  const s = useContext(Context)
  if (!s) throw new Error("useStore outside StoreProvider")
  return s
}

interface Versioned {
  revision: string
  policy: Policy
}

export function StoreProvider({ children, fallback }: { children: ReactNode; fallback: ReactNode }) {
  const [doc, setDoc] = useState<Versioned>()
  const [info, setInfo] = useState<Info>()
  const [me, setMe] = useState<Me>()
  const [error, setError] = useState("")

  const load = useCallback(async () => {
    const d = await api<Versioned>("policy")
    setDoc({ revision: d.revision, policy: normalize(d.policy) })
  }, [])
  const refreshInfo = useCallback(async () => setInfo(await api<Info>("status")), [])
  const refreshMe = useCallback(async () => setMe(await api<Me>("me")), [])

  useEffect(() => {
    Promise.all([load(), refreshInfo(), refreshMe()]).catch((e: Error) => setError(e.message))
  }, [load, refreshInfo, refreshMe])

  if (error) return <p className="p-10 text-center text-muted-foreground">Gagal memuat: {error}</p>
  if (!doc || !info || !me) return fallback

  const save: Store["save"] = async (edit, message = "Tersimpan dan langsung aktif.") => {
    const next = structuredClone(doc.policy)
    edit(next)
    try {
      const d = await api<Versioned>("policy", "PUT", { revision: doc.revision, policy: next })
      setDoc({ revision: d.revision, policy: normalize(d.policy) })
      toast.success(message)
      void refreshInfo()
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        await load()
        throw new Error("Pengaturan baru saja diubah di tempat lain. Data terbaru sudah dimuat, ulangi perubahan Anda.")
      }
      throw e
    }
  }
  const quick: Store["quick"] = (edit, message) => save(edit, message).catch((e: Error) => void toast.error(e.message))

  return <Context value={{ policy: doc.policy, info, me, admin: me.role === "admin", refreshMe, refreshInfo, save, quick }}>{children}</Context>
}

/** A local copy of part of the policy, reset whenever the saved value changes. */
export function useDraft<T>(saved: T) {
  const key = JSON.stringify(saved)
  const [state, setState] = useState({ key, value: saved })
  const current = state.key === key ? state.value : saved
  const set = (patch: Partial<T>) => setState({ key, value: { ...current, ...patch } })
  return [current, set, JSON.stringify(current) !== key] as const
}
