import { useStore } from "@/lib/store"

/** The licence of the downloaded databases requires this link wherever their results are shown. */
export function GeoCredit() {
  const { info } = useStore()
  if (!info.geoip.month) return null
  return (
    <p className="text-xs text-muted-foreground">
      Data lokasi IP oleh{" "}
      <a href="https://db-ip.com" target="_blank" rel="noopener" className="underline">
        DB-IP
      </a>
    </p>
  )
}
