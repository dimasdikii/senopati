import { CopyIcon } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import type { Site } from "@/lib/api"
import { useStore } from "@/lib/store"

function config(site: Site, listen: string, maxBody: number) {
  const named = site.hosts.filter((h) => h !== "*")
  const cert = named[0]?.replace(/^\*\./, "") ?? "example.com"
  return `map $http_upgrade $connection_upgrade { default upgrade; '' ''; }

upstream senopati {
    server ${listen};
    keepalive 64;
}

server {
    listen 443 ssl${named.length ? "" : " default_server"};
    http2 on;
    server_name ${named.join(" ") || "_"};

    ssl_certificate     /etc/letsencrypt/live/${cert}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${cert}/privkey.pem;

    client_max_body_size ${maxBody}m;

    location / {
        proxy_pass http://senopati;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}
`
}

export function NginxDialog({ site, onClose }: { site: Site; onClose: () => void }) {
  const { info, policy } = useStore()
  const text = config(site, info.listen, policy.managed.max_body_mb)
  return (
    <Dialog open onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Config nginx untuk {site.hosts[0] === "*" ? "semua host" : site.hosts[0]}</DialogTitle>
          <DialogDescription>Sesuaikan lokasi sertifikat, lalu ganti blok server lama untuk host ini.</DialogDescription>
        </DialogHeader>
        <ol className="list-decimal space-y-1 pl-5 text-sm">
          <li>
            Simpan sebagai <code className="font-mono text-xs">/etc/nginx/conf.d/{site.hosts[0].replace(/^\*\.?/, "") || "senopati"}.conf</code>.
          </li>
          <li>
            Periksa dan terapkan: <code className="font-mono text-xs">sudo nginx -t && sudo nginx -s reload</code>.
          </li>
          <li>Buka situsnya. Halaman "Protected by {info.brand}" akan tampil dulu.</li>
        </ol>
        <pre className="max-h-80 overflow-auto rounded-lg border bg-muted p-3 font-mono text-xs">{text}</pre>
        <p className="text-sm text-muted-foreground">Kalau memasang lebih dari satu situs, blok map dan upstream cukup ditulis sekali.</p>
        <Button
          onClick={() =>
            void navigator.clipboard.writeText(text).then(
              () => toast.success("Config disalin."),
              () => toast.error("Browser menolak menyalin. Pilih teksnya lalu salin manual.")
            )
          }
        >
          <CopyIcon data-icon="inline-start" />
          Salin config
        </Button>
      </DialogContent>
    </Dialog>
  )
}
