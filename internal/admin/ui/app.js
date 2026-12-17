const $ = s => document.querySelector(s);
const app = $("#app");

// h builds elements. Values always become text nodes, never markup, because
// most of what is shown here was sent by attackers.
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(9).filter(k => k != null && k !== false));
  return el;
}
const svg = (tag, props, ...kids) => {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(props || {})) k.startsWith("on") ? el.addEventListener(k.slice(2), v) : el.setAttribute(k, v);
  el.append(...kids);
  return el;
};

const nf = new Intl.NumberFormat("id-ID");
const compact = new Intl.NumberFormat("id-ID", { notation: "compact", maximumFractionDigits: 1 });
const big = n => n < 10000 ? nf.format(n) : compact.format(n);
const when = ms => new Date(ms).toLocaleString("id-ID", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });

const ACTIONS = { allow: "Izinkan", block: "Blokir", challenge: "Challenge", log: "Catat saja", skip: "Lewati" };
const SOURCES = { managed: "Managed rules", rule: "Rule kustom", rate_limit: "Rate limit", bots: "Bot", level: "Tingkat keamanan", access: "Akses IP", ban: "Ban otomatis", challenge: "Challenge" };
const PHASES = { managed: "Managed rules", rate_limit: "Rate limit", bots: "Bot dan tingkat keamanan" };
const LEVELS = { off: "Mati", low: "Rendah", medium: "Sedang", high: "Tinggi", under_attack: "Sedang diserang" };
const BY = { ip: "IP", host: "Host", path: "Path", method: "Method", country: "Negara", asn: "ASN", ua: "User agent" };

const tag = a => h("span", { class: "tag " + a }, ACTIONS[a] || a);
let toastTimer;
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "on";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.className = "", 4000);
}

async function api(path, opts = {}) {
  const r = await fetch("/api/" + path, {
    ...opts, headers: { "X-Requested-With": "ui", "Content-Type": "application/json" },
    body: opts.body && JSON.stringify(opts.body),
  });
  const data = r.headers.get("Content-Type")?.includes("json") ? await r.json() : null;
  if (r.status === 401 && path !== "login") { login(); throw new Error("Sesi berakhir, silakan masuk lagi."); }
  if (!r.ok) throw Object.assign(new Error(data?.error || "Server membalas " + r.status), { status: r.status });
  return data;
}

// ---------- policy state ----------
let policy, revision, info;
async function loadPolicy() {
  const d = await api("policy");
  policy = d.policy; revision = d.revision;
  for (const k of ["access", "lists", "rules", "rate_limits"]) policy[k] ??= [];
  for (const k of ["disabled_rules", "allowed_methods"]) policy.managed[k] ??= [];
}
// save applies edit to a copy, so that a rejected change leaves no trace here.
async function save(edit, msg = "Tersimpan dan langsung aktif.") {
  const next = structuredClone(policy);
  edit(next);
  try {
    revision = (await api("policy", { method: "PUT", body: { revision, policy: next } })).revision;
  } catch (e) {
    if (e.status === 409) { await loadPolicy(); render(); throw new Error("Policy baru saja diubah di tempat lain. Data terbaru sudah dimuat, ulangi perubahan Anda."); }
    throw e;
  }
  await loadPolicy();
  toast(msg);
  render();
}
const quick = (edit, msg) => save(edit, msg).catch(e => { toast(e.message); render(); });

// ---------- shell ----------
const PAGES = {
  ringkasan: ["Ringkasan", overviewPage], event: ["Event", eventsPage], rule: ["Rule kustom", rulesPage],
  "rate-limit": ["Rate limit", limitsPage], akses: ["Akses IP", accessPage], managed: ["Managed rules", managedPage],
  bot: ["Bot & challenge", botsPage],
};
let timer, renderID = 0;

function login() {
  clearTimeout(timer);
  renderID++;
  const err = h("p", { class: "err", role: "alert" });
  const input = h("input", { type: "password", autocomplete: "current-password", required: true });
  app.replaceChildren(h("div", { class: "login" }, h("form", {
    onsubmit: async e => {
      e.preventDefault();
      err.textContent = "";
      try { await api("login", { method: "POST", body: { token: input.value } }); start(); }
      catch (x) { err.textContent = x.message === "token salah" ? "Token salah." : x.message; input.select(); }
    },
  }, h("img", { src: "/logo.png", alt: "" }), h("h1", {}, "SENOPATI"), h("p", {}, "Web Application Firewall"),
    h("label", { class: "f" }, h("span", {}, "Token dashboard"), input,
      h("small", {}, "Lihat token dengan perintah ", h("span", { class: "mono" }, "senopati token"), " di server.")),
    err, h("button", { class: "btn primary" }, "Masuk"))));
  input.focus();
}

async function start() {
  try { info = await api("status"); await loadPolicy(); render(); }
  catch (e) { if (!$(".login")) app.replaceChildren(h("p", { class: "empty" }, "Gagal memuat: " + e.message)); }
}

async function render() {
  clearTimeout(timer);
  const id = ++renderID;
  const route = location.hash.slice(1).split("?")[0];
  const key = PAGES[route] ? route : "ringkasan";
  const main = h("main", {});
  const body = await PAGES[key][1](() => id === renderID);
  if (id !== renderID) return;
  if (policy.security_level === "under_attack") main.append(h("div", { class: "alert" },
    h("div", {}, h("strong", {}, "Mode sedang diserang aktif. "), "Semua pengunjung harus lolos challenge dulu."),
    h("button", { class: "btn", onclick: () => quick(p => p.security_level = "low", "Mode serangan dimatikan. Tingkat keamanan kembali ke Rendah.") }, "Matikan")));
  main.append(...body.filter(Boolean));
  const y = scrollY;
  app.replaceChildren(h("div", { class: "shell" }, h("aside", {},
    h("div", { class: "logo" }, h("img", { src: "/logo.png", alt: "" }), h("span", {}, info.brand)),
    h("nav", {}, Object.entries(PAGES).map(([k, [name]]) => h("a", { href: "#" + k, "aria-current": k === key && "page" }, name))),
    h("div", { class: "foot small" }, h("span", { class: "mute" }, "Versi " + info.version),
      h("button", { class: "btn icon", onclick: async () => { await api("logout", { method: "POST" }); login(); } }, "Keluar"))), main));
  if (render.last === key) scrollTo(0, y);
  render.last = key;
}
let sizing, width = innerWidth;
addEventListener("resize", () => {
  clearTimeout(sizing);
  sizing = setTimeout(() => { if (innerWidth !== width && $(".chart") && !$("dialog[open]")) render(); width = innerWidth; }, 200);
});
addEventListener("hashchange", () => info && policy && render());

const head = (title, sub, ...actions) => h("div", { class: "head" }, h("div", {}, h("h1", {}, title), sub && h("p", {}, sub)), h("div", { class: "row" }, actions));
const seg = (opts, cur, pick) => h("div", { class: "seg", role: "group" }, Object.entries(opts).map(([k, v]) =>
  h("button", { type: "button", "aria-pressed": String(k === cur), onclick: () => pick(k) }, v)));

// ---------- overview ----------
const RANGES = { "1h": "1 jam", "24h": "24 jam", "7d": "7 hari", "30d": "30 hari" };
let range = "24h", asTable = false;
const SERIES = [["challenged", "Challenge", "var(--s1)"], ["blocked", "Diblokir", "var(--s2)"]];

async function overviewPage(alive) {
  const o = await api("overview?range=" + range);
  const t = k => o.totals[k] || 0;
  const total = t("allowed") + t("blocked") + t("challenged");
  if (range === "1h") timer = setTimeout(() => alive() && !document.hidden && !$("dialog[open]") ? render() : 0, 15000);
  const under = policy.security_level === "under_attack";
  const top = (title, key, label, param) => h("section", { class: "card" }, h("h2", {}, title), bars(o.top[key], label, param));
  return [
    head("Ringkasan", null, seg(RANGES, range, k => { range = k; render(); }),
      !under && h("button", { class: "btn alarm", onclick: () => confirmBox("Aktifkan mode sedang diserang?", "Semua pengunjung, termasuk API dan aplikasi mobile, harus lolos challenge JavaScript. Hanya bot mesin pencari terverifikasi dan klien yang Anda izinkan yang lewat langsung.", "Aktifkan", () => save(p => p.security_level = "under_attack", "Mode sedang diserang aktif.")) }, "Sedang diserang?")),
    h("div", { class: "tiles" }, [["Total request", total], ["Diteruskan", t("allowed")], ["Diblokir", t("blocked")], ["Dikirimi challenge", t("challenged")], ["Lolos challenge", t("solved")]]
      .map(([k, v]) => h("div", { class: "tile" }, h("span", { class: "mute small" }, k), h("b", {}, big(v))))),
    h("section", { class: "card" }, h("div", { class: "head", style: "margin:0" }, h("h2", {}, "Request yang dihentikan"),
      h("div", { class: "row" }, h("div", { class: "legend" }, SERIES.map(([, n, c]) => h("span", {}, h("i", { style: "background:" + c }), n))),
        h("button", { class: "btn icon small", onclick: () => { asTable = !asTable; render(); } }, asTable ? "Grafik" : "Tabel"))),
      asTable ? seriesTable(o) : chart(o)),
    h("div", { class: "grid2" },
      top("Rule yang paling sering kena", "rules", x => x.label || x.value, x => x.value),
      top("IP teratas", "ips", x => x.value + (x.label ? " · " + x.label : "")),
      top("Path yang diserang", "paths"), info.geo_country ? top("Negara", "countries", x => country(x.value)) : top("User agent", "agents", x => x.value || "(kosong)")),
    o.dropped > 0 && h("p", { class: "mute small", style: "margin-top:16px" }, nf.format(o.dropped) + " event tidak tercatat karena antrean penuh."),
  ];
}
const regions = new Intl.DisplayNames("id", { type: "region" });
const country = c => { try { return regions.of(c); } catch { return c; } };

function bars(list, label = x => x.value, param = x => x.value) {
  if (!list.length) return h("p", { class: "empty" }, "Belum ada event.");
  const max = list[0].count;
  return h("div", { class: "bars" }, list.map(x => h("a", { href: "#event", title: label(x), onclick: () => { filter = { q: param(x), action: "", source: "" }; } },
    h("span", { class: "k" }, label(x)), h("span", { class: "num" }, nf.format(x.count)),
    h("span", { class: "t" }, h("i", { style: `width:${x.count / max * 100}%` })))));
}

const stamp = (b, step) => {
  const d = new Date(b.time * 1000);
  const time = d.toLocaleTimeString("id-ID", { hour: "2-digit", minute: "2-digit" });
  const day = d.toLocaleDateString("id-ID", { day: "numeric", month: "short" });
  return step >= 43200 ? day : range === "1h" ? time : range === "24h" ? time : day + " " + time;
};

function seriesTable(o) {
  const rows = o.series.filter(b => SERIES.some(([k]) => b.counts[k])).reverse();
  if (!rows.length) return h("p", { class: "empty" }, "Belum ada request yang dihentikan.");
  return h("div", { class: "scroll", style: "max-height:260px;overflow-y:auto" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Waktu"), SERIES.map(([, n]) => h("th", { class: "num" }, n)))),
    h("tbody", {}, rows.map(b => h("tr", {}, h("td", {}, stamp(b, o.step)), SERIES.map(([k]) => h("td", { class: "num" }, nf.format(b.counts[k] || 0))))))));
}

function chart(o) {
  // Drawn at its real width, so that text keeps its size on a phone.
  const W = Math.max(innerWidth > 820 ? Math.min(innerWidth - 224, 1240) - 106 : innerWidth - 74, 240), H = 220, L = 44, B = 24, T = 8, n = o.series.length;
  const sum = b => SERIES.reduce((a, [k]) => a + (b.counts[k] || 0), 0);
  const peak = Math.max(...o.series.map(sum));
  const raw = Math.max(peak, 4) / 4, mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map(x => x * mag).find(x => x >= raw && Number.isInteger(x)) || Math.ceil(raw);
  const max = step * 4, y = v => T + (H - T - B) * (1 - v / max);
  const slot = (W - L) / n, bw = Math.max(Math.min(24, slot - 2), 1.5);
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Jumlah request yang diblokir dan dikirimi challenge per waktu" });
  for (let i = 0; i <= 4; i++) {
    g.append(svg("line", { x1: L, x2: W, y1: y(i * step), y2: y(i * step), stroke: i ? "var(--line)" : "var(--axis)" }));
    const t = svg("text", { x: L - 8, y: y(i * step) + 4, "text-anchor": "end" });
    t.textContent = max >= 10000 ? compact.format(i * step) : nf.format(i * step);
    g.append(t);
  }
  const tip = h("div", { class: "tip", hidden: true });
  const box = h("div", { class: "chart" }, g, tip);
  o.series.forEach((b, i) => {
    const x = L + i * slot + (slot - bw) / 2;
    let base = 0;
    const parts = SERIES.filter(([k]) => b.counts[k]);
    parts.forEach(([k, , c], j) => {
      const v = b.counts[k], last = j === parts.length - 1;
      const y1 = y(base) - (j ? 2 : 0), y0 = Math.min(y(base + v), y1 - 1), r = last ? Math.min(4, bw / 2, y1 - y0) : 0;
      g.append(svg("path", { fill: c, d: `M${x} ${y1}V${y0 + r}Q${x} ${y0} ${x + r} ${y0}H${x + bw - r}Q${x + bw} ${y0} ${x + bw} ${y0 + r}V${y1}Z` }));
      base += v;
    });
    if (i % Math.ceil(n / Math.max(Math.floor(W / 130), 2)) === 0) {
      const t = svg("text", { x: x + bw / 2, y: H - 6, "text-anchor": i ? "middle" : "start" });
      t.textContent = stamp(b, o.step);
      g.append(t);
    }
    const show = () => {
      tip.replaceChildren(h("strong", {}, stamp(b, o.step)), ...[...SERIES].reverse().map(([k, name, c]) =>
        h("div", {}, h("span", { class: "legend" }, h("span", {}, h("i", { style: "background:" + c }), name)), h("span", { class: "num" }, nf.format(b.counts[k] || 0)))),
        h("div", { class: "mute" }, h("span", {}, "Diteruskan"), h("span", { class: "num" }, nf.format(b.counts.allowed || 0))));
      tip.hidden = false;
      const px = (L + (i + .5) * slot) / W * box.clientWidth;
      tip.style.left = Math.min(Math.max(px - tip.offsetWidth / 2, 0), box.clientWidth - tip.offsetWidth) + "px";
      tip.style.top = "-20px";
    };
    g.append(svg("rect", { class: "hit", x: L + i * slot, y: T, width: slot, height: H - T - B, onpointerenter: show, onpointerleave: () => tip.hidden = true }));
  });
  if (!peak) box.append(h("p", { class: "mute", style: "position:absolute;inset:40% 0 auto;text-align:center" }, "Belum ada request yang dihentikan."));
  return box;
}

// ---------- events ----------
let filter = { q: "", action: "", source: "" };
async function eventsPage() {
  const fetchPage = before => api("events?" + new URLSearchParams({ ...filter, before: before || 0 }));
  const body = h("tbody", {});
  const more = h("button", { class: "btn" }, "Muat lebih banyak");
  const none = h("p", { class: "empty" }, "Tidak ada event yang cocok.");
  let last = 0;
  const add = list => {
    for (const e of list) {
      body.append(h("tr", { class: "click", tabIndex: 0, onclick: () => eventBox(e), onkeydown: k => k.key === "Enter" && eventBox(e) },
        h("td", { class: "nowrap small" }, when(e.time)), h("td", {}, tag(e.action)),
        h("td", { class: "nowrap" }, e.ip, e.country && h("span", { class: "mute" }, " " + e.country)),
        h("td", { class: "path mono" }, e.method + " " + e.path), h("td", {}, e.rule_name || e.rule_id, h("div", { class: "mute small" }, SOURCES[e.source] || e.source))));
      last = e.id;
    }
    more.hidden = list.length < 50;
    none.hidden = body.children.length > 0;
  };
  const reload = async () => { const l = await fetchPage(); body.replaceChildren(); add(l); };
  more.onclick = async () => add(await fetchPage(last));
  add(await fetchPage());
  const q = h("input", { type: "search", placeholder: "IP, ID request, path, host, negara, ID rule", "aria-label": "Cari", value: filter.q });
  let wait;
  q.oninput = () => { clearTimeout(wait); wait = setTimeout(() => { filter.q = q.value; reload(); }, 250); };
  const pick = (key, label, opts) => h("select", { "aria-label": label, onchange: e => { filter[key] = e.target.value; reload(); } },
    h("option", { value: "" }, label), Object.entries(opts).map(([k, v]) => h("option", { value: k, selected: filter[key] === k }, v)));
  return [head("Event", "Setiap request yang diblokir, dikirimi challenge, atau dicatat. Klik baris untuk detail.", h("button", { class: "btn", onclick: reload }, "Muat ulang")),
    h("section", { class: "card" }, h("div", { class: "filters" }, q,
      pick("action", "Semua aksi", { block: ACTIONS.block, challenge: ACTIONS.challenge, log: ACTIONS.log }), pick("source", "Semua sumber", SOURCES)),
      h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Waktu", "Aksi", "IP", "Request", "Alasan"].map(x => h("th", {}, x)))), body)), none,
      h("div", { class: "row", style: "justify-content:center" }, more))];
}

function eventBox(e) {
  const kv = { "ID request": e.ray, Waktu: when(e.time), Aksi: tag(e.action), Sumber: SOURCES[e.source] || e.source, Alasan: [e.rule_name, e.rule_id && ` (${e.rule_id})`],
    IP: e.ip, Negara: e.country && country(e.country), ASN: e.asn && "AS" + e.asn, Host: e.host, Request: e.method + " " + e.path, Query: e.query, "User agent": e.ua || "(kosong)", "Skor bot": e.bot_score || null, "Skor anomali": e.detail?.score || null };
  const isManaged = e.source === "managed";
  const ids = isManaged ? (e.detail?.matches || []).map(m => m.id).filter(Boolean) : [];
  const d = dialog("Detail event", h("dl", {}, Object.entries(kv).filter(([, v]) => v).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
    e.detail?.matches && [h("h2", {}, "Rule yang cocok"), h("div", { class: "scroll", style: "margin-bottom:16px" }, h("table", {}, h("tbody", {}, e.detail.matches.map(m => h("tr", {}, h("td", { class: "mono" }, m.id), h("td", {}, m.message, m.data && h("div", { class: "expr" }, m.data)), h("td", { class: "num" },
      m.id > 0 && !policy.managed.disabled_rules.includes(m.id) && h("button", { class: "btn icon small", onclick: () => { d.close(); quick(p => p.managed.disabled_rules.push(m.id), `Rule ${m.id} dimatikan.`); } }, "Matikan rule")))))))],
    h("div", { class: "end" },
      h("button", { class: "btn", onclick: () => { d.close(); accessForm({ value: e.ip, action: "allow", note: "Dari event " + e.ray }); } }, "Izinkan IP"),
      h("button", { class: "btn danger", onclick: () => { d.close(); accessForm({ value: e.ip, action: "block", note: "Dari event " + e.ray }); } }, "Blokir IP"),
      h("button", { class: "btn primary", onclick: () => d.close() }, "Tutup")));
}

// ---------- dialogs and forms ----------
function dialog(title, ...kids) {
  const d = h("dialog", { onclose: () => d.remove() }, h("h1", {}, title), kids);
  document.body.append(d);
  d.showModal();
  return d;
}
function confirmBox(title, text, yes, act) {
  const err = h("p", { class: "err" });
  const d = dialog(title, h("p", { class: "mute" }, text), err, h("div", { class: "end" }, h("button", { class: "btn", onclick: () => d.close() }, "Batal"),
    h("button", { class: "btn primary", onclick: async () => { try { await act(); d.close(); } catch (e) { err.textContent = e.message; } } }, yes)));
}
function formBox(title, fields, submit) {
  const err = h("p", { class: "err", role: "alert" });
  const d = dialog(title, h("form", { onsubmit: async e => { e.preventDefault(); err.textContent = ""; try { await submit(); d.close(); } catch (x) { err.textContent = x.message; } } },
    fields, err, h("div", { class: "end" }, h("button", { type: "button", class: "btn", onclick: () => d.close() }, "Batal"), h("button", { class: "btn primary" }, "Simpan"))));
}
const field = (label, input, hint) => h("label", { class: "f" }, h("span", {}, label), input, hint && h("small", {}, hint));
const text = (v, p = {}) => h("input", { type: "text", value: String(v ?? ""), ...p });
const number = (v, min, max) => h("input", { type: "number", value: String(v), min: String(min), max: String(max), required: true });
const select = (opts, cur, p = {}) => h("select", p, Object.entries(opts).map(([k, v]) => h("option", { value: k, selected: k === cur }, v)));
const only = (o, ...k) => Object.fromEntries(k.map(x => [x, o[x]]));
const check = (label, v, hint) => { const i = h("input", { type: "checkbox", checked: !!v }); return [i, h("label", { class: "check" }, i, h("span", {}, label, hint && h("span", { class: "hint" }, hint)))]; };
const slug = (name, taken) => {
  const base = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 50) || "rule";
  let id = base;
  for (let i = 2; taken.includes(id); i++) id = base + "-" + i;
  return id;
};
const newID = (name, p) => slug(name, [...p.rules, ...p.rate_limits].map(r => r.id));

function exprInput(value) {
  const ta = h("textarea", { rows: "4", spellcheck: "false", required: true });
  ta.value = value || "";
  const err = h("span", { class: "err small" });
  let wait;
  ta.oninput = () => { clearTimeout(wait); wait = setTimeout(async () => {
    try { if (ta.value.trim()) await api("expression", { method: "POST", body: { expression: ta.value } }); err.textContent = ""; } catch (e) { err.textContent = e.message; }
  }, 300); };
  const put = s => { ta.setRangeText(s, ta.selectionStart, ta.selectionEnd, "end"); ta.focus(); ta.oninput(); };
  return [ta, [field("Ekspresi", ta), err, h("details", {}, h("summary", {}, "Field, operator, dan contoh"),
    h("p", { class: "small mute", style: "margin-bottom:8px" }, "Sintaksnya mengikuti custom rules Cloudflare. Operator: eq, ne, lt, le, gt, ge, contains, matches, wildcard, in {…}, and, or, not. Fungsi: lower, upper, len, starts_with, ends_with, url_decode, any."),
    h("div", { class: "row", style: "margin-bottom:12px" }, info.fields.map(f => h("button", { type: "button", class: "btn icon mono", onclick: () => put(f) }, f))),
    ['http.request.uri.path contains "/admin" and not ip.src in {203.0.113.0/24}', 'ip.src.country in {"RU" "CN"} and http.request.method eq "POST"', 'bot.score lt 30 and starts_with(http.request.uri.path, "/api/")', 'not http.referer contains "situsanda.com" and http.request.uri.path matches "\\.(jpg|png|webp)$"']
      .map(x => h("p", { class: "expr", style: "margin-bottom:6px" }, x)))]];
}

function rowTools(listKey, i, name, edit) {
  const move = d => quick(p => { const a = p[listKey]; [a[i], a[i + d]] = [a[i + d], a[i]]; }, "Urutan diubah.");
  return h("div", { class: "row nowrap", style: "justify-content:flex-end;flex-wrap:nowrap" },
    h("button", { class: "btn icon", "aria-label": "Naikkan " + name, disabled: i === 0, onclick: () => move(-1) }, "↑"),
    h("button", { class: "btn icon", "aria-label": "Turunkan " + name, disabled: i === policy[listKey].length - 1, onclick: () => move(1) }, "↓"),
    h("button", { class: "btn icon", onclick: edit }, "Ubah"),
    h("button", { class: "btn icon danger", onclick: () => confirmBox("Hapus rule?", `"${name}" akan dihapus permanen.`, "Hapus", () => save(p => p[listKey].splice(i, 1), "Rule dihapus.")) }, "Hapus"));
}
const toggle = (listKey, i, r) => h("input", { type: "checkbox", checked: r.enabled, "aria-label": "Aktifkan " + r.name, onchange: e => quick(p => p[listKey][i].enabled = e.target.checked, e.target.checked ? "Rule aktif." : "Rule dimatikan.") });

// ---------- custom rules ----------
function rulesPage() {
  return [head("Rule kustom", "Dijalankan berurutan dari atas, sebelum rate limit, bot, dan managed rules. Blokir, Challenge, dan Izinkan menghentikan evaluasi.", h("button", { class: "btn primary", onclick: () => ruleForm() }, "Buat rule")),
    h("section", { class: "card" }, policy.rules.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Aktif", "Rule", "Aksi", ""].map(x => h("th", {}, x)))), h("tbody", {}, policy.rules.map((r, i) =>
      h("tr", { class: r.enabled ? "" : "off" }, h("td", {}, toggle("rules", i, r)), h("td", {}, r.name, h("div", { class: "expr" }, r.expression)),
        h("td", {}, tag(r.action), r.action === "skip" && h("div", { class: "small mute" }, r.skip.map(s => PHASES[s]).join(", "))), h("td", {}, rowTools("rules", i, r.name, () => ruleForm(i)))))))) : h("p", { class: "empty" }, "Belum ada rule."))];
}
function ruleForm(i) {
  const r = policy.rules[i] || { name: "", enabled: true, expression: "", action: "block", skip: ["managed"] };
  const name = text(r.name, { required: true, maxLength: 200 });
  const [ex, exUI] = exprInput(r.expression);
  const act = select(only(ACTIONS, "block", "challenge", "log", "skip", "allow"), r.action);
  const skips = Object.entries(PHASES).map(([k, v]) => [k, ...check(v, (r.skip || []).includes(k))]);
  const skipUI = h("div", {}, skips.map(s => s[2]));
  (act.onchange = () => skipUI.hidden = act.value !== "skip")();
  formBox(i == null ? "Buat rule" : "Ubah rule", [field("Nama", name), exUI, field("Aksi", act), skipUI], () => save(p => {
    const n = { id: r.id || newID(name.value, p), name: name.value.trim(), enabled: r.enabled, expression: ex.value.trim(), action: act.value, skip: act.value === "skip" ? skips.filter(s => s[1].checked).map(s => s[0]) : [] };
    i == null ? p.rules.push(n) : p.rules[i] = n;
  }));
}

// ---------- rate limits ----------
const dur = s => s % 3600 === 0 && s ? s / 3600 + " jam" : s % 60 === 0 && s ? s / 60 + " menit" : s + " detik";
const byLabel = b => BY[b] || b.replace(/^header:/, "header ").replace(/^cookie:/, "cookie ");
function limitsPage() {
  return [head("Rate limit", "Membatasi jumlah request per klien. Alamat IPv6 dihitung per blok /64.", h("button", { class: "btn primary", onclick: () => limitForm() }, "Buat rate limit")),
    h("section", { class: "card" }, policy.rate_limits.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Aktif", "Rule", "Batas", "Aksi", ""].map(x => h("th", {}, x)))), h("tbody", {}, policy.rate_limits.map((r, i) =>
      h("tr", { class: r.enabled ? "" : "off" }, h("td", {}, toggle("rate_limits", i, r)), h("td", {}, r.name, h("div", { class: "expr" }, r.expression)),
        h("td", {}, `${nf.format(r.requests)} per ${dur(r.period)}`, h("div", { class: "small mute" }, "per " + r.by.map(byLabel).join(" + "), r.count_status?.length ? `, hanya respons ${r.count_status.join(", ")}` : "")),
        h("td", {}, tag(r.action), r.duration > 0 && h("div", { class: "small mute nowrap" }, "selama " + dur(r.duration))), h("td", {}, rowTools("rate_limits", i, r.name, () => limitForm(i)))))))) : h("p", { class: "empty" }, "Belum ada rate limit."))];
}
function limitForm(i) {
  const r = policy.rate_limits[i] || { name: "", enabled: true, expression: "", by: ["ip"], requests: 100, period: 60, action: "block", duration: 60, count_status: [] };
  const name = text(r.name, { required: true, maxLength: 200 });
  const [ex, exUI] = exprInput(r.expression);
  const by = text(r.by.join(", "), { required: true }), req = number(r.requests, 1, 1e7), per = number(r.period, 1, 86400), d = number(r.duration, 0, 604800);
  const act = select(only(ACTIONS, "block", "challenge", "log"), r.action), codes = text((r.count_status || []).join(", "));
  const split = v => v.split(/[,\s]+/).filter(Boolean);
  formBox(i == null ? "Buat rate limit" : "Ubah rate limit", [field("Nama", name), exUI,
    h("div", { class: "fields" }, field("Jumlah request", req), field("Dalam (detik)", per), field("Aksi", act), field("Lama hukuman (detik)", d, "0 berarti hanya menahan kelebihannya.")),
    field("Dihitung per", by, "Pisahkan dengan koma: ip, host, path, method, country, asn, ua, header:Nama, cookie:nama."),
    field("Hanya hitung kode respons (opsional)", codes, "Contoh: 401, 403 untuk menghitung login yang gagal saja.")], () => save(p => {
    const n = { id: r.id || newID(name.value, p), name: name.value.trim(), enabled: r.enabled, expression: ex.value.trim(), by: split(by.value), requests: +req.value, period: +per.value, action: act.value, duration: +d.value, count_status: split(codes.value).map(Number) };
    i == null ? p.rate_limits.push(n) : p.rate_limits[i] = n;
  }));
}

// ---------- access, lists, bans ----------
async function accessPage() {
  const bans = await api("bans");
  info = await api("status");
  const ab = policy.auto_ban;
  const [on, onUI] = check("Ban IP yang berulang kali diblokir", ab.enabled, "IP yang di-ban ditolak langsung tanpa pemeriksaan lain.");
  const n = number(ab.blocks, 1, 1e5), per = number(ab.period, 1, 86400), d = number(ab.duration, 1, 2592000);
  return [head("Akses IP", "Berlaku sebelum semua pemeriksaan lain. Izinkan berarti lewat tanpa diperiksa sama sekali.", h("button", { class: "btn primary", onclick: () => accessForm() }, "Tambah")),
    h("section", { class: "card" }, policy.access.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["IP, CIDR, ASN, atau negara", "Aksi", "Catatan", ""].map(x => h("th", {}, x)))), h("tbody", {}, policy.access.map((a, i) => h("tr", {}, h("td", { class: "mono" }, a.value), h("td", {}, tag(a.action)), h("td", { class: "mute" }, a.note),
      h("td", { class: "num" }, h("button", { class: "btn icon danger", onclick: () => confirmBox("Hapus aturan akses?", `Aturan untuk ${a.value} akan dihapus.`, "Hapus", () => save(p => p.access.splice(i, 1), "Aturan akses dihapus.")) }, "Hapus"))))))) : h("p", { class: "empty" }, "Belum ada aturan. Tambahkan IP kantor Anda agar tidak pernah terblokir."),
      !info.geo_country && h("p", { class: "small mute" }, "Aturan negara belum berfungsi karena database GeoIP negara belum diisi di config.yaml.")),
    h("section", { class: "card" }, h("div", { class: "head", style: "margin-bottom:8px" }, h("div", {}, h("h2", {}, "List IP"), h("p", {}, "Dipakai di ekspresi rule sebagai ", h("span", { class: "mono" }, "ip.src in $nama"), ". Isinya bisa diketik atau diambil berkala dari URL.")), h("button", { class: "btn", onclick: () => listForm() }, "Buat list")),
      policy.lists.length ? h("div", { class: "scroll" }, h("table", {}, h("tbody", {}, policy.lists.map((l, i) => { const s = info.lists.find(x => x.name === l.name) || {}; return h("tr", {}, h("td", { class: "mono" }, "$" + l.name), h("td", {}, nf.format(s.entries || 0) + " entri", s.error && h("div", { class: "err small" }, "Gagal diperbarui: " + s.error)), h("td", { class: "path mute small" }, l.url),
        h("td", {}, h("div", { class: "row", style: "justify-content:flex-end" }, h("button", { class: "btn icon", onclick: () => listForm(i) }, "Ubah"), h("button", { class: "btn icon danger", onclick: () => confirmBox("Hapus list?", `List $${l.name} akan dihapus.`, "Hapus", () => save(p => p.lists.splice(i, 1), "List dihapus.")) }, "Hapus")))); })))) : h("p", { class: "empty" }, "Belum ada list.")),
    h("div", { class: "grid2" }, h("section", { class: "card" }, h("h2", {}, "Ban otomatis"), h("p", {}, "Mulai dengan ini mati sampai Anda yakin tidak ada salah blokir."), onUI,
      h("div", { class: "fields" }, field("Jumlah blokir", n), field("Dalam (detik)", per), field("Lama ban (detik)", d)),
      h("button", { class: "btn primary", onclick: () => quick(p => p.auto_ban = { enabled: on.checked, blocks: +n.value, period: +per.value, duration: +d.value }) }, "Simpan")),
      h("section", { class: "card" }, h("h2", {}, "IP yang sedang di-ban"), bans.length ? h("div", { class: "scroll" }, h("table", {}, h("tbody", {}, bans.map(b => h("tr", {}, h("td", { class: "mono" }, b.ip, h("div", { class: "small mute" }, b.reason)), h("td", { class: "small" }, "sampai " + when(b.until * 1000)),
        h("td", { class: "num" }, h("button", { class: "btn icon", onclick: async () => { await api("bans/" + encodeURIComponent(b.ip), { method: "DELETE" }); toast("Ban dicabut."); render(); } }, "Cabut"))))))) : h("p", { class: "empty" }, "Tidak ada.")))];
}
function accessForm(a = { value: "", action: "block", note: "" }) {
  const v = text(a.value, { required: true }), act = select(only(ACTIONS, "block", "challenge", "allow", "log"), a.action), note = text(a.note, { maxLength: 200 });
  formBox("Tambah aturan akses", [field("IP, CIDR, ASN, atau negara", v, "Contoh: 203.0.113.7, 203.0.113.0/24, AS7713, ID"), field("Aksi", act), field("Catatan (opsional)", note)], () => save(p => {
    p.access = p.access.filter(x => x.value !== v.value.trim().toUpperCase());
    p.access.push({ value: v.value.trim(), action: act.value, note: note.value.trim() });
  }));
}
function listForm(i) {
  const l = policy.lists[i] || { name: "", items: [], url: "", refresh_hours: 24 };
  const name = text(l.name, { required: true, pattern: "[a-z0-9_]{1,50}", disabled: i != null }), items = h("textarea", { rows: "6" }), url = text(l.url, { type: "url" }), hrs = number(l.refresh_hours || 24, 1, 720);
  items.value = (l.items || []).join("\n");
  formBox(i == null ? "Buat list" : "Ubah list", [field("Nama", name, "Huruf kecil, angka, dan garis bawah."), field("IP atau CIDR", items, "Satu per baris."), field("URL (opsional)", url, "File teks berisi satu IP atau CIDR per baris, misalnya Spamhaus DROP."), field("Perbarui tiap (jam)", hrs)], () => save(p => {
    const n = { name: name.value.trim(), items: items.value.split(/\s+/).filter(Boolean), url: url.value.trim(), refresh_hours: +hrs.value };
    i == null ? p.lists.push(n) : p.lists[i] = n;
  }));
}

// ---------- managed rules ----------
function managedPage() {
  const m = policy.managed;
  const par = select({ 1: "1 · Standar", 2: "2 · Ketat", 3: "3 · Sangat ketat", 4: "4 · Paranoid" }, String(m.paranoia));
  const th = number(m.threshold, 1, 1000), mb = number(m.max_body_mb, 1, 1024), meth = text(m.allowed_methods.join(" ")), dis = text(m.disabled_rules.join(", "));
  const [resp, respUI] = check("Periksa respons juga", m.inspect_response, "Mencegah pesan error database dan kode sumber bocor. Kompresi dari aplikasi ke WAF dimatikan; kompresi nginx ke pengunjung tetap bisa dipakai.");
  return [head("Managed rules", "OWASP Core Rule Set: SQL injection, XSS, LFI, RCE, scanner, dan lainnya."),
    h("section", { class: "card" }, h("h2", {}, "Mode"), h("p", {}, "Untuk situs yang baru dipasangi WAF, pakai Catat saja dulu beberapa hari, matikan rule yang salah blokir, lalu pindah ke Blokir."),
      seg({ block: "Blokir", log: "Catat saja", off: "Mati" }, m.mode, k => quick(p => p.managed.mode = k))),
    h("section", { class: "card" }, h("h2", { style: "margin-bottom:16px" }, "Pengaturan"), h("div", { class: "fields" },
      field("Tingkat paranoia", par, "Makin tinggi makin banyak serangan tertangkap, tapi salah blokir juga naik."), field("Ambang skor anomali", th, "Diblokir jika skor mencapai angka ini. 5 berarti satu temuan kritis cukup."), field("Batas body (MB)", mb, "Lebih besar dari ini ditolak. Samakan dengan client_max_body_size nginx.")),
      field("Method yang diizinkan", meth), field("Rule yang dimatikan", dis, "ID rule dipisah koma. Bisa juga dimatikan langsung dari detail event."), respUI,
      h("button", { class: "btn primary", onclick: () => quick(p => Object.assign(p.managed, { paranoia: +par.value, threshold: +th.value, max_body_mb: +mb.value, inspect_response: resp.checked, allowed_methods: meth.value.toUpperCase().split(/[\s,]+/).filter(Boolean), disabled_rules: [...new Set(dis.value.split(/[\s,]+/).filter(Boolean).map(Number))] })) }, "Simpan"))];
}

// ---------- bots ----------
function botsPage() {
  const b = policy.bots, c = policy.challenge;
  const acts = only(ACTIONS, "allow", "challenge", "block", "log");
  const bot = (key, label, hint) => field(label, select(acts, b[key], { onchange: e => quick(p => p.bots[key] = e.target.value) }), hint);
  const dif = number(c.difficulty, 8, 24), ua = number(c.under_attack_difficulty, 8, 24), pass = number(c.pass_minutes, 1, 43200);
  const [bind, bindUI] = check("Ikat izin lewat ke alamat IP", c.bind_ip, "Izin yang dicuri tidak bisa dipakai dari IP lain. Pengunjung yang berganti jaringan akan diperiksa ulang.");
  const desc = { off: "Tidak ada challenge berdasarkan skor bot.", low: "Challenge untuk skor di bawah 10: tanpa user agent, scanner, browser palsu.", medium: "Challenge untuk skor di bawah 30: ditambah curl, skrip, dan crawler tak dikenal.", high: "Challenge untuk skor di bawah 60: ditambah aplikasi non-browser dan browser yang janggal.", under_attack: "Challenge untuk semua pengunjung kecuali bot mesin pencari terverifikasi." };
  return [head("Bot & challenge", "Setiap request diberi skor 1 (pasti bot) sampai 99 (kemungkinan besar manusia)."),
    h("section", { class: "card" }, h("h2", {}, "Tingkat keamanan"), h("p", {}, desc[policy.security_level]), seg(LEVELS, policy.security_level, k => quick(p => p.security_level = k)),
      h("p", { class: "hint", style: "margin-top:12px" }, "Webhook dan API yang dipanggil server lain bisa kena challenge di tingkat Sedang ke atas. Buat rule kustom dengan aksi Lewati untuk path tersebut.")),
    h("section", { class: "card" }, h("h2", { style: "margin-bottom:16px" }, "Jenis bot"), h("div", { class: "fields" },
      bot("verified", "Mesin pencari terverifikasi", "Google, Bing, Apple, Yandex, dan lainnya, dicek lewat reverse DNS."), bot("impersonator", "Peniru mesin pencari", "Mengaku Googlebot dan sejenisnya, tapi alamatnya tidak cocok."), bot("ai", "Crawler AI", "GPTBot, ClaudeBot, CCBot, Bytespider, dan lainnya."))),
    h("section", { class: "card" }, h("h2", {}, "Challenge"), h("p", {}, "Browser mengerjakan hitungan singkat di latar belakang. Setiap kenaikan 1 tingkat kesulitan menggandakan waktunya."), h("div", { class: "fields" },
      field("Kesulitan normal", dif), field("Kesulitan saat diserang", ua), field("Izin berlaku (menit)", pass)), bindUI,
      h("button", { class: "btn primary", onclick: () => quick(p => p.challenge = { difficulty: +dif.value, under_attack_difficulty: +ua.value, pass_minutes: +pass.value, bind_ip: bind.checked }) }, "Simpan"))];
}

start();
