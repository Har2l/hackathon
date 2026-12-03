// Live dashboard. SECURITY: every value here is attacker-controlled (usernames,
// payloads, user agents). Render ONLY with textContent / createElement, never
// innerHTML, or an attacker's XSS payload would run inside your SOC.

const TYPES = {
  brute_force:      { label: "Brute force",      color: "var(--s1)" },
  sqli:             { label: "SQL injection",    color: "var(--s2)" },
  path_traversal:   { label: "Path traversal",   color: "var(--s3)" },
  idor:             { label: "IDOR",             color: "var(--s4)" },
  cookie_tampering: { label: "Cookie tampering", color: "var(--s5)" },
};
const OTHER = {
  login_failed:  { label: "Login failed",  color: "var(--neutral)" },
  login_success: { label: "Login success", color: "var(--good)" },
  decoy_action:  { label: "In decoy",      critical: true },
};
const POLL_MS = 2000;

let latestSeen = null;      // highest event id already shown
let selectedIp = null;

// ---------------------------------------------------------------- helpers
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") node.style.cssText = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

const SVG_NS = "http://www.w3.org/2000/svg";
function svgEl(tag, props = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(props)) node.setAttribute(k, v);
  for (const c of children) if (c != null) node.append(c);
  return node;
}
// Equirectangular projection onto the 360x180 viewBox.
const project = (lon, lat) => [lon + 180, 90 - lat];

const masked = () => document.getElementById("mask").checked;
function pw(p) {
  if (p == null) return "";
  if (!masked()) return p;
  return p.length <= 1 ? "•" : p[0] + "•".repeat(Math.min(p.length - 1, 7));
}

// Classify a User-Agent into a short "what did they log in with" label.
// Order matters: automation / scanner tools are checked before real browsers,
// because what matters most in a honeypot is spotting non-browser clients.
const CLIENTS = [
  [/sqlmap/i, "sqlmap"], [/nikto/i, "Nikto"], [/nmap/i, "Nmap"],
  [/hydra/i, "Hydra"], [/(gobuster|dirbuster|\bdirb\b|feroxbuster)/i, "Dir scanner"],
  [/(nuclei|httpx|zgrab|masscan)/i, "Scanner"],
  [/(curl)/i, "curl"], [/wget/i, "wget"],
  [/(python-requests|python-urllib|aiohttp|httpx\/|\bpython\b)/i, "Python"],
  [/Go-http-client/i, "Go client"], [/(axios|node-fetch|undici)/i, "Node.js"],
  [/(powershell|windowspowershell)/i, "PowerShell"], [/postmanruntime/i, "Postman"],
  [/(bot|spider|crawler|slurp)/i, "Bot/crawler"],
  [/Edg(A|iOS)?\//i, "Edge"], [/(OPR|Opera)\//i, "Opera"],
  [/Firefox\//i, "Firefox"], [/Chrome\//i, "Chrome"],
  [/Version\/.+Safari/i, "Safari"],
];
function osOf(ua) {
  if (/Windows/i.test(ua)) return "Windows";
  if (/(iPhone|iPad|iOS)/i.test(ua)) return "iOS";
  if (/Android/i.test(ua)) return "Android";
  if (/Mac OS X|Macintosh/i.test(ua)) return "macOS";
  if (/Linux/i.test(ua)) return "Linux";
  return "";
}
function client(ua) {
  if (!ua) return "Unknown";
  for (const [rx, name] of CLIENTS) if (rx.test(ua)) {
    const os = osOf(ua);
    return os && !/curl|wget|python|go client|node|scanner|sqlmap|nikto|nmap|hydra|postman|powershell|dir scanner/i.test(name)
      ? `${name} · ${os}` : name;
  }
  return "Other";
}

function time(ts) {
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleTimeString([], { hour12: false });
}
function dateTime(ts) {
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleString([], { hour12: false });
}

function badge(type) {
  const meta = TYPES[type] || OTHER[type] || { label: type, color: "var(--neutral)" };
  const mark = meta.critical
    ? el("span", { class: "crit-icon", text: "!" })
    : el("span", { class: "dot", style: `background:${meta.color}` });
  return el("span", { class: "badge" }, mark, el("span", { text: meta.label }));
}

function details(e) {
  const ev = e.evidence || {};
  switch (e.event_type) {
    case "login_failed":
    case "login_success":
      return `${e.username ?? ""} / ${pw(e.password)}`;
    case "brute_force":
      return ev.technique === "password_spraying"
        ? `Password spraying: "${pw(ev.password)}" against ${(ev.usernames || []).length} users`
        : `${ev.failures_in_window} failed logins in ${ev.window_sec}s (${(ev.usernames || []).join(", ")})`;
    case "sqli":
      return `${ev.param}=${ev.param === "password" ? pw(ev.value) : ev.value}  [${(ev.rules || []).join(", ")}]`;
    case "path_traversal":
      return `${ev.param}=${ev.value}  [${(ev.rules || []).join(", ")}]`;
    case "idor":
      return ev.target === "account"
        ? `Customer #${ev.own_id} opened account #${ev.requested_id}${ev.requested_id === 1 ? " (admin decoy)" : ""}`
        : `Customer #${ev.own_id} downloaded invoice of #${ev.owner_id}`;
    case "cookie_tampering":
      return `Cookie ${ev.cookie}=${ev.value}`;
    case "decoy_action":
      if (ev.action === "initiate_payout") {
        const dest = ev.method === "crypto"
          ? `${ev.wallet || "?"}${ev.network ? ` (${ev.network})` : ""}`
          : `${ev.beneficiary || "?"} · ${ev.account || "?"}${ev.swift ? ` · ${ev.swift}` : ""}${ev.bank_name ? ` · ${ev.bank_name}` : ""}`;
        return `cash-out: ${ev.amount || "?"} → ${dest}`;
      }
      return (ev.action || "").replaceAll("_", " ") +
        (e.username ? ` (user: ${e.username} / ${pw(e.password)})` : "");
    default:
      return JSON.stringify(ev);
  }
}

// ---------------------------------------------------------------- renderers
function renderHeroes(t) {
  document.getElementById("hero-login").textContent = t.login_attempts.toLocaleString();
  document.getElementById("hero-ips").textContent = t.unique_ips.toLocaleString();
  document.getElementById("hero-attacks").textContent = t.attacks.toLocaleString();
  document.getElementById("hero-decoy").textContent = t.in_decoy.toLocaleString();
}

function renderTypes(byType) {
  const box = document.getElementById("types");
  box.replaceChildren(...Object.entries(TYPES).map(([key, meta]) =>
    el("div", { class: "type", title: `${meta.label}: ${byType[key] || 0} detections` },
      el("span", { class: "name" },
        el("span", { class: "dot", style: `background:${meta.color}` }),
        el("span", { text: meta.label })),
      el("b", { text: (byType[key] || 0).toLocaleString() }))));
}

function renderBars(id, items, isPassword) {
  const box = document.getElementById(id);
  if (!items.length) {
    box.replaceChildren(el("div", { class: "empty", text: "No login attempts yet" }));
    return;
  }
  const max = Math.max(...items.map(i => i.n));
  box.replaceChildren(...items.map(i => {
    const label = isPassword ? pw(i.value) : i.value;
    return el("div", { class: "bar-row", title: `${label}: ${i.n} attempts` },
      el("span", { class: "bar-label", text: label }),
      el("div", { class: "bar-track" },
        el("div", { class: "bar-fill", style: `width:${(i.n / max) * 100}%` })),
      el("span", { class: "bar-value", text: i.n }));
  }));
}

function renderFeed(feed, isFirstLoad) {
  const tbody = document.querySelector("#feed tbody");
  tbody.replaceChildren(...feed.map(e => {
    const fresh = !isFirstLoad && latestSeen !== null && e.id > latestSeen;
    return el("tr", fresh ? { class: "new" } : {},
      el("td", { class: "mono", text: time(e.ts) }),
      el("td", {}, badge(e.event_type)),
      el("td", { class: "mono", text: e.ip }),
      el("td", { text: client(e.user_agent), title: e.user_agent || "" }),
      el("td", { class: "path", text: e.path || "", title: e.path || "" }),
      el("td", { class: "details", text: details(e) }));
  }));
}

function renderAttackers(list) {
  const tbody = document.querySelector("#attackers tbody");
  if (!list.length) {
    tbody.replaceChildren(el("tr", {}, el("td", { colspan: 6, class: "empty", text: "No attackers yet" })));
    return;
  }
  tbody.replaceChildren(...list.map(a => {
    const row = el("tr", a.ip === selectedIp ? { class: "selected" } : {},
      el("td", { class: "mono", text: a.ip }),
      el("td", { class: "num", text: a.score }),
      el("td", { class: "num", text: a.attacks }),
      el("td", {}, el("span", { class: "chips", style: "margin:0;gap:10px" }, ...a.types.map(badge))),
      el("td", {}, a.in_decoy ? badge("decoy_action") : el("span", { class: "muted", text: "No" })),
      el("td", { class: "mono", text: time(a.last_seen) }));
    row.addEventListener("click", () => loadProfile(a.ip));
    return row;
  }));
}

// ---------------------------------------------------------------- world map
async function loadWorld() {
  let gj;
  try {
    const r = await fetch("/static/world.geojson");
    if (!r.ok) throw new Error(r.status);
    gj = await r.json();
  } catch { return; }   // no outline: ocean background stays, markers still plot
  const land = document.getElementById("map-land");
  const paths = [];
  for (const f of gj.features || []) {
    const geom = f.geometry || {};
    const polys = geom.type === "Polygon" ? [geom.coordinates]
                : geom.type === "MultiPolygon" ? geom.coordinates : [];
    for (const poly of polys) {
      let d = "";
      for (const ring of poly) {
        d += "M" + ring.map(([lon, lat]) => {
          const [x, y] = project(lon, lat);
          return `${x.toFixed(2)} ${y.toFixed(2)}`;
        }).join("L") + "Z";
      }
      if (d) paths.push(svgEl("path", { d, "fill-rule": "evenodd" }));
    }
  }
  land.replaceChildren(...paths);
}

function markerColor(p) {
  if (p.in_decoy) return "var(--critical)";
  if (p.attacks > 0) return "var(--s2)";
  return "var(--neutral)";
}

const tip = () => document.getElementById("map-tip");
function moveTip(e) {
  const wrap = document.querySelector(".map-wrap").getBoundingClientRect();
  tip().style.left = (e.clientX - wrap.left) + "px";
  tip().style.top = (e.clientY - wrap.top) + "px";
}
function showTip(e, p) {
  const kind = p.in_decoy ? "In decoy" : p.attacks > 0 ? "Attack" : "Login only";
  const where = p.city ? `${p.city}, ${p.country}` : (p.country || "Unknown");
  tip().replaceChildren(
    el("div", {}, el("b", { text: where }), p.approx ? el("span", { class: "muted", text: "  ~approx" }) : null),
    el("div", { class: "mono", text: p.ip }),
    el("div", { class: "t-row", text: `${kind} · ${p.events} event${p.events === 1 ? "" : "s"} · score ${p.score}` }),
    p.types.length ? el("div", { class: "t-row", text: p.types.join(", ") }) : null);
  tip().hidden = false;
  moveTip(e);
}
const hideTip = () => { tip().hidden = true; };

function renderMap(geo) {
  geo = geo || [];
  document.getElementById("map-count").textContent =
    geo.length ? `· ${geo.length} source IP${geo.length === 1 ? "" : "s"}` : "";
  // Draw quiet sources first, decoy/attack sources last so they sit on top.
  const sorted = [...geo].sort((a, b) =>
    (a.in_decoy - b.in_decoy) || (a.attacks > 0) - (b.attacks > 0) || (a.events - b.events));
  const markers = sorted.map(p => {
    const [x, y] = project(p.lon, p.lat);
    const r = Math.max(1.3, Math.min(1.3 + Math.sqrt(p.events) * 0.5, 5));
    const color = markerColor(p);
    const cls = "marker" + (p.in_decoy ? " critical" : "") + (p.ip === selectedIp ? " selected" : "");
    const g = svgEl("g", { class: cls },
      svgEl("circle", { class: "ring", cx: x, cy: y, r: r * 1.8, style: `stroke:${color}` }),
      svgEl("circle", { class: "core", cx: x, cy: y, r, style: `fill:${color}` }));
    g.addEventListener("mouseenter", e => showTip(e, p));
    g.addEventListener("mousemove", moveTip);
    g.addEventListener("mouseleave", hideTip);
    g.addEventListener("click", () => {
      loadProfile(p.ip);
      document.getElementById("profile").scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
    return g;
  });
  document.getElementById("map-markers").replaceChildren(...markers);
}

async function loadProfile(ip) {
  selectedIp = ip;
  document.querySelectorAll("#attackers tbody tr").forEach(tr =>
    tr.classList.toggle("selected", tr.firstChild?.textContent === ip));
  const box = document.getElementById("profile");
  let p;
  try {
    const r = await fetch(`/api/attacker/${encodeURIComponent(ip)}`);
    if (!r.ok) throw new Error(r.status);
    p = await r.json();
  } catch {
    box.replaceChildren(el("h2", { text: "Attacker profile" }), el("p", { class: "muted", text: "Could not load profile." }));
    return;
  }

  const meta = el("div", { class: "profile-meta" },
    ...[["IP", p.ip], ["Threat score", p.score], ["First seen", dateTime(p.first_seen)], ["Last seen", dateTime(p.last_seen)]]
      .map(([k, v]) => el("div", {}, el("span", { text: k }), el("b", { class: k === "IP" ? "mono" : "", text: v }))));

  const chips = el("div", { class: "chips" },
    ...p.by_type.map(t => el("span", { class: "badge" }, badge(t.event_type), el("span", { class: "muted", text: `×${t.n}` }))));

  const creds = p.credentials.length
    ? el("table", {},
        el("thead", {}, el("tr", {}, el("th", { text: "Username" }), el("th", { text: "Password" }), el("th", { class: "num", text: "Tries" }))),
        el("tbody", {}, ...p.credentials.map(c => el("tr", {},
          el("td", { class: "mono", text: c.username }), el("td", { class: "mono", text: pw(c.password) }),
          el("td", { class: "num", text: c.n })))))
    : el("p", { class: "empty", text: "No credentials tried" });

  const timeline = el("div", { class: "timeline" }, el("table", {},
    el("tbody", {}, ...p.timeline.map(e => el("tr", {},
      el("td", { class: "mono", text: time(e.ts) }),
      el("td", {}, badge(e.event_type)),
      el("td", { class: "details", text: details(e) }))))));

  box.replaceChildren(
    el("h2", { text: "Attacker profile" }), meta, chips,
    el("h3", { text: "User agents" }),
    ...p.user_agents.map(u => el("div", { class: "mono muted", text: u || "(none)" })),
    el("h3", { text: `Credentials tried (${p.failed_logins} failed logins)` }), creds,
    el("h3", { text: "Timeline (failed logins hidden)" }), timeline);
}

// ---------------------------------------------------------------- polling
async function refresh() {
  const dot = document.getElementById("live-dot");
  const status = document.getElementById("updated");
  try {
    const r = await fetch("/api/summary");
    if (!r.ok) throw new Error(r.status);
    const s = await r.json();
    const first = latestSeen === null;
    renderHeroes(s.totals);
    renderTypes(s.by_type);
    renderBars("top-passwords", s.top_passwords, true);
    renderBars("top-brute-passwords", s.top_brute_passwords || [], true);
    renderBars("top-usernames", s.top_usernames, false);
    renderFeed(s.feed, first);
    renderAttackers(s.top_attackers);
    renderMap(s.geo);
    if (selectedIp && !first && s.latest_id !== latestSeen) loadProfile(selectedIp);
    latestSeen = s.latest_id;
    dot.classList.remove("down");
    status.textContent = `Live · updated ${new Date().toLocaleTimeString([], { hour12: false })}`;
  } catch {
    dot.classList.add("down");
    status.textContent = "Disconnected, retrying…";
  }
}

document.getElementById("mask").addEventListener("change", () => {
  latestSeen = null;   // re-render without flashing
  refresh();
  if (selectedIp) loadProfile(selectedIp);
});

loadWorld();
refresh();
setInterval(refresh, POLL_MS);
