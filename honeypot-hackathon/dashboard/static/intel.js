// Victim intel page: everything the bait payload sent back (received.txt).
// SECURITY: all of this is attacker-controlled text. Render ONLY with
// textContent / createElement, never innerHTML.

const POLL_MS = 3000;
let victims = [];
let selectedKey = null;
let selectedReportId = null;   // null = newest report of the selected machine
let renderedSig = null;        // avoid re-rendering the detail pane when nothing changed

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") node.style.cssText = v;
    else if (k === "open") { if (v) node.open = true; }
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c != null) node.append(c);
  return node;
}

function dateTime(ts) {
  if (!ts) return "?";
  const d = new Date(ts);
  return isNaN(d) ? ts : d.toLocaleString([], { hour12: false });
}

function ago(ts) {
  const d = new Date(ts);
  if (!ts || isNaN(d)) return "";
  const s = Math.max(0, (Date.now() - d) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

function victimName(v) {
  return v.host || `Unknown host (${v.source_ips.join(", ")})`;
}

function searchText(v) {
  const f = v.latest_facts;
  return [v.host, ...v.source_ips, ...f.ipv4.map(i => i.ip), ...f.macs.map(m => m.mac),
          ...f.gateways, ...f.dns].join(" ").toLowerCase();
}

// ---------------------------------------------------------------- list
function renderHeroes() {
  const ips = new Set(), macs = new Set();
  let reports = 0;
  for (const v of victims) {
    reports += v.count;
    for (const r of v.reports) {
      r.facts.ipv4.forEach(i => ips.add(i.ip));
      r.facts.macs.forEach(m => macs.add(m.mac));
    }
  }
  document.getElementById("hero-victims").textContent = victims.length;
  document.getElementById("hero-victims-card").classList.toggle("hot", victims.length > 0);
  document.getElementById("hero-reports").textContent = reports;
  document.getElementById("hero-ips").textContent = ips.size;
  document.getElementById("hero-macs").textContent = macs.size;
  document.getElementById("intel-count").textContent = victims.length || "";
}

function renderList() {
  const box = document.getElementById("victim-list");
  const q = document.getElementById("victim-filter").value.trim().toLowerCase();
  const shown = victims.filter(v => !q || searchText(v).includes(q));
  if (!victims.length) {
    box.replaceChildren(el("div", { class: "empty", text: "No reports yet. Start recv.py and wait for the bait to phone home." }));
    return;
  }
  if (!shown.length) {
    box.replaceChildren(el("div", { class: "empty", text: "No machine matches the filter." }));
    return;
  }
  box.replaceChildren(...shown.map(v => {
    const f = v.latest_facts;
    const mainIp = f.ipv4.map(i => i.ip).join(", ");
    const item = el("div", { class: "victim" + (v.key === selectedKey ? " selected" : "") },
      el("div", { class: "victim-top" },
        el("span", { class: "crit-icon", text: "!" }),
        el("b", { class: "mono", text: victimName(v) }),
        el("span", { class: "muted small", text: `${v.count} report${v.count === 1 ? "" : "s"}` })),
      el("div", { class: "victim-sub mono muted", text:
        `src ${v.source_ips.join(", ")}` + (mainIp ? ` · LAN ${mainIp}` : "") }),
      el("div", { class: "victim-sub muted small", text: `last seen ${dateTime(v.last_seen)} (${ago(v.last_seen)})` }));
    item.addEventListener("click", () => select(v.key));
    return item;
  }));
}

function select(key) {
  selectedKey = key;
  selectedReportId = null;
  renderedSig = null;
  renderList();
  renderDetail();
}

// ---------------------------------------------------------------- detail
function kvTable(rows) {
  return el("table", { class: "kv" }, el("tbody", {}, ...rows.map(([k, v]) =>
    el("tr", {}, el("th", { text: k }), el("td", { class: "mono", text: v || "—" })))));
}

function factsBlock(f) {
  const rows = [];
  rows.push(["Host name", f.host]);
  for (const [k, v] of Object.entries(f.os_info)) rows.push([k, v]);
  for (const i of f.ipv4) rows.push([`IPv4 · ${i.adapter}`, i.mask ? `${i.ip} / ${i.mask}` : i.ip]);
  for (const i of f.ipv6) rows.push([`IPv6 · ${i.adapter}`, i.ip]);
  rows.push(["Default gateway", f.gateways.join(", ")]);
  rows.push(["DHCP server", f.dhcp.join(", ")]);
  rows.push(["DNS servers", f.dns.join(", ")]);
  rows.push(["Adapters", `${f.adapters} total · ${f.active_adapters} connected`]);
  return kvTable(rows);
}

function macTable(f) {
  if (!f.macs.length) return el("p", { class: "empty", text: "No MAC addresses in this report" });
  return el("table", {},
    el("thead", {}, el("tr", {}, el("th", { text: "Adapter" }), el("th", { text: "MAC" }),
                     el("th", { text: "Hardware" }), el("th", { text: "State" }))),
    el("tbody", {}, ...f.macs.map(m => el("tr", {},
      el("td", { text: m.adapter }),
      el("td", { class: "mono", text: m.mac }),
      el("td", { class: "muted", text: m.description }),
      el("td", { class: m.active ? "ok" : "muted", text: m.active ? "Connected" : "Disconnected" })))));
}

function sectionsBlock(rep) {
  if (!rep.sections.length) {
    return el("pre", { class: "raw", text: rep.raw || "(empty report)" });
  }
  return el("div", { class: "adapters" }, ...rep.sections.map(s => {
    const keyed = s.items.filter(([k]) => k);
    const loose = s.items.filter(([k]) => !k);
    return el("details", { class: "adapter" + (s.disconnected ? " off" : ""), open: !s.disconnected },
      el("summary", {},
        el("span", { class: "dot", style: `background:${s.disconnected ? "var(--neutral)" : "var(--good)"}` }),
        el("span", { text: s.title }),
        s.disconnected ? el("span", { class: "muted small", text: "disconnected" }) : null),
      kvTable(keyed),
      ...loose.map(([, v]) => el("div", { class: "mono muted small", text: v })));
  }));
}

function renderDetail() {
  const box = document.getElementById("victim-detail");
  const v = victims.find(x => x.key === selectedKey);
  if (!v) {
    renderedSig = null;
    box.replaceChildren(el("h2", { text: "Machine details" }),
      el("p", { class: "muted", text: victims.length ? "Select a machine from the list." : "Waiting for reports from the bait payload…" }));
    return;
  }
  const rep = v.reports.find(r => r.id === selectedReportId) || v.reports[0];
  const sig = `${v.key}|${v.count}|${v.last_seen}|${rep.id}`;
  if (sig === renderedSig) return;
  renderedSig = sig;

  const meta = el("div", { class: "profile-meta" },
    ...[["Host", victimName(v)], ["Source IP(s)", v.source_ips.join(", ")],
        ["First seen", dateTime(v.first_seen)], ["Last seen", dateTime(v.last_seen)]]
      .map(([k, val]) => el("div", {}, el("span", { text: k }), el("b", { class: "mono", text: val }))));

  const picker = el("select", { id: "report-pick" }, ...v.reports.map((r, i) => {
    const o = el("option", { value: r.id, text:
      `${dateTime(r.ts)} · from ${r.ip}${r.port ? ":" + r.port : ""}${r.size ? ` · ${r.size} bytes` : ""}${i === 0 ? " (latest)" : ""}` });
    if (r.id === rep.id) o.selected = true;
    return o;
  }));
  picker.addEventListener("change", e => {
    selectedReportId = Number(e.target.value);
    renderDetail();
  });

  box.replaceChildren(
    el("h2", { text: `Machine details · ${victimName(v)}` }),
    meta,
    el("div", { class: "report-bar" },
      el("span", { class: "muted small", text: `Report (${v.count} received):` }), picker,
      rep.truncated ? el("span", { class: "warn small", text: "truncated by old receiver (4 KB limit)" }) : null),
    el("div", { class: "two-col" },
      el("div", {}, el("h3", { text: "Key facts" }), factsBlock(rep.facts)),
      el("div", {}, el("h3", { text: "Network adapters / MAC addresses" }), macTable(rep.facts))),
    el("h3", { text: "Full report" }),
    sectionsBlock(rep));
}

// ---------------------------------------------------------------- polling
async function refresh() {
  const dot = document.getElementById("live-dot");
  const status = document.getElementById("updated");
  try {
    const r = await fetch("/api/intel");
    if (!r.ok) throw new Error(r.status);
    const data = await r.json();
    victims = data.victims || [];
    if (selectedKey === null && victims.length) selectedKey = victims[0].key;
    renderHeroes();
    renderList();
    renderDetail();
    dot.classList.remove("down");
    status.textContent = `Live · updated ${new Date().toLocaleTimeString([], { hour12: false })}`;
  } catch {
    dot.classList.add("down");
    status.textContent = "Disconnected, retrying…";
  }
}

document.getElementById("victim-filter").addEventListener("input", renderList);
refresh();
setInterval(refresh, POLL_MS);
