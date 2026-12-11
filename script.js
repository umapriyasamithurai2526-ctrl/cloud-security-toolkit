"use strict";
const $ = (id) => document.getElementById(id);
// If index.html is opened directly (file://), talk to the local backend explicitly.
const API_BASE = location.protocol === "file:" ? "http://127.0.0.1:5000" : "";
let token = sessionStorage.getItem("token");
let currentUser = sessionStorage.getItem("user");

// ---------- helpers ----------
function toast(msg, ok = true) {
  const t = $("toast");
  t.textContent = msg;
  t.className = ok ? "ok" : "err";
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.className = "hidden"), 3000);
}

async function api(path, method = "GET", body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  try {
    const res = await fetch(API_BASE + "/api" + path, {
      method, headers, body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && token) { logout(); }
    if (!res.ok) { toast(data.error || ("Request failed (" + res.status + ")"), false); return null; }
    return data;
  } catch {
    toast("Cannot connect to the server. Make sure the backend is running (python app.py).", false);
    return null;
  }
}

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;   // textContent => prevents XSS
  if (cls) e.className = cls;
  return e;
}

// ---------- auth UI ----------
function showApp() {
  const loggedIn = !!token;
  $("authSection").classList.toggle("hidden", loggedIn);
  $("appSection").classList.toggle("hidden", !loggedIn);
  $("userbar").classList.toggle("hidden", !loggedIn);
  if (loggedIn) { $("whoami").textContent = "👤 " + currentUser; loadFirewall(); }
}

function logout() {
  token = null; currentUser = null;
  sessionStorage.clear();
  showApp();
}

$("password").addEventListener("input", async (e) => {
  const pw = e.target.value;
  if (!pw) { $("pwBar").style.width = "0"; $("pwChecks").replaceChildren(); return; }
  const r = await fetch(API_BASE + "/api/password-check", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password: pw }),
  }).then((x) => x.json());
  const pct = (r.score / r.max) * 100;
  $("pwBar").style.width = pct + "%";
  $("pwBar").style.background = r.label === "Weak" ? "#f87171" : r.label === "Medium" ? "#fbbf24" : "#4ade80";
  const list = $("pwChecks");
  list.replaceChildren(el("li", "Strength: " + r.label));
  Object.entries(r.checks).forEach(([k, v]) => list.appendChild(el("li", (v ? "✔ " : "✘ ") + k, v ? "ok" : "")));
});

$("registerBtn").onclick = async () => {
  const r = await api("/register", "POST", { username: $("username").value, password: $("password").value });
  if (r) toast(r.message);
};

$("loginBtn").onclick = async () => {
  const r = await api("/login", "POST", { username: $("username").value, password: $("password").value });
  if (r) {
    token = r.token; currentUser = r.username;
    sessionStorage.setItem("token", token); sessionStorage.setItem("user", currentUser);
    $("password").value = "";
    toast("Login successful ✔");
    showApp();
  }
};
$("logoutBtn").onclick = () => { logout(); toast("Logged out"); };

// ---------- tabs ----------
document.querySelectorAll(".tab").forEach((b) => {
  b.onclick = () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
    document.querySelectorAll(".tabpane").forEach((x) => x.classList.add("hidden"));
    b.classList.add("active");
    $("tab-" + b.dataset.tab).classList.remove("hidden");
    if (b.dataset.tab === "logs") loadLogs();
    if (b.dataset.tab === "firewall") loadFirewall();
  };
});

// ---------- encryption ----------
$("encryptBtn").onclick = async () => {
  const r = await api("/encrypt", "POST", { text: $("encInput").value });
  if (r) { $("encOutput").textContent = r.result; toast("Encrypted ✔"); }
};
$("decryptBtn").onclick = async () => {
  const r = await api("/decrypt", "POST", { text: $("encInput").value.trim() });
  if (r) { $("encOutput").textContent = r.result; toast("Decrypted ✔"); }
};
$("copyBtn").onclick = async () => {
  try { await navigator.clipboard.writeText($("encOutput").textContent); toast("Copied ✔"); }
  catch { toast("Copy failed", false); }
};

// ---------- scanner ----------
const INSECURE = {
  public_access: true, encryption_at_rest: false, encryption_in_transit: false,
  mfa_enabled: false, logging_enabled: false, versioning_enabled: false, root_access_keys: true,
  open_ports: [{ port: 22, cidr: "0.0.0.0/0" }, { port: 3306, cidr: "0.0.0.0/0" }, { port: 443, cidr: "0.0.0.0/0" }],
};
const SECURE = {
  public_access: false, encryption_at_rest: true, encryption_in_transit: true,
  mfa_enabled: true, logging_enabled: true, versioning_enabled: true, root_access_keys: false,
  open_ports: [{ port: 22, cidr: "10.0.0.0/24" }, { port: 443, cidr: "10.0.0.0/16" }],
};
$("scanInput").value = JSON.stringify(INSECURE, null, 2);
$("sampleBtn").onclick = () => ($("scanInput").value = JSON.stringify(INSECURE, null, 2));
$("secureBtn").onclick = () => ($("scanInput").value = JSON.stringify(SECURE, null, 2));

$("scanBtn").onclick = async () => {
  let cfg;
  try { cfg = JSON.parse($("scanInput").value); }
  catch { return toast("Invalid JSON format", false); }
  const r = await api("/scan", "POST", cfg);
  if (!r) return;
  const color = r.score >= 80 ? "#4ade80" : r.score >= 50 ? "#fbbf24" : "#f87171";
  const s = el("div", "Security Score: " + r.score + " / 100", "score");
  s.style.color = color;
  $("scanScore").replaceChildren(s);
  const box = $("scanResults");
  box.replaceChildren();
  if (!r.findings.length) box.appendChild(el("p", "✅ No issues found. Config secure!"));
  r.findings.forEach((f) => {
    const d = el("div", undefined, "finding " + f.severity);
    d.appendChild(el("strong", "[" + f.severity + "] " + f.issue));
    d.appendChild(el("div", "Fix: " + f.fix));
    box.appendChild(d);
  });
};

// ---------- firewall ----------
async function loadFirewall() {
  const r = await api("/firewall");
  if (!r) return;
  const body = $("fwTable");
  body.replaceChildren();
  r.rules.forEach((x) => {
    const tr = document.createElement("tr");
    [x.id, x.port, x.protocol, x.source].forEach((v) => tr.appendChild(el("td", v)));
    tr.appendChild(el("td", x.action, x.action === "ALLOW" ? "allow" : "deny"));
    const td = document.createElement("td");
    const del = el("button", "Delete", "danger");
    del.onclick = async () => { if (await api("/firewall/" + x.id, "DELETE")) { toast("Rule deleted"); loadFirewall(); } };
    td.appendChild(del); tr.appendChild(td);
    body.appendChild(tr);
  });
  if (!r.rules.length) { const tr = document.createElement("tr"); const td = el("td", "No rules (everything denied)"); td.colSpan = 6; tr.appendChild(td); body.appendChild(tr); }
}

$("fwAddBtn").onclick = async () => {
  const r = await api("/firewall", "POST", {
    port: $("fwPort").value, protocol: $("fwProto").value,
    source: $("fwSource").value, action: $("fwAction").value,
  });
  if (r) { toast(r.message); loadFirewall(); }
};

$("chkBtn").onclick = async () => {
  const r = await api("/firewall/check", "POST", {
    ip: $("chkIp").value, port: $("chkPort").value, protocol: $("chkProto").value,
  });
  if (!r) return;
  const out = $("chkResult");
  out.replaceChildren(el("span", r.result, r.result === "ALLOW" ? "allow" : "deny"), el("span", " — " + r.reason));
};

// ---------- logs ----------
async function loadLogs() {
  const r = await api("/logs");
  if (!r) return;
  const body = $("logTable");
  body.replaceChildren();
  r.logs.forEach((l) => {
    const tr = document.createElement("tr");
    [l.ts, l.username, l.event, l.ip].forEach((v) => tr.appendChild(el("td", v)));
    body.appendChild(tr);
  });
}
$("logsBtn").onclick = () => { loadLogs(); toast("Logs refreshed"); };

showApp();
