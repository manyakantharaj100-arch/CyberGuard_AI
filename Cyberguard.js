// CyberGuard AI - direct JavaScript translation of the Python app (single file).
// Run: node cyberguard.js   (needs Node 22.5+ for the built-in node:sqlite module)
const http = require("http");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");

const DB = path.join(__dirname, "cyberguard.db");
const STATUSES = ["Open", "Investigating", "Contained", "Resolved"];

// Seeded random (Python's random.seed(7) equivalent; exact numbers differ)
let _s = 7;
function rnd() {
  _s |= 0; _s = (_s + 0x6D2B79F5) | 0;
  let t = Math.imul(_s ^ (_s >>> 15), 1 | _s);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const choice = a => a[Math.floor(rnd() * a.length)];
const randint = (a, b) => a + Math.floor(rnd() * (b - a + 1));
const nowSec = () => Date.now() / 1000;

// ---------------- DATABASE ----------------
const db = new DatabaseSync(DB);
function q(sql, args = []) {
  const st = db.prepare(sql);
  if (/^\s*select/i.test(sql)) return st.all(...args).map(r => Object.assign({}, r));
  st.run(...args);
  return [];
}

function add_event(ts, user, kind, outcome, ip, detail, meta = {}) {
  q("INSERT INTO events(ts,user,type,outcome,ip,detail,meta) VALUES(?,?,?,?,?,?,?)",
    [ts, user, kind, outcome, ip, detail, JSON.stringify(meta)]);
}

function seed() {
  q("CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,ts REAL,user TEXT,type TEXT,outcome TEXT,ip TEXT,detail TEXT,meta TEXT)");
  q("CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY,data TEXT,status TEXT)");
  q("CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,alert TEXT,ts REAL,text TEXT)");
  if (q("SELECT 1 FROM alerts LIMIT 1").length) return;
  q("DELETE FROM events");
  const now = nowSec();
  const users = ["neha", "karan", "meera", "dev", "sana", "john", "isha", "amit"];
  for (let i = 0; i < 600; i++) {
    const kind = choice(["Login", "API request", "File view", "Logout"]);
    add_event(now - rnd() * 86400, choice(users), kind,
      i % 97 === 0 ? "Failed" : "Success", "10.0." + randint(1, 4) + "." + randint(2, 250), "Routine " + kind.toLowerCase());
  }
  for (let i = 0; i < 23; i++)
    add_event(now - 3600 + i * 9, "priya", "Login", "Failed", "203.0.113.45", "Wrong password", { new_ip: true });
  add_event(now - 3380, "priya", "Login", "Success", "203.0.113.45", "Sign-in after repeated failures", { new_ip: true });
  for (let i = 0; i < 6; i++)
    add_event(now - 30000 + i * 20, "vikram", "Login", "Failed", "198.51.100.7", "Wrong password", { new_ip: true });
  for (let i = 0; i < 4; i++)
    add_event(now - 10800 + i * 120, "rahul", "Data export", "Success", "10.0.2.18", "Exported 12,000 customer records", { records: 12000, usual: 400, sensitive: true });
  add_event(now - 50000, "anita", "Data export", "Success", "10.0.3.9", "Exported 1,900 payroll records", { records: 1900, usual: 600, sensitive: true, after_hours: true });
  add_event(now - 7200, "arjun", "Permission change", "Success", "10.0.1.77", "Role changed: viewer to admin", { role: "admin", ticket: null, self_made: true });
  analyse();
}

// ---------------- DETECTION ENGINE (rule-based; swap in an ML model here) ----------------
const INFO = {
  login: ["Repeated failed login attempts", "Many failed sign-ins in a short period differ from normal behaviour.",
    ["Forgotten or recently changed password", "A script or phone using an old password"],
    ["Verify the activity with the account owner", "Require multi-factor authentication", "Temporarily rate-limit the source IP", "Revoke active sessions if the owner does not recognise them"]],
  data: ["Unusual volume of data access", "The number of records exported is well above this account's usual level.",
    ["Approved audit or month-end report", "Planned data migration"],
    ["Confirm the business reason with the data owner", "Pause further bulk exports pending review", "Check where the exported file was sent", "Preserve access logs"]],
  perm: ["Unexpected permission change", "Privileges were raised without the expected approval record.",
    ["Emergency access granted verbally", "Ticket not yet linked to the change"],
    ["Ask an administrator to verify the change", "Restore the previous role if unapproved", "Review actions taken with the new role", "Require two-person approval for admin roles"]],
};

function analyse() {
  const by = new Map();
  for (const e of q("SELECT * FROM events ORDER BY ts")) {
    e.m = JSON.parse(e.meta);
    if (!by.has(e.user)) by.set(e.user, []);
    by.get(e.user).push(e);
  }
  const found = [];
  for (const [user, ev] of by) {
    const fails = ev.filter(e => e.type === "Login" && e.outcome === "Failed");
    if (fails.length >= 5) {
      const f = [[fails.length + " failed logins", Math.min(fails.length * 2, 45)]];
      const last = fails[fails.length - 1];
      if (last.m.new_ip) f.push(["Unfamiliar IP address", 20]);
      const hit = ev.filter(e => e.type === "Login" && e.outcome === "Success" && e.ts > last.ts && e.ip === last.ip);
      if (hit.length) f.push(["Success following failures", 25]);
      found.push(["login", user, f, fails.concat(hit).slice(-8)]);
    }
    const ex = ev.filter(e => e.type === "Data export");
    if (ex.length) {
      const total = ex.reduce((s, e) => s + e.m.records, 0);
      const ratio = total / ex[0].m.usual;
      if (ratio >= 3) {
        const f = [[total.toLocaleString("en-US") + " records, " + ratio.toFixed(0) + "x the usual volume", Math.min(Math.trunc(ratio * 3), 50)]];
        if (ex[0].m.after_hours) f.push(["Outside usual working hours", 20]);
        if (ex[0].m.sensitive) f.push(["Sensitive dataset", 15]);
        found.push(["data", user, f, ex]);
      }
    }
    for (const e of ev) {
      if (e.type === "Permission change" && e.m.role === "admin") {
        const f = [["Admin privilege granted", 40]];
        if (!e.m.ticket) f.push(["No approval ticket", 25]);
        if (e.m.self_made) f.push(["Changed by the same account", 15]);
        found.push(["perm", user, f, [e]]);
      }
    }
  }
  const sum = x => x[2].reduce((s, p) => s + p[1], 0);
  found.sort((a, b) => sum(b) - sum(a));
  found.forEach(([kind, user, f, ev], idx) => {
    const n = idx + 1;
    const score = Math.min(f.reduce((s, p) => s + p[1], 0), 100);
    const sev = score >= 85 ? "Critical" : score >= 65 ? "High" : score >= 40 ? "Medium" : "Low";
    const [title, why, benign, actions] = INFO[kind];
    const what = "Account '" + user + "' triggered the '" + title + "' rule, based on " + ev.length + " supporting event(s).";
    const a = {
      id: "CG-" + String(n).padStart(3, "0"), kind, user, title, score, severity: sev, what, why,
      factors: f, benign, actions, ts: ev[ev.length - 1].ts,
      evidence: ev.map(e => ({ ts: e.ts, type: e.type, outcome: e.outcome, ip: e.ip, detail: e.detail })),
    };
    q("INSERT INTO alerts VALUES(?,?,?)", [a.id, JSON.stringify(a), "Open"]);
  });
}

// ---------------- FRONTEND (client code is real JS functions, embedded as script text) ----------------
function clientBase() {
const views=["Overview","Security Alerts","Activity Logs","AI Analysis","Incident Response"];
let D,view="Overview",sel="CG-001",find="",sev="All",tour=false;
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>"&#"+c.charCodeAt(0)+";");
const time=t=>new Date(t*1000).toLocaleString([],{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});
const tag=s=>`<span class="tag" style="color:var(--${s})">${s}</span>`;
const card=(h,b)=>`<div class="card"><h2>${h}</h2>${b}</div>`;
const table=(h,r)=>`<div class="scroll"><table><tr>${h.map(x=>`<th>${x}</th>`).join("")}</tr>${r.join("")||`<tr><td colspan="${h.length}">No matches. Clear the search or filter.</td></tr>`}</table></div>`;
function toast(m){const t=$("#toast");t.textContent=m;t.style.display="block";clearTimeout(t.x);t.x=setTimeout(()=>t.style.display="none",2500)}
async function load(){D=await(await fetch("/api/data")).json();render()}
function go(v){view=v;tour=false;render();scrollTo(0,0)}
function open_(id){sel=id;view="AI Analysis";render();scrollTo(0,0)}
function demo(i){const k=["login","data","perm"];tour=i;sel=D.alerts.find(a=>a.kind===k[i]).id;view="AI Analysis";render();scrollTo(0,0)}
const alertRows=list=>table(["Alert","Account","Severity","Risk","Detection reason"],list.map(a=>`<tr class="click" tabindex="0" onclick="open_('${a.id}')" onkeydown="if(event.key==='Enter')open_('${a.id}')"><td>${a.id} · ${a.title}</td><td>${a.user}</td><td>${tag(a.severity)}</td><td>${a.score}</td><td>${a.factors.map(f=>f[0]).join("; ")}</td></tr>`));
function trend(){const now=Math.max(...D.events.map(e=>e.ts)),all=Array(12).fill(0),bad=Array(12).fill(0),ids=new Set(D.alerts.flatMap(a=>a.evidence.map(e=>e.ts)));
D.events.forEach(e=>{const i=11-Math.min(11,Math.floor((now-e.ts)/7200));all[i]++;if(ids.has(e.ts))bad[i]++});
const max=Math.max(...all),line=(d,c)=>`<polyline fill="none" stroke="${c}" stroke-width="3" points="${d.map((v,i)=>i*45+5+","+(150-v/max*140)).join(" ")}"/>`;
return `<svg viewBox="0 0 505 160" role="img" aria-label="Events over 24 hours">${line(all,"#22d3ee")}${line(bad,"#f87171")}</svg><p class="sub">Last 24 hours. Cyan: all events. Red: alert evidence.</p>`}
function donut(){let off=25;const n=D.alerts.length,l=["Critical","High","Medium","Low"].map(s=>[s,D.alerts.filter(a=>a.severity===s).length]);
return `<svg width="160" viewBox="0 0 42 42">${l.map(([s,c])=>{const p=c/n*100,x=`<circle cx="21" cy="21" r="15.9" fill="none" stroke="var(--${s})" stroke-width="5" stroke-dasharray="${p} ${100-p}" stroke-dashoffset="${off}"/>`;off-=p;return x}).join("")}<text x="21" y="24" text-anchor="middle" fill="#fff" font-size="8">${n}</text></svg><p>${l.map(([s,c])=>tag(s)+" "+c).join(" &nbsp;")}</p>`}
const pages={
"Overview":()=>{const top=D.alerts[0],open=D.alerts.filter(a=>a.status!=="Resolved"),stats=[["Events analysed",D.events.length,"Activity Logs"],["Suspicious activities",D.alerts.length,"Security Alerts"],["High-risk alerts",D.alerts.filter(a=>a.score>=65).length,"Security Alerts"],["Open incidents",open.length,"Incident Response"]];
return `<div class="card hero" style="margin-bottom:16px">${ring(top)}<div><h2>Priority incident: ${top.title}</h2><p class="sub">Account ${top.user} · ${top.status}. ${top.why}</p></div><button class="go" onclick="open_('${top.id}')">Investigate alert</button></div>
<div class="grid">${stats.map(s=>`<button class="card" onclick="go('${s[2]}')"><span class="num">${s[1]}</span>${s[0]}</button>`).join("")}</div>
<div class="grid two">${card("Threat activity trend",trend())}${card("Risk distribution",donut())}</div>${card("Recent security events",alertRows(D.alerts))}`},
"Security Alerts":()=>`<div class="top"><input id="s" placeholder="Search alerts or accounts" value="${esc(find)}" oninput="find=this.value;list()"><select aria-label="Severity" onchange="sev=this.value;list()">${["All","Critical","High","Medium","Low"].map(s=>`<option ${s===sev?"selected":""}>${s}</option>`).join("")}</select></div><div class="card" id="list"></div>`,
"Activity Logs":()=>`<div class="top"><input placeholder="Search user, type or outcome" value="${esc(find)}" oninput="find=this.value;list()"></div><div class="card" id="list"></div>`,
"AI Analysis":()=>{const a=D.alerts.find(x=>x.id===sel);
return `<div class="top"><div>${["Failed logins","Data access","Permission change"].map((n,i)=>`<button class="${tour===i?"go":""}" onclick="demo(${i})">${n}</button> `).join("")}</div>${tour!==false?`<button class="go" onclick="demo(${(tour+1)%3})">Next scenario (${tour+1} of 3)</button>`:""}</div>
<div class="card hero" style="margin-bottom:16px">${ring(a)}<div><h2>${a.id}: ${a.title}</h2><p>${tag(a.severity)} Account <b>${a.user}</b></p></div><button onclick="go('Incident Response')">Manage incident</button></div>
<div class="grid two">${card("What happened?",`<p>${a.what}</p><h2 style="margin-top:16px">Why was it flagged?</h2><p>${a.why}</p>`)}
${card("How the risk score adds up",a.factors.map(f=>`<p>${f[0]} <b>+${f[1]}</b></p><div class="bar" style="width:${f[1]*2}%;margin-bottom:12px"></div>`).join(""))}
${card("Supporting evidence",a.evidence.map(e=>`<div class="ev"><b>${e.detail}</b><br><span class="sub">${time(e.ts)} · ${e.type} · ${e.outcome} · ${e.ip}</span></div>`).join(""))}
${card("Recommended protective actions",`<ul>${a.actions.map(x=>`<li>${x}</li>`).join("")}</ul><h2 style="margin-top:16px">Possible legitimate explanations</h2><ul>${a.benign.map(x=>`<li>${x}</li>`).join("")}</ul><p style="color:var(--Medium)">An anomaly does not prove an attack. An analyst must verify it.</p>`)}</div>`},
"Incident Response":()=>{const a=D.alerts.find(x=>x.id===sel),notes=D.notes.filter(n=>n.alert===sel);
return `<div class="top"><select aria-label="Incident" onchange="sel=this.value;render()">${D.alerts.map(x=>`<option value="${x.id}" ${x.id===sel?"selected":""}>${x.id} · ${x.title} (${x.user})</option>`).join("")}</select><select aria-label="Status" onchange="save({id:sel,status:this.value})">${["Open","Investigating","Contained","Resolved"].map(s=>`<option ${s===a.status?"selected":""}>${s}</option>`).join("")}</select></div>
<div class="grid two">${card("Incident timeline",`<div class="ev">${time(a.evidence[0].ts)} · First evidence recorded</div><div class="ev">${time(a.ts)} · Latest evidence, alert raised</div>`+notes.map(n=>`<div class="ev">${time(n.ts)} · ${esc(n.text)}</div>`).join(""))}
${card("Investigation notes",`<textarea id="note" rows="4" maxlength="500" style="width:100%" placeholder="What did you verify?"></textarea><button class="go" onclick="save({id:sel,note:$('#note').value})">Save note</button>`)}
${card("Response recommendations",`<ul>${a.actions.map(x=>`<li>${x}</li>`).join("")}</ul><p class="sub">Carry these out only with authorization. This demo does not change any real system.</p>`)}</div>`}};
function ring(a){return `<svg width="110" viewBox="0 0 42 42" role="img" aria-label="Risk ${a.score} of 100"><circle cx="21" cy="21" r="18" fill="none" stroke="#1e3050" stroke-width="4"/><circle cx="21" cy="21" r="18" fill="none" stroke="var(--${a.severity})" stroke-width="4" pathLength="100" stroke-dasharray="${a.score} 100" transform="rotate(-90 21 21)"/><text x="21" y="25" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">${a.score}</text></svg>`}
function list(){const el=$("#list");if(!el)return;const has=t=>t.toLowerCase().includes(find.toLowerCase());
el.innerHTML=view==="Security Alerts"?alertRows(D.alerts.filter(a=>(sev==="All"||a.severity===sev)&&has(a.id+a.title+a.user))):table(["Time","User","Event type","Outcome","IP","Detail"],D.events.filter(e=>has([e.user,e.type,e.outcome,e.detail].join(" "))).slice(0,100).map(e=>`<tr><td>${time(e.ts)}</td><td>${e.user}</td><td>${e.type}</td><td style="color:var(--${e.outcome==="Failed"?"Critical":"Low"})">${e.outcome}</td><td>${e.ip}</td><td>${e.detail}</td></tr>`))}
function render(){$("#nav").innerHTML=`<div class="logo">🛡 CyberGuard <i>AI</i></div><small>Detect. Explain. Respond.</small>`+views.map(v=>`<button class="${v===view?"on":""}" onclick="find='';go('${v}')">${v}</button>`).join("")+`<button class="go" onclick="demo(0)">▶ Judge demo</button>`;
$("#main").innerHTML=`<div class="top"><div><h1>${view}</h1><p class="sub">Explainable application-level threat detection and response</p></div><div><span class="tag" style="color:var(--Low)">● Demo monitoring</span> <span class="tag" style="color:var(--Medium)">Synthetic data</span></div></div>`+pages[view]();list()}
async function save(body){if("note" in body&&!body.note.trim())return toast("Write a note first");
const r=await fetch("/api/update",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
if(!r.ok)return toast("Could not save. Check the server.");await load();toast(body.status?"Status updated to "+body.status:"Note saved")}
load();
}

// ---------------- SPECIAL FEATURES (client) ----------------
function clientExtra() {
const SIMPLE={login:"Someone may be guessing this person's password.",
data:"This account took far more records than usual.",
perm:"This account got admin power without a recorded approval."};
const oldAnalysis=pages["AI Analysis"];
pages["AI Analysis"]=()=>`<div class="card" style="margin-bottom:16px">
<h2>In simple words</h2><p style="font-size:18px">${SIMPLE[D.alerts.find(a=>a.id===sel).kind]}</p>
<p style="margin-top:12px">Was this a real threat?
<button onclick="verdict('Yes, real threat')">Yes</button>
<button onclick="verdict('No, normal activity')">No</button>
<button class="go" onclick="report()">Download report</button></p></div>`+oldAnalysis();
function verdict(v){save({id:sel,note:"Analyst verdict: "+v})}
function report(){
const a=D.alerts.find(x=>x.id===sel);
const lines=["CyberGuard AI report (demo data)",a.id+": "+a.title,
"Account: "+a.user,"Risk: "+a.score+"/100 ("+a.severity+")","Status: "+a.status,
"","In simple words: "+SIMPLE[a.kind],
"","Why the score:",...a.factors.map(f=>"- "+f[0]+" +"+f[1]),
"","Evidence:",...a.evidence.map(e=>"- "+time(e.ts)+" "+e.detail+" ("+e.ip+")"),
"","What to do:",...a.actions.map(x=>"- "+x),
"","Notes:",...D.notes.filter(n=>n.alert===a.id).map(n=>"- "+n.text),
"","An anomaly does not prove an attack."];
const link=document.createElement("a");
link.href=URL.createObjectURL(new Blob([lines.join("\n")],{type:"text/plain"}));
link.download=a.id+"-report.txt";link.click()}
}

// ---------------- LIVE ATTACK SIMULATOR (client) ----------------
function clientSim() {
const simBox=document.createElement("div");
simBox.style.cssText="position:fixed;left:12px;bottom:12px;background:#1b1745;border:1px solid #7c5cf0;border-radius:12px;padding:10px;z-index:20";
simBox.innerHTML='<b style="color:#f87171">● LIVE</b> Simulate: <button onclick="simulate(\'login\')">Password</button> <button onclick="simulate(\'data\')">Data theft</button> <button onclick="simulate(\'perm\')">Admin</button>';
document.body.appendChild(simBox);
const pop=document.createElement("div");
pop.setAttribute("role","alert");
pop.style.cssText="position:fixed;right:16px;top:16px;max-width:320px;background:#3b0d14;border:2px solid #f87171;border-radius:14px;padding:16px;display:none;z-index:30;box-shadow:0 0 30px #f8717188";
document.body.appendChild(pop);
document.body.style.paddingBottom="90px";
let audio,seen=null;
function beep(){if(!audio)return;const o=audio.createOscillator(),g=audio.createGain();o.frequency.value=880;g.gain.value=.1;o.connect(g);g.connect(audio.destination);o.start();o.stop(audio.currentTime+.25)}
document.addEventListener("click",()=>{audio=audio||new AudioContext()},true);
function simulate(kind){fetch("/api/simulate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind})});toast("Simulated attack started")}
load=async function(){
const next=await(await fetch("/api/data")).json();
next.alerts.sort((a,b)=>b.score-a.score);
const changed=!D||JSON.stringify(next)!==JSON.stringify(D);
D=next;
if(seen){const hit=D.alerts.find(a=>seen[a.id]!==a.severity);
if(hit){pop.innerHTML=`<b>🚨 ${hit.severity} alert</b><p>${hit.title}<br>Account: ${hit.user}<br>Risk: ${hit.score}/100</p><button onclick="open_('${hit.id}');pop.style.display='none'">Investigate</button> <button onclick="pop.style.display='none'">Close</button>`;pop.style.display="block";beep()}}
seen=Object.fromEntries(D.alerts.map(a=>[a.id,a.severity]));
if(changed&&!["INPUT","TEXTAREA","SELECT"].includes(document.activeElement.tagName))render()};
load();
setInterval(load,1500);
}

const body = fn => { const s = fn.toString(); return s.slice(s.indexOf("{") + 1, s.lastIndexOf("}")); };

const HEAD = String.raw`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>CyberGuard AI</title>
<style>
:root{--bg:#07101f;--p:#0e1a30;--l:#1e3050;--t:#e8f0fc;--m:#8b9dbb;--b:#3b82f6;--c:#22d3ee;--v:#a78bfa;--Low:#34d399;--Medium:#fbbf24;--High:#fb923c;--Critical:#f87171}
*{box-sizing:border-box;margin:0}body{background:radial-gradient(900px 400px at 80% -10%,#16305c,transparent),var(--bg);color:var(--t);font:14px/1.5 "Segoe UI",system-ui,sans-serif;display:flex;min-height:100vh}
nav{width:220px;padding:24px 14px;border-right:1px solid var(--l);display:flex;flex-direction:column;gap:4px;flex:none}.logo{font-size:19px;font-weight:700;margin:0 8px}.logo i{color:var(--c);font-style:normal}nav small{color:var(--m);margin:0 8px 18px}
button,input,select,textarea{font:inherit;color:inherit;background:var(--p);border:1px solid var(--l);border-radius:8px;padding:8px 12px}button{cursor:pointer;transition:.2s}button:hover,.click:hover{border-color:var(--c)}:focus-visible{outline:2px solid var(--c)}
nav button{text-align:left;background:none;border-color:transparent}nav button.on{background:#17305a;border-color:#2b5190}.go{background:linear-gradient(100deg,var(--b),#7c5cf0);border:0;font-weight:600}
main{flex:1;padding:28px;min-width:0;max-width:1300px}h1{font-size:26px;letter-spacing:-.5px}h2{font-size:15px;margin-bottom:12px}.sub{color:var(--m)}.top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.grid{display:grid;gap:16px;margin-bottom:16px;grid-template-columns:repeat(auto-fit,minmax(150px,1fr))}.two{grid-template-columns:repeat(auto-fit,minmax(310px,1fr))}
.card{background:#0e1a30d9;border:1px solid var(--l);border-radius:14px;padding:18px;backdrop-filter:blur(8px);min-width:0}.click{cursor:pointer}.num{font-size:30px;font-weight:700;display:block}
.scroll{overflow-x:auto}table{width:100%;border-collapse:collapse;white-space:nowrap}td,th{text-align:left;padding:10px;border-bottom:1px solid var(--l)}th{color:var(--m);font-weight:500}tr.click:hover{background:#142543}
.tag{border:1px solid;border-radius:20px;padding:1px 9px;font-size:12px}svg{max-width:100%}
.hero{display:flex;gap:24px;align-items:center;flex-wrap:wrap;border-color:#4c3d8f;background:linear-gradient(120deg,#1b1745,#0e1a30 60%)}.hero>div{flex:1;min-width:230px}
.bar{height:8px;border-radius:8px;background:linear-gradient(90deg,var(--v),var(--c));transition:width .6s}li{margin:0 0 6px 18px}.ev{border-left:2px solid var(--v);padding:0 0 14px 14px}
#toast{position:fixed;right:20px;bottom:20px;background:#12352f;border:1px solid var(--Low);padding:12px 18px;border-radius:10px;display:none}
@media(max-width:760px){body{display:block}nav{width:auto;flex-direction:row;overflow-x:auto;padding:10px;white-space:nowrap}nav small{display:none}main{padding:16px}}
</style></head><body><nav id="nav"></nav><main id="main">Loading…</main><div id="toast" role="status"></div>
<script>
`;
const PAGE = HEAD + body(clientBase) + body(clientExtra) + body(clientSim) + "</script></body></html>";

// ---------------- BACKEND ----------------
function send(res, code, text, kind = "application/json") {
  const data = Buffer.from(text, "utf8");
  res.writeHead(code, { "Content-Type": kind + "; charset=utf-8", "Content-Length": data.length });
  res.end(data);
}

function appGet(req, res) {
  if (req.url === "/") return send(res, 200, PAGE, "text/html");
  if (req.url !== "/api/data") return send(res, 404, "{}");
  const alerts = q("SELECT * FROM alerts ORDER BY id").map(r => Object.assign(JSON.parse(r.data), { status: r.status }));
  send(res, 200, JSON.stringify({
    alerts, notes: q("SELECT * FROM notes ORDER BY ts"),
    events: q("SELECT ts,user,type,outcome,ip,detail FROM events ORDER BY ts DESC"),
  }));
}

function appPost(req, res, raw) {
  try {
    if (req.url !== "/api/update" || req.headers["content-type"] !== "application/json") throw new Error();
    const b = JSON.parse(raw.slice(0, 4000));
    if (!b || typeof b.id === "undefined" || !q("SELECT 1 FROM alerts WHERE id=?", [b.id]).length) throw new Error();
    let text;
    if (STATUSES.includes(b.status)) {
      q("UPDATE alerts SET status=? WHERE id=?", [b.status, b.id]);
      text = "Status changed to " + b.status;
    } else {
      if (typeof b.note === "undefined") throw new Error();
      text = String(b.note).trim().slice(0, 500);
    }
    q("INSERT INTO notes(alert,ts,text) VALUES(?,?,?)", [b.id, nowSec(), text]);
    send(res, 200, "{}");
  } catch (e) {
    send(res, 400, "{}");
  }
}

// ---------------- LIVE DEMO LOGIN ----------------
function refresh() {
  const old = {};
  for (const r of q("SELECT * FROM alerts")) {
    const a = JSON.parse(r.data);
    old[a.kind + "|" + a.user] = [a.id, r.status];
  }
  q("DELETE FROM alerts");
  analyse();
  const rows = q("SELECT data FROM alerts");
  q("DELETE FROM alerts");
  const ids = Object.values(old).map(v => parseInt(v[0].slice(3), 10));
  let last = ids.length ? Math.max(...ids) : 0;
  for (const r of rows) {
    const a = JSON.parse(r.data);
    const key = a.kind + "|" + a.user;
    let status;
    if (key in old) { a.id = old[key][0]; status = old[key][1]; }
    else { last += 1; a.id = "CG-" + String(last).padStart(3, "0"); status = "Open"; }
    q("INSERT INTO alerts VALUES(?,?,?)", [a.id, JSON.stringify(a), status]);
  }
}

const LOGIN = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Demo login</title>
<body style="background:#07101f;color:#e8f0fc;font:16px system-ui;max-width:320px;margin:60px auto;padding:16px">
<h2>Demo login</h2><p>User: <b>guest</b> &nbsp; Correct password: <b>demo123</b></p>
<input id="p" type="password" placeholder="Password" style="padding:10px;width:100%;box-sizing:border-box">
<p><button onclick="send()" style="padding:10px 20px">Sign in</button></p><p id="out"></p>
<p><a href="/" target="_blank" style="color:#22d3ee">Open dashboard</a></p>
<script>
async function send(){
const r=await fetch("/api/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:p.value})});
out.textContent=(await r.json()).message;p.value=""}
p.onkeydown=e=>{if(e.key==="Enter")send()};
</script>`;

function liveGet(req, res) {
  if (req.url === "/login") return send(res, 200, LOGIN, "text/html");
  appGet(req, res);
}

function livePost(req, res, raw) {
  if (req.url !== "/api/login") return appPost(req, res, raw);
  if (req.headers["content-type"] !== "application/json") return send(res, 400, "{}");
  const b = JSON.parse(raw.slice(0, 1000));
  const ok = b.password === "demo123";
  add_event(nowSec(), "guest", "Login", ok ? "Success" : "Failed",
    req.socket.remoteAddress, ok ? "Live demo sign-in" : "Wrong password", { new_ip: true });
  refresh();
  let message = ok ? "Signed in." : "Wrong password.";
  for (const r of q("SELECT data FROM alerts")) {
    const a = JSON.parse(r.data);
    if (a.user === "guest") message += " Alert " + a.id + ": risk " + a.score + " (" + a.severity + ").";
  }
  send(res, 200, JSON.stringify({ message }));
}

// ---------------- LIVE ATTACK SIMULATOR ----------------
// (Python's LOCK is unnecessary: node:sqlite calls are synchronous on one thread.)
const sleep = ms => new Promise(r => setTimeout(r, ms));
const sync = refresh; // identical logic in the original (sync == refresh)

async function attack(kind) {
  const user = "target" + (Math.floor(Date.now() / 1000) % 10000), ip = "203.0.113.99";
  const steps = { login: 16, data: 5, perm: 1 }[kind];
  for (let i = 0; i < steps; i++) {
    const now = nowSec();
    if (kind === "login") {
      const ok = i === steps - 1;
      add_event(now, user, "Login", ok ? "Success" : "Failed", ip,
        ok ? "SIMULATED sign-in" : "SIMULATED wrong password", { new_ip: true });
    } else if (kind === "data") {
      add_event(now, user, "Data export", "Success", ip, "SIMULATED export of 2,000 records",
        { records: 2000, usual: 400, sensitive: true, after_hours: true });
    } else {
      add_event(now, user, "Permission change", "Success", ip, "SIMULATED role change to admin",
        { role: "admin", ticket: null, self_made: true });
    }
    sync();
    await sleep(800);
  }
}

function simPost(req, res, raw) {
  if (req.url !== "/api/simulate") return livePost(req, res, raw);
  let kind = null;
  try {
    if (req.headers["content-type"] === "application/json") kind = JSON.parse(raw.slice(0, 200)).kind;
  } catch (e) {}
  if (!["login", "data", "perm"].includes(kind)) return send(res, 400, "{}");
  attack(kind).catch(console.error);
  send(res, 200, "{}");
}

const simGet = liveGet;

// ---------------- MAIN ----------------
function readBody(req) {
  return new Promise(resolve => {
    const chunks = [];
    req.on("data", c => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

seed();
http.createServer(async (req, res) => {
  try {
    if (req.method === "GET") return simGet(req, res);
    if (req.method === "POST") return simPost(req, res, await readBody(req));
    send(res, 501, "{}");
  } catch (e) {
    console.error(e);
    send(res, 500, "{}");
  }
}).listen(8000, "127.0.0.1", () => {
  console.log("CyberGuard AI running at http://127.0.0.1:8000  (Ctrl+C to stop)");
});