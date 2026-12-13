from flask import Blueprint, Response
from app.auth import require_role

bp = Blueprint("dashboard", __name__)

PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>SOAR Dashboard</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#0f172a;color:#e2e8f0;margin:0;padding:24px}
h1{margin:0 0 4px}.sub{color:#94a3b8;margin-bottom:20px;font-size:14px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin-bottom:20px}
.card{background:#1e293b;border-radius:10px;padding:16px 22px;min-width:130px}
.card b{display:block;font-size:30px}.card span{color:#94a3b8;font-size:13px}
.row{display:flex;gap:20px;flex-wrap:wrap}
.panel{background:#1e293b;border-radius:10px;padding:16px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #334155}
th{color:#94a3b8;font-weight:600}
.b{padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.critical{background:#dc2626}.high{background:#ea580c}.medium{background:#ca8a04}.low{background:#2563eb}.info{background:#64748b}
</style></head><body>
<div id="login" style="display:none;position:fixed;inset:0;background:#0f172af2;align-items:center;justify-content:center;z-index:9"><div class="panel" style="width:300px"><h3 style="margin:0 0 12px">Sign in</h3><input id="lu" placeholder="username (admin or viewer)" style="width:100%;margin-bottom:8px;padding:8px;box-sizing:border-box"><input id="lp" type="password" placeholder="password" style="width:100%;margin-bottom:8px;padding:8px;box-sizing:border-box"><button onclick="doLogin()" style="width:100%;padding:8px;cursor:pointer">Login</button><div id="lerr" style="color:#f87171;margin-top:8px;font-size:13px"></div></div></div><h1>SOAR Dashboard</h1><div class="sub" id="upd">loading...</div><button onclick="logout()" style="position:absolute;top:24px;right:24px;padding:8px 16px;cursor:pointer">Logout</button>
<div class="cards">
<div class="card"><b id="c_total">0</b><span>Total</span></div>
<div class="card"><b id="c_critical">0</b><span>Critical</span></div>
<div class="card"><b id="c_high">0</b><span>High</span></div>
<div class="card"><b id="c_medium">0</b><span>Medium</span></div>
<div class="card"><b id="c_low">0</b><span>Low</span></div>
</div>
<div class="row">
<div class="panel" style="width:320px"><canvas id="chart"></canvas></div>
<div class="panel" style="flex:1;min-width:500px;overflow-x:auto">
<table><thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Rule</th><th>Agent</th><th>Title</th><th>Status</th><th>Ticket</th></tr></thead>
<tbody id="rows"></tbody></table></div></div><div class="panel" style="margin-top:20px"><h3 style="margin:0 0 10px">Playbook activity</h3><table><thead><tr><th>Time</th><th>Playbook</th><th>Action</th><th>Detail</th></tr></thead><tbody id="pbrows"></tbody></table></div>
<script>
const SEV=["critical","high","medium","low","info"];
const COL={critical:"#dc2626",high:"#ea580c",medium:"#ca8a04",low:"#2563eb",info:"#64748b"};
let chart=null;
function td(text){const e=document.createElement("td");e.textContent=text==null?"-":text;return e}
async function load(){
  const r=await api("/api/incidents?limit=200");const d=await r.json();
  const inc=d.incidents;const cnt={};SEV.forEach(s=>cnt[s]=0);
  inc.forEach(i=>{if(cnt[i.severity]!==undefined)cnt[i.severity]++});
  document.getElementById("c_total").textContent=inc.length;
  ["critical","high","medium","low"].forEach(s=>document.getElementById("c_"+s).textContent=cnt[s]);
  const vals=SEV.map(s=>cnt[s]);
  if(!chart){chart=new Chart(document.getElementById("chart"),{type:"doughnut",
    data:{labels:SEV,datasets:[{data:vals,backgroundColor:SEV.map(s=>COL[s])}]},
    options:{plugins:{legend:{labels:{color:"#e2e8f0"}}}}})}
  else{chart.data.datasets[0].data=vals;chart.update()}
  const tb=document.getElementById("rows");tb.innerHTML="";
  inc.slice(0,20).forEach(i=>{
    const tr=document.createElement("tr");
    tr.appendChild(td((i.created_at||"").replace("T"," ")));
    const s=document.createElement("td");const b=document.createElement("span");
    b.className="b "+i.severity;b.textContent=i.severity;s.appendChild(b);tr.appendChild(s);
    tr.appendChild(td(i.category));tr.appendChild(td(i.rule_id));
    tr.appendChild(td(i.agent_name));tr.appendChild(td((i.title||"").slice(0,70)));
    tr.appendChild(td(i.status));tr.appendChild(td(i.jira_ticket_key));tb.appendChild(tr)});
  document.getElementById("upd").textContent="Updated "+new Date().toLocaleTimeString()+" - auto-refresh 15s";
}
async function loadPb(){const r=await api("/api/playbooks/log");const d=await r.json();const tb=document.getElementById("pbrows");tb.innerHTML="";d.forEach(e=>{const tr=document.createElement("tr");[e.time,e.playbook,e.action,(e.detail||"").slice(0,90)].forEach(v=>tr.appendChild(td(v)));tb.appendChild(tr)})}function logout(){sessionStorage.removeItem("tok");location.reload()}let TOKEN=sessionStorage.getItem("tok")||"";async function api(u){const r=await fetch(u,{headers:{Authorization:"Bearer "+TOKEN}});if(r.status==401||r.status==422){document.getElementById("login").style.display="flex";throw new Error("auth")}return r}async function doLogin(){const r=await fetch("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username:document.getElementById("lu").value,password:document.getElementById("lp").value})});if(r.ok){TOKEN=(await r.json()).access_token;sessionStorage.setItem("tok",TOKEN);document.getElementById("login").style.display="none";load().catch(()=>{});loadPb().catch(()=>{})}else{document.getElementById("lerr").textContent="Invalid login"}}load().catch(()=>{});loadPb().catch(()=>{});setInterval(()=>load().catch(()=>{}),15000);setInterval(()=>loadPb().catch(()=>{}),15000);
</script></body></html>"""


@bp.route("/dashboard")
def dashboard():
    return Response(PAGE, mimetype="text/html")



import json as _json
import os as _os


@bp.route("/api/playbooks/log")
@require_role("admin", "viewer")
def playbook_log():
    path = _os.path.join(_os.path.dirname(__file__), "..", "..", "..", "playbook_log.jsonl")
    rows = []
    if _os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for line in fh.read().splitlines()[-30:]:
                try:
                    rows.append(_json.loads(line))
                except Exception:
                    pass
    rows.reverse()
    return Response(_json.dumps(rows), mimetype="application/json")


