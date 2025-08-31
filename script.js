// Front-end for the static UI — now with SSE for realtime updates + stats API for chart/summary.

// use the same host the page is loaded from (works for 127.0.0.1, localhost, LAN IP)
const API_BASE = `${location.protocol}//${location.hostname}:5000`;
const startBtn = document.getElementById("startBtn");
const stopBtn = document.getElementById("stopBtn");
const alertsContainer = document.getElementById("alertsContainer");
const logsContainer = document.getElementById("logsContainer");
const thresholdInput = document.getElementById("thresholdInput");
const windowInput = document.getElementById("windowInput");
const autoBlockToggle = document.getElementById("autoBlockToggle");
const statTotal = document.getElementById("statTotal");
const statDistinct = document.getElementById("statDistinct");
const statAlerts = document.getElementById("statAlerts");
const refreshUiBtn = document.getElementById("refreshUiBtn");
const exportLogsBtn = document.getElementById("exportLogsBtn");

let usingBackend = true;
let eventSource = null;
let statsTimer = null;
let restPollTimer = null;



let sseLastSeen = 0;              // ms timestamp of last SSE message
let backfillTimer = null;         // interval for fallback polling


console.log("script.js loaded, API_BASE =", API_BASE);


// chart globals (if you added the chart)
let trafficChart = null;
const TRAFFIC_WINDOW_SEC = 120;  // 10 minutes in stats view
const TRAFFIC_STEP_SEC   = 5;

const LOG_DOM_LIMIT = 250;
const ALERT_DOM_LIMIT = 100;

async function checkBackend(){
  try{
    const r = await fetch(API_BASE + "/health", {cache:"no-cache"});
    usingBackend = r.ok;
  }catch{ usingBackend = false; }
}
checkBackend();

// ---------- Render helpers (append-only with caps) ----------
let lastAlertTime = 0;
function showAlerts(list){
  if (!list || !list.length){
    if (!alertsContainer.children.length){
      alertsContainer.classList.add("empty");
      alertsContainer.textContent = "No alerts yet";
    }
    return;
  }
  alertsContainer.classList.remove("empty");
  for (const a of list){
    if (a.time > lastAlertTime){
      const el = document.createElement("div");
      el.className = "alertEntry";
      el.innerHTML = `
        <div>
          <div class="ip">${a.ip}</div>
          <div class="meta">${a.msg} • ${new Date(a.time*1000).toLocaleTimeString()}</div>
        </div>
        <div><button class="btn small" onclick="blockIp('${a.ip}')">Block</button></div>`;
      alertsContainer.prepend(el);
      lastAlertTime = a.time;
      while (alertsContainer.childElementCount > ALERT_DOM_LIMIT) alertsContainer.removeChild(alertsContainer.lastChild);
    }
  }
}

let lastLogTime = 0;
function showLogs(list){
  if (!list || !list.length){
    if (!logsContainer.children.length){
      logsContainer.classList.add("empty");
      logsContainer.textContent = "No logs yet";
    }
    return;
  }
  logsContainer.classList.remove("empty");
  if (logsContainer.textContent === "No logs yet") logsContainer.textContent = ""; // clear placeholder
  for (const l of list){
    if (l.time > lastLogTime){
      const el = document.createElement("div");
      el.className = "alertEntry";
      el.innerHTML = `
        <div>
          <div class="ip">${l.src}</div>
          <div class="meta">${l.proto || ""} ${l.path || ""} • ${new Date(l.time*1000).toLocaleTimeString()} → ${l.dst || ""}</div>
        </div>`;
      logsContainer.prepend(el);
      lastLogTime = l.time;
      while (logsContainer.childElementCount > LOG_DOM_LIMIT) logsContainer.removeChild(logsContainer.lastChild);
    }
  }
}

function ensureTrafficChart() {
  if (trafficChart) return trafficChart;
  const el = document.getElementById("trafficChart");
  if (!el) return null;
  const ctx = el.getContext("2d");

  trafficChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: [],
      datasets: [{
        label: "Packets / 5s",
        data: [],
        borderColor: "#7c3aed",
        backgroundColor: "rgba(124,58,237,.12)",
        borderWidth: 2,
        tension: 0.25,
        pointRadius: 0
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,   // IMPORTANT with the wrapper
      animation: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          ticks: { maxTicksLimit: 7, color: "#6b7280" },
          grid:  { color: "#e5e7eb" }
        },
        y: {
          beginAtZero: true,
          grace: "10%",
          ticks: { color: "#6b7280" },
          grid:  { color: "#e5e7eb" }
        }
      }
    }
  });
  return trafficChart;
}

function renderStats(stats){
  // chart
  const chart = ensureTrafficChart();
  if (chart && stats.series){
    chart.data.labels = stats.series.map(p => new Date(p.t*1000).toLocaleTimeString());
    chart.data.datasets[0].data = stats.series.map(p => p.count);
    chart.update("none");
  }
  // summary
  statTotal.textContent    = (stats.total ?? 0).toString();
  statDistinct.textContent = (stats.distinct_ips ?? 0).toString();
  statAlerts.textContent   = (stats.alerts_count ?? 0).toString();
}

async function pollStats(){
  if (!usingBackend) return;
  try{
    const r = await fetch(`${API_BASE}/stats?range=${TRAFFIC_WINDOW_SEC}&step=${TRAFFIC_STEP_SEC}`, {cache:"no-cache"});
    const stats = await r.json();
    renderStats(stats);
  }catch(e){ console.warn("stats error", e); }
}

function connectSSE(){
  if (!usingBackend) return;
  if (!("EventSource" in window)){ console.warn("SSE unsupported; using REST backfill."); return; }

  if (eventSource) eventSource.close();
  eventSource = new EventSource(API_BASE + "/stream");

  eventSource.onmessage = (ev)=>{
    sseLastSeen = Date.now();
    try{
      const msg = JSON.parse(ev.data);
      if (msg.type === "log")   { showLogs([msg.data]); }
      else if (msg.type === "alert"){ showAlerts([msg.data]); }
      // "ping" is ignored
    }catch(_){} // ignore parse issues/heartbeats
  };

  eventSource.onerror = ()=>{
    console.warn("SSE error; will retry");
    try{ eventSource.close(); }catch(_){}
    setTimeout(connectSSE, 2000);
  };

  // Start a small watchdog that backfills if SSE is quiet
  if (backfillTimer) clearInterval(backfillTimer);
  backfillTimer = setInterval(()=>{
    const idleMs = Date.now() - sseLastSeen;
    if (idleMs > 8000) backfillOnce();   // no SSE data for 8s → REST backfill
  }, 4000);
}


// ---------- API actions ----------
async function startMonitor(){
  const payload = {
    threshold: Number(thresholdInput.value||50),
    window:    Number(windowInput.value||60),
    auto_block: !!autoBlockToggle.checked
  };
  if (!usingBackend){ alert("Backend not available"); return; }
  const r = await fetch(API_BASE + "/start", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(payload)});
  if (!r.ok){ alert("Failed to start: " + r.statusText); return; }
  startRestPoll();   // <-- start REST fallback
  connectSSE();
  if (statsTimer) clearInterval(statsTimer);
  statsTimer = setInterval(pollStats, 5000);
  pollStats();
}

async function stopMonitor(){
  if (eventSource) { try{ eventSource.close(); }catch(_){ } eventSource = null; }
  if (statsTimer) { clearInterval(statsTimer); statsTimer = null; }
  await fetch(API_BASE + "/stop", {method:"POST"});
  stopRestPoll();

}

async function blockIp(ip){
  if (!confirm(`Block IP ${ip}?`)) return;
  const r = await fetch(API_BASE + "/block", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({ip})});
  alert(r.ok ? "Block request sent" : "Block failed");
}

// export logs (unchanged)
exportLogsBtn.onclick = function(){
  fetch(API_BASE + "/logs").then(r=>r.json()).then(logs=>{
    const rows = logs.map(l=>({time:new Date(l.time*1000).toLocaleString(), src:l.src, dst:l.dst||"", proto:l.proto||"", path:l.path||""}));
    const ws = XLSX.utils.json_to_sheet(rows);
    const wb = XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb, ws, "logs");
    XLSX.writeFile(wb, "network_logs.xlsx");
  });
};

// wire up
startBtn.onclick = startMonitor;
stopBtn.onclick  = stopMonitor;
refreshUiBtn.onclick = pollStats;

// init
(async function init(){
  await checkBackend();
  if (usingBackend){ pollStats(); statsTimer = setInterval(pollStats, 5000); }
})();

async function pullLogsOnce() {
  try {
    // get alerts (in-memory) + recent logs from DB for robustness
    const [aRes, lRes] = await Promise.all([
      fetch(API_BASE + "/alerts",      { cache:"no-cache" }),
      fetch(`${API_BASE}/logs_recent?limit=200&since=600`, { cache:"no-cache" }) // last 10 min
    ]);
    const alerts = await aRes.json();
    let logs     = await lRes.json();  // newest first from DB

    // show oldest -> newest so our lastLogTime increases correctly
    logs = logs.reverse();

    // if you want, trim to last 150 to keep DOM light
    if (logs.length > 150) logs = logs.slice(-150);

    showAlerts(alerts);
    showLogs(logs);
  } catch (e) {
    console.warn("pullLogsOnce error", e);
  }
}


function startRestPoll() {
  if (restPollTimer) clearInterval(restPollTimer);
  restPollTimer = setInterval(pullLogsOnce, 3000);
  pullLogsOnce(); // immediate
}
function stopRestPoll() {
  if (restPollTimer) { clearInterval(restPollTimer); restPollTimer = null; }
}
