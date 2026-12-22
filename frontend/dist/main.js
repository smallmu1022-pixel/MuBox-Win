const $ = (id) => document.getElementById(id);
const App = () => window.go.main.App;
let nodes = [];
let settings = null;
let selectedName = "";

function fmtBytes(n) {
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}

async function saveSettings() {
  const st = await App().SaveSettings(settings);
  if (st.message) $("message").textContent = st.message;
  renderStatus(st);
}

function renderStatus(st) {
  $("status").textContent = st.connected
    ? `已连接：${st.nodeName}（${st.activeMode === "smart" ? "智能分流" : "全局代理"}）`
    : "未连接";
  $("chainLine").textContent = st.chainText || "";
  $("trafficLine").textContent =
    `今日代理流量 ↑${fmtBytes(st.trafficUp)} ↓${fmtBytes(st.trafficDown)}`;
  $("modeGlobal").classList.toggle("active", settings && settings.mode === "global");
  $("modeSmart").classList.toggle("active", settings && settings.mode === "smart");
  if (!st.kernelBuiltIn) {
    $("message").textContent = "注意：此构建未包含 sing-box 内核，连接会明确报错。";
  }
}

function renderNodes() {
  const groups = new Map();
  nodes.forEach((n, i) => {
    const key = n.source || "手动导入";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push([n, i]);
  });
  const wrap = $("nodeGroups");
  wrap.innerHTML = "";
  for (const [source, items] of groups) {
    const h = document.createElement("h3");
    h.textContent = source;
    wrap.appendChild(h);
    const ul = document.createElement("ul");
    ul.className = "nodeList";
    for (const [n, i] of items) {
      const li = document.createElement("li");
      if (n.name === selectedName) li.classList.add("selected");
      const label = document.createElement("span");
      label.textContent = `${n.name} · ${n.protocol} · ${n.server}:${n.port}`;
      label.onclick = async () => {
        selectedName = n.name;
        renderStatus(await App().SelectNode(i));
        renderNodes();
        const d = await App().NodeDetail(i);
        $("nodeDetail").textContent =
          `详情：${d.protocol} ${d.server}:${d.port} 安全=${d.security || "无"} SNI=${d.sni || "-"} 传输=${d.transport} ${d.flow || ""} ${d.account}`;
      };
      const frontLabel = document.createElement("label");
      const frontBox = document.createElement("input");
      frontBox.type = "checkbox";
      frontBox.checked = settings.chainFronts.includes(n.name);
      frontBox.onchange = async () => {
        if (frontBox.checked) settings.chainFronts.push(n.name);
        else settings.chainFronts = settings.chainFronts.filter((x) => x !== n.name);
        await saveSettings();
      };
      frontLabel.append(frontBox, document.createTextNode(" 前置"));
      const latBtn = document.createElement("button");
      latBtn.textContent = "测速";
      latBtn.onclick = async () => {
        latBtn.textContent = "…";
        const ms = await App().TCPLatency(i);
        latBtn.textContent = ms < 0 ? "超时" : ms + "ms";
      };
      const delBtn = document.createElement("button");
      delBtn.textContent = "删除";
      delBtn.onclick = async () => { renderStatus(await App().DeleteNode(i)); refresh(); };
      li.append(label, frontLabel, latBtn, delBtn);
      ul.appendChild(li);
    }
    wrap.appendChild(ul);
  }
  const sel = $("exitNodeSelect");
  sel.innerHTML = "";
  nodes.forEach((n) => {
    const opt = document.createElement("option");
    opt.value = n.name;
    opt.textContent = n.name;
    sel.appendChild(opt);
  });
}

function renderProcessRules() {
  const ul = $("processRules");
  ul.innerHTML = "";
  const add = (text, onRemove) => {
    const li = document.createElement("li");
    li.textContent = text + " ";
    const btn = document.createElement("button");
    btn.textContent = "移除";
    btn.onclick = async () => { onRemove(); await saveSettings(); renderProcessRules(); };
    li.appendChild(btn);
    ul.appendChild(li);
  };
  settings.directProcesses.forEach((p) =>
    add(`${p} → 直连（本地 IP）`, () => {
      settings.directProcesses = settings.directProcesses.filter((x) => x !== p);
    }));
  settings.processExits.forEach((e) =>
    add(`${e.process} → 指定出口 ${e.nodeName}`, () => {
      settings.processExits = settings.processExits.filter((x) => x.process !== e.process);
    }));
}

function syncSettingsUI() {
  $("rsCn").checked = !!settings.ruleSets["cn"];
  $("rsPrivate").checked = !!settings.ruleSets["private"];
  $("rsGeo").checked = !!settings.ruleSets["geolocation-!cn"];
  $("rsAds").checked = !!settings.ruleSets["ads"];
  $("blockQuic").checked = !!settings.blockQuic;
  $("runningLog").checked = !!settings.runningLog;
}

async function refresh() {
  nodes = await App().ListNodes();
  settings = await App().GetSettings();
  if (!settings.chainFronts) settings.chainFronts = [];
  if (!settings.directProcesses) settings.directProcesses = [];
  if (!settings.processExits) settings.processExits = [];
  if (!settings.ruleSets) settings.ruleSets = {};
  const st = await App().GetStatus();
  if (!selectedName && st.nodeName) selectedName = st.nodeName;
  renderStatus(st);
  renderNodes();
  renderProcessRules();
  syncSettingsUI();
}

function showImport(res) {
  let msg = `导入 ${res.added} 个节点，过滤信息节点 ${res.skipped} 个，共 ${res.total} 个。`;
  if (res.errors && res.errors.length) msg += " 错误：" + res.errors.join("；");
  $("message").textContent = msg;
}

$("importBtn").onclick = async () => { showImport(await App().ImportText($("importText").value)); refresh(); };
$("subBtn").onclick = async () => { showImport(await App().FetchSubscription($("subUrl").value)); refresh(); };
$("connectBtn").onclick = async () => { const st = await App().Connect(); $("message").textContent = st.message; refresh(); };
$("disconnectBtn").onclick = async () => { const st = await App().Disconnect(); $("message").textContent = st.message; refresh(); };
$("reconnectBtn").onclick = async () => { const st = await App().Reconnect(); $("message").textContent = st.message; refresh(); };
$("exitIpBtn").onclick = async () => {
  $("exitIp").textContent = "查询中…";
  $("exitIp").textContent = "出口 IP：" + await App().ExitIP();
};
$("modeGlobal").onclick = async () => { settings.mode = "global"; await saveSettings(); };
$("modeSmart").onclick = async () => { settings.mode = "smart"; await saveSettings(); };

$("refreshProcesses").onclick = async () => {
  const names = await App().ListProcesses();
  const dl = $("processList");
  dl.innerHTML = "";
  names.forEach((n) => {
    const opt = document.createElement("option");
    opt.value = n;
    dl.appendChild(opt);
  });
  $("message").textContent = names.length ? `已列出 ${names.length} 个进程，输入框可选择` : "进程列表为空，请手动输入进程名";
};
$("addDirect").onclick = async () => {
  const p = $("processName").value.trim().toLowerCase();
  if (!p) return;
  settings.processExits = settings.processExits.filter((x) => x.process !== p);
  if (!settings.directProcesses.includes(p)) settings.directProcesses.push(p);
  await saveSettings(); renderProcessRules();
};
$("addPinned").onclick = async () => {
  const p = $("processName").value.trim().toLowerCase();
  const nodeName = $("exitNodeSelect").value;
  if (!p || !nodeName) return;
  settings.directProcesses = settings.directProcesses.filter((x) => x !== p);
  settings.processExits = settings.processExits.filter((x) => x.process !== p);
  settings.processExits.push({ process: p, nodeName });
  await saveSettings(); renderProcessRules();
};

const rsBind = (id, key) => {
  $(id).onchange = async () => { settings.ruleSets[key] = $(id).checked; await saveSettings(); };
};
rsBind("rsCn", "cn"); rsBind("rsPrivate", "private");
rsBind("rsGeo", "geolocation-!cn"); rsBind("rsAds", "ads");
$("blockQuic").onchange = async () => { settings.blockQuic = $("blockQuic").checked; await saveSettings(); };
$("runningLog").onchange = async () => { settings.runningLog = $("runningLog").checked; await saveSettings(); };

$("exportBackup").onclick = async () => {
  const text = await App().ExportBackup();
  const blob = new Blob([text], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mubox-backup.json";
  a.click();
  URL.revokeObjectURL(a.href);
  $("message").textContent = "备份已导出（仅节点与订阅）";
};
$("importBackupBtn").onclick = async () => {
  showImport(await App().ImportBackup($("backupText").value));
  refresh();
};
$("showLog").onclick = async () => { $("logView").textContent = await App().GetRunningLog(); };

refresh();
setInterval(async () => { renderStatus(await App().GetStatus()); }, 5000);
