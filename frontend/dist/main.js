"use strict";
const $ = (id) => document.getElementById(id);
const App = () => window.go.main.App;

let nodes = [];
let groups = [];
let settings = null;
let status = null;
let connecting = false;
let testing = false;
let lastStatusMessage = "";
let lastExitIp = "";
let fullLog = "";
let processFilter = "all";
let connectedSinceMs = 0;
const collapsedGroups = new Set();
const delayEls = new Map(); // node id -> 延迟文本元素（测速进度实时更新）

function setMessage(text) { $("message").textContent = text || ""; }
function errText(e) { return (e && e.message) ? e.message : String(e); }
async function run(fn) {
  try { await fn(); } catch (e) { setMessage("操作失败：" + errText(e)); }
}
function hasMethod(name) {
  try { return !!(window.go && window.go.main && window.go.main.App && typeof window.go.main.App[name] === "function"); }
  catch (e) { return false; }
}

function fmtBytes(n) {
  n = Number(n) || 0;
  if (n < 1024) return n + " B";
  if (n < 1048576) return (n / 1024).toFixed(1) + " KB";
  if (n < 1073741824) return (n / 1048576).toFixed(1) + " MB";
  return (n / 1073741824).toFixed(2) + " GB";
}
function fmtSpeed(n) { return fmtBytes(n) + "/s"; }
function delayText(ms) {
  if (ms > 0) return ms + " ms";
  if (ms < 0) return "超时";
  return "未测";
}
function showResult(res) {
  if (!res) return;
  const parts = [];
  if (res.message) parts.push(res.message);
  if (typeof res.added === "number") {
    parts.push("新增 " + res.added + " 个，过滤 " + (res.skipped || 0) + " 个，共 " + (res.total || 0) + " 个。");
  }
  if (res.errors && res.errors.length) parts.push("错误：" + res.errors.join("；"));
  if (parts.length) setMessage(parts.join(" "));
}

/* ---------- settings 默认值防御（后端缺字段时补默认，不假装已接通） ---------- */
function normalizeSettings(s) {
  s = s || {};
  const bool = (v, dflt) => (typeof v === "boolean" ? v : dflt);
  const num = (v, dflt) => (typeof v === "number" && isFinite(v) && v > 0 ? v : dflt);
  const str = (v, dflt) => (typeof v === "string" && v.trim() ? v : dflt);
  s.mode = s.mode === "smart" ? "smart" : "global";
  if (!Array.isArray(s.chainFronts)) s.chainFronts = [];
  if (!Array.isArray(s.directProcesses)) s.directProcesses = [];
  if (!Array.isArray(s.processExits)) s.processExits = [];
  s.blockQuic = bool(s.blockQuic, true);
  s.runningLog = bool(s.runningLog, false);
  s.followSystem = bool(s.followSystem, true);
  s.hideExitIp = bool(s.hideExitIp, false);
  s.autoConnect = bool(s.autoConnect, false);
  s.closeToTray = bool(s.closeToTray, true);
  s.trayShowSpeed = bool(s.trayShowSpeed, false);
  s.proxyPort = num(s.proxyPort, 2080);
  s.allowLan = bool(s.allowLan, false);
  s.latencyConcurrency = num(s.latencyConcurrency, 10);
  s.latencyTimeout = num(s.latencyTimeout, 5000);
  s.defaultRule = ["direct", "proxy", "block"].includes(s.defaultRule) ? s.defaultRule : "proxy";
  s.bypassLan = bool(s.bypassLan, true);
  s.localDns = str(s.localDns, "https://223.5.5.5/dns-query");
  s.remoteDns = str(s.remoteDns, "https://1.1.1.1/dns-query");
  s.dnsCache = bool(s.dnsCache, true);
  s.ruleSetAutoUpdate = bool(s.ruleSetAutoUpdate, true);
  s.ruleSetUpdateInterval = num(s.ruleSetUpdateInterval, 1440);
  s.autoCheckUpdate = bool(s.autoCheckUpdate, true);
  // 规则集五件套；兼容旧 cn 键：新键缺失时 geosite-cn / geoip-cn 同取 cn 值
  const rs = (s.ruleSets && typeof s.ruleSets === "object") ? s.ruleSets : {};
  const oldCn = typeof rs["cn"] === "boolean" ? rs["cn"] : true;
  s.ruleSets = {
    "geosite-cn": bool(rs["geosite-cn"], oldCn),
    "geoip-cn": bool(rs["geoip-cn"], oldCn),
    "geolocation-!cn": bool(rs["geolocation-!cn"], true),
    "ads": bool(rs["ads"], true),
    "private": bool(rs["private"], true),
  };
  return s;
}

async function saveSettings() {
  const st = await App().SaveSettings(settings);
  renderStatus(st);
  if (st && st.message) setMessage(st.message);
}

/* ---------- 页面切换 ---------- */
function gotoPage(page) {
  document.querySelectorAll(".navItem").forEach((b) =>
    b.classList.toggle("active", b.dataset.page === page));
  document.querySelectorAll(".page").forEach((p) =>
    p.classList.toggle("active", p.id === "page-" + page));
  closeMenus();
}
document.querySelectorAll(".navItem").forEach((btn) => {
  btn.onclick = () => gotoPage(btn.dataset.page);
});

/* ---------- 跟随系统（侧边栏开关，默认开，关=固定浅色） ---------- */
function applyFollowSystem(follow) {
  $("followSystem").checked = !!follow;
  document.documentElement.classList.toggle("follow-system", !!follow);
  try { window.localStorage.setItem("mubox-follow-system", follow ? "1" : "0"); } catch (e) { /* 忽略 */ }
}
(function initFollowSystem() {
  let follow = true;
  try {
    const saved = window.localStorage.getItem("mubox-follow-system");
    if (saved !== null) follow = saved === "1";
  } catch (e) { /* 本地存储不可用时默认跟随 */ }
  applyFollowSystem(follow);
  $("followSystem").onchange = () => run(async () => {
    applyFollowSystem($("followSystem").checked);
    if (settings) { settings.followSystem = $("followSystem").checked; await saveSettings(); }
  });
})();

/* ---------- 仪表盘 ---------- */
function exitIpDisplay() {
  if (settings && settings.hideExitIp) return "出口 IP：已隐藏";
  return "出口 IP：" + (lastExitIp || "—");
}
function renderStatus(st) {
  if (!st) return;
  status = st;
  const connected = !!st.connected;
  const capsule = $("statusCapsule");
  capsule.textContent = connecting ? "连接中…" : (connected ? "已连接" : "未连接");
  capsule.classList.toggle("on", connected && !connecting);
  capsule.classList.toggle("busy", connecting);
  const mode = (settings && settings.mode) || st.mode || "global";
  $("modeSmart").classList.toggle("active", mode === "smart");
  $("modeGlobal").classList.toggle("active", mode === "global");
  $("routeModeSmart").checked = mode === "smart";
  $("routeModeGlobal").checked = mode === "global";
  $("perAppGlobalHint").hidden = mode !== "global";

  $("nodeCapsuleName").textContent = st.nodeName || "未选择节点";
  const selNode = nodes.find((n) => n.selected) ||
    nodes.find((n) => st.selectedId && n.id === st.selectedId) ||
    nodes.find((n) => st.nodeName && n.name === st.nodeName);
  $("configCapsuleName").textContent = selNode
    ? (selNode.groupName || selNode.source || "自建节点")
    : "—";
  const chain = $("chainLine");
  if (st.chainText) { chain.textContent = st.chainText; chain.hidden = false; }
  else { chain.textContent = ""; chain.hidden = true; }
  if (st.exitIp) lastExitIp = st.exitIp;
  $("exitIpLine").textContent = exitIpDisplay();
  $("hideExitIpBtn").textContent = (settings && settings.hideExitIp) ? "🙈" : "👁";

  const cat = $("catBtn");
  cat.classList.toggle("connected", connected && !connecting);
  cat.classList.toggle("connecting", connecting);
  $("catLabel").textContent = connecting ? "连接中…" : (connected ? "点击断开" : "点击连接");
  // 已连接时长：后端若给 connectedSince 用之，否则前端从首次观察到已连接起计时
  if (connected) {
    const raw = st.connectedSince || st.connectTime || st.connectedAt;
    let since = 0;
    if (typeof raw === "number" && raw > 0) since = raw < 1e12 ? raw * 1000 : raw;
    else if (typeof raw === "string" && raw) { const t = Date.parse(raw); if (!isNaN(t)) since = t; }
    if (since) connectedSinceMs = since;
    else if (!connectedSinceMs) connectedSinceMs = Date.now();
  } else {
    connectedSinceMs = 0;
  }
  $("connDurationRow").hidden = !connected;
  updateConnDuration();

  const traffic = "↓ " + fmtBytes(st.trafficDown) + "  ↑ " + fmtBytes(st.trafficUp);
  $("trafficLine").textContent = traffic;
  $("bottomTraffic").textContent = traffic;
  $("speedLine").textContent = "↓ " + fmtSpeed(st.speedDown) + "  ↑ " + fmtSpeed(st.speedUp);
  $("reconnectBtn").hidden = !(connected && st.activeMode && mode !== st.activeMode);

  // 连接信息 / 流量统计同步
  $("ciStatus").textContent = connected ? "已连接" : "未连接";
  $("ciNode").textContent = st.nodeName || "—";
  $("ciExitIp").textContent = (settings && settings.hideExitIp) ? "已隐藏" : (lastExitIp || "—");
  $("ciUp").textContent = fmtBytes(st.trafficUp);
  $("ciDown").textContent = fmtBytes(st.trafficDown);
  $("tsUp").textContent = fmtBytes(st.trafficUp);
  $("tsDown").textContent = fmtBytes(st.trafficDown);
  $("tsTotal").textContent = fmtBytes((Number(st.trafficUp) || 0) + (Number(st.trafficDown) || 0));

  if (st.kernelBuiltIn === false) {
    setMessage("注意：此构建未包含 sing-box 内核，连接会明确报错。");
  } else if (st.message && st.message !== lastStatusMessage) {
    setMessage(st.message);
  }
  lastStatusMessage = st.message || "";
}

function fmtDuration(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const pad = (x) => String(x).padStart(2, "0");
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  return h > 0 ? pad(h) + ":" + pad(m) + ":" + pad(sec) : pad(m) + ":" + pad(sec);
}
function updateConnDuration() {
  if (connectedSinceMs) $("connDuration").textContent = fmtDuration(Date.now() - connectedSinceMs);
}
setInterval(updateConnDuration, 1000);
$("configCapsule").onclick = () => gotoPage("config");
$("nodeCapsule").onclick = () => gotoPage("nodes");

$("catBtn").onclick = () => run(async () => {
  if (connecting) return;
  connecting = true;
  renderStatus(status || {});
  try {
    const st = (status && status.connected) ? await App().Disconnect() : await App().Connect();
    connecting = false;
    renderStatus(st);
    if (st && st.message) setMessage(st.message);
  } finally {
    connecting = false;
    renderStatus(await App().GetStatus());
  }
});
$("reconnectBtn").onclick = () => run(async () => {
  const st = await App().Reconnect();
  renderStatus(st);
  if (st && st.message) setMessage(st.message);
});
async function refreshExitIp() {
  const res = await App().ExitIP();
  const ip = (res && typeof res === "object") ? (res.ip || res.exitIp || "") : res;
  if (ip) lastExitIp = ip;
  return ip || "";
}
$("exitIpBtn").onclick = () => run(async () => {
  if (!(settings && settings.hideExitIp)) $("exitIpLine").textContent = "出口 IP：查询中…";
  const ip = await refreshExitIp();
  $("exitIpLine").textContent = (settings && settings.hideExitIp)
    ? exitIpDisplay()
    : "出口 IP：" + (ip || "查询失败");
  if (status) renderStatus(status);
});
$("hideExitIpBtn").onclick = () => run(async () => {
  if (!settings) return;
  settings.hideExitIp = !settings.hideExitIp;
  await saveSettings();
  if (status) renderStatus(status);
});
const setMode = (mode) => run(async () => {
  if (!settings || settings.mode === mode) return;
  settings.mode = mode;
  await saveSettings();
  if (status) renderStatus(status);
  if (status && status.connected) setMessage("模式已切换，点仪表盘「重连生效」后生效。");
});
$("modeSmart").onclick = () => setMode("smart");
$("modeGlobal").onclick = () => setMode("global");

$("updateAllSubsBtn").onclick = () => run(async () => {
  if (!window.confirm("更新全部订阅？")) return;
  if (hasMethod("UpdateAllSubscriptions")) {
    setMessage("正在更新全部订阅…");
    showResult(await App().UpdateAllSubscriptions());
  } else {
    const subs = groups.filter((g) => g.kind === "subscription");
    if (!subs.length) { setMessage("没有订阅分组可更新。"); return; }
    if (!hasMethod("UpdateSubscription")) { setMessage("此构建不支持更新订阅。"); return; }
    setMessage("正在逐个更新 " + subs.length + " 个订阅…");
    for (const g of subs) showResult(await App().UpdateSubscription(g.id));
  }
  await refresh();
});
$("homeDelayTestBtn").onclick = () => {
  gotoPage("nodes");
  $("testAllBtn").click();
};

/* ---------- 节点列表 ---------- */
function nodeSummary(n) {
  const parts = [];
  if (n.protocol) parts.push(n.protocol);
  if (n.transport) parts.push(n.transport);
  if (n.security) parts.push(n.security);
  if (n.flow) parts.push(n.flow);
  if (parts.length <= 1 && n.server) parts.push(n.server + ":" + n.port);
  return parts.join(" · ");
}
function delayClass(ms) { return ms > 0 ? "good" : (ms < 0 ? "bad" : "untested"); }
function setDelayEl(el, n) {
  el.className = "nDelay " + delayClass(n.delayMs || 0);
  el.textContent = "";
  if (n.selected) {
    const cur = document.createElement("span");
    cur.className = "cur";
    cur.textContent = "当前 ✓ ";
    el.appendChild(cur);
  }
  el.appendChild(document.createTextNode(delayText(n.delayMs || 0)));
}
function sortNodes(list) {
  if (!$("sortByDelay").checked) return list;
  const rank = (ms) => (ms > 0 ? 0 : (ms === 0 ? 1 : 2)); // 有延迟升序、未测居中、超时沉底
  return list.slice().sort((a, b) => {
    const ra = rank(a.delayMs || 0), rb = rank(b.delayMs || 0);
    if (ra !== rb) return ra - rb;
    return (a.delayMs || 0) - (b.delayMs || 0);
  });
}

function renderNodes() {
  delayEls.clear();
  const wrap = $("nodeGroups");
  wrap.textContent = "";
  const query = $("nodeSearch").value.trim().toLowerCase();
  const visible = query
    ? nodes.filter((n) => (n.name || "").toLowerCase().includes(query))
    : nodes;
  if (!nodes.length) {
    const p = document.createElement("p");
    p.className = "emptyHint";
    p.textContent = "暂无节点，去「配置管理」添加订阅或导入链接。";
    wrap.appendChild(p);
  } else if (!visible.length) {
    const p = document.createElement("p");
    p.className = "emptyHint";
    p.textContent = "没有名称包含该关键词的节点。";
    wrap.appendChild(p);
  }
  // 分组顺序：优先 ListGroups 的顺序，其余按节点出现顺序
  const order = [];
  const byGroup = new Map();
  const keyOf = (n) => n.groupName || n.source || "自建节点";
  groups.forEach((g) => { if (!byGroup.has(g.name)) { byGroup.set(g.name, []); order.push(g.name); } });
  visible.forEach((n) => {
    const k = keyOf(n);
    if (!byGroup.has(k)) { byGroup.set(k, []); order.push(k); }
    byGroup.get(k).push(n);
  });

  for (const name of order) {
    const items = byGroup.get(name);
    if (!items.length) continue;
    const block = document.createElement("div");
    block.className = "groupBlock" + (collapsedGroups.has(name) ? " collapsed" : "");
    const head = document.createElement("button");
    head.type = "button";
    head.className = "groupHead";
    const caret = document.createElement("span");
    caret.className = "caret";
    caret.textContent = "▼";
    const title = document.createElement("span");
    title.textContent = name;
    const count = document.createElement("span");
    count.className = "groupCount";
    count.textContent = items.length + " 个节点";
    head.append(caret, title, count);
    head.onclick = () => {
      if (collapsedGroups.has(name)) collapsedGroups.delete(name);
      else collapsedGroups.add(name);
      block.classList.toggle("collapsed");
    };
    block.appendChild(head);

    const ul = document.createElement("ul");
    ul.className = "nodeList";
    for (const n of sortNodes(items)) {
      const li = document.createElement("li");
      li.className = "nodeRow" + (n.selected ? " selected" : "") + (n.disabled ? " disabled" : "");
      const nameEl = document.createElement("span");
      nameEl.className = "nName";
      nameEl.textContent = n.name;
      const metaEl = document.createElement("span");
      metaEl.className = "nMeta";
      metaEl.textContent = nodeSummary(n);
      const delayEl = document.createElement("span");
      setDelayEl(delayEl, n);
      if (n.id) delayEls.set(n.id, delayEl);

      const frontLabel = document.createElement("label");
      frontLabel.className = "frontCheck";
      const frontBox = document.createElement("input");
      frontBox.type = "checkbox";
      frontBox.checked = !!(settings && settings.chainFronts.includes(n.name));
      frontBox.disabled = !!n.disabled;
      frontBox.onclick = (ev) => ev.stopPropagation();
      frontBox.onchange = () => run(async () => {
        if (frontBox.checked) { if (!settings.chainFronts.includes(n.name)) settings.chainFronts.push(n.name); }
        else settings.chainFronts = settings.chainFronts.filter((x) => x !== n.name);
        await saveSettings();
      });
      frontLabel.append(frontBox, document.createTextNode("前置"));

      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "smallBtn";
      testBtn.textContent = "测速";
      testBtn.disabled = !!n.disabled;
      testBtn.onclick = (ev) => {
        ev.stopPropagation();
        run(async () => {
          if (!hasMethod("TestNodeDelay")) { setMessage("此构建不支持单节点测速。"); return; }
          testBtn.disabled = true;
          testBtn.textContent = "…";
          try {
            const r = await App().TestNodeDelay(n.id);
            n.delayMs = r.delayMs;
            setDelayEl(delayEl, n);
            if (r.error) setMessage(n.name + "：" + r.error);
          } finally {
            testBtn.disabled = false;
            testBtn.textContent = "测速";
          }
        });
      };

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "smallBtn";
      delBtn.textContent = "删除";
      delBtn.onclick = (ev) => {
        ev.stopPropagation();
        run(async () => {
          if (!window.confirm("删除节点「" + n.name + "」？")) return;
          if (hasMethod("DeleteNodeByID")) renderStatus(await App().DeleteNodeByID(n.id));
          await refresh();
        });
      };

      li.onclick = () => run(async () => {
        if (n.disabled) { setMessage("该分组已禁用，节点不可选。"); return; }
        const st = hasMethod("SelectNodeByID")
          ? await App().SelectNodeByID(n.id)
          : await App().SelectNode(n.index);
        nodes.forEach((x) => { x.selected = (x === n); });
        renderStatus(st);
        renderNodes();
        if (st && st.message) setMessage(st.message);
      });

      li.append(nameEl, metaEl, delayEl, frontLabel, testBtn, delBtn);
      ul.appendChild(li);
    }
    block.appendChild(ul);
    wrap.appendChild(block);
  }

  const sel = $("exitNodeSelect");
  const prev = sel.value;
  sel.textContent = "";
  nodes.filter((n) => !n.disabled).forEach((n) => {
    const opt = document.createElement("option");
    opt.value = n.name;
    opt.textContent = n.name;
    sel.appendChild(opt);
  });
  if (prev) sel.value = prev;
}

$("sortByDelay").onchange = () => renderNodes();
$("nodeSearch").oninput = () => renderNodes();
$("clearDelaysBtn").onclick = () => run(async () => {
  nodes.forEach((n) => { n.delayMs = 0; });
  renderNodes();
  if (hasMethod("ClearDelays")) {
    const st = await App().ClearDelays();
    if (st && typeof st === "object" && "connected" in st) renderStatus(st);
    setMessage("延迟已清空。");
  } else {
    setMessage("延迟显示已清空（后端 ClearDelays 未接通，重启后可能恢复）。");
  }
});

function setProgress(done, total) {
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  $("progressFill").style.width = pct + "%";
  $("progressText").textContent = "测速中 " + done + " / " + total;
}
$("testAllBtn").onclick = () => run(async () => {
  if (testing) return;
  if (!hasMethod("TestAllDelays")) { setMessage("此构建不支持一键测速。"); return; }
  testing = true;
  $("testAllBtn").disabled = true;
  $("testProgress").hidden = false;
  setProgress(0, nodes.filter((n) => !n.disabled).length);
  try {
    const results = await App().TestAllDelays();
    (results || []).forEach((r) => {
      const n = nodes.find((x) => x.id === r.id);
      if (n) n.delayMs = r.delayMs;
    });
    setMessage("测速完成。");
  } finally {
    testing = false;
    $("testAllBtn").disabled = false;
    $("testProgress").hidden = true;
    renderNodes();
  }
});
$("cancelTestBtn").onclick = () => run(async () => {
  if (hasMethod("CancelDelayTest")) await App().CancelDelayTest();
  setMessage("已取消测速。");
});
$("fastestBtn").onclick = () => run(async () => {
  if (!hasMethod("SelectFastest")) { setMessage("此构建不支持选最快。"); return; }
  const st = await App().SelectFastest();
  renderStatus(st);
  if (st && st.message) setMessage(st.message);
  await refresh();
});

// 测速进度事件（Wails runtime 可用时才监听）
try {
  if (window.runtime && typeof window.runtime.EventsOn === "function") {
    window.runtime.EventsOn("delay-progress", (ev) => {
      if (!ev) return;
      if (typeof ev.done === "number" && typeof ev.total === "number") setProgress(ev.done, ev.total);
      const n = nodes.find((x) => x.id === ev.id);
      if (n && typeof ev.delayMs === "number") {
        n.delayMs = ev.delayMs;
        const el = delayEls.get(ev.id);
        if (el) setDelayEl(el, n);
      }
    });
  }
} catch (e) { /* 无事件桥时靠 TestAllDelays 返回值刷新 */ }

/* ---------- 配置管理 ---------- */
function closeMenus() {
  document.querySelectorAll(".menu").forEach((m) => { m.hidden = true; });
}
document.addEventListener("click", (ev) => {
  if (!ev.target.closest(".groupCard")) closeMenus();
});

function fmtUpdatedAt(v) {
  if (!v) return "";
  const d = new Date(v);
  if (isNaN(d.getTime())) return String(v);
  const pad = (x) => String(x).padStart(2, "0");
  return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
    " " + pad(d.getHours()) + ":" + pad(d.getMinutes());
}

function renderGroups() {
  const wrap = $("groupList");
  wrap.textContent = "";
  if (!groups.length) {
    const p = document.createElement("p");
    p.className = "emptyHint";
    p.textContent = "暂无分组，在下方添加订阅或导入链接。";
    wrap.appendChild(p);
    return;
  }
  for (const g of groups) {
    const isSub = g.kind === "subscription";
    const card = document.createElement("div");
    card.className = "card groupCard" + (g.enabled === false ? " disabledGroup" : "");
    const main = document.createElement("div");
    main.className = "gMain";
    const nameEl = document.createElement("div");
    nameEl.className = "gName";
    nameEl.textContent = g.name;
    if (g.enabled === false) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "已禁用";
      nameEl.appendChild(badge);
    }
    main.appendChild(nameEl);
    const metaLines = [];
    if (isSub) {
      const parts = ["订阅"];
      if (g.trafficText) parts.push(g.trafficText);
      if (g.expireText) parts.push("到期 " + g.expireText);
      metaLines.push(parts.join(" · "));
    } else {
      metaLines.push("自建节点 · 剪贴板导入");
    }
    const parts2 = [(g.nodeCount || 0) + " 个节点"];
    const upd = fmtUpdatedAt(g.updatedAt);
    if (upd) parts2.push("更新于 " + upd);
    metaLines.push(parts2.join(" · "));
    metaLines.forEach((line) => {
      const d = document.createElement("div");
      d.className = "gMeta";
      d.textContent = line;
      main.appendChild(d);
    });

    // 编辑表单（订阅分组，菜单点「编辑」展开）
    const editForm = document.createElement("div");
    editForm.className = "editForm";
    editForm.hidden = true;
    const editRow = document.createElement("div");
    editRow.className = "row";
    const editName = document.createElement("input");
    editName.type = "text";
    editName.placeholder = "订阅名称";
    editName.value = g.name || "";
    const editUrl = document.createElement("input");
    editUrl.type = "text";
    editUrl.placeholder = "订阅地址 https://...";
    editUrl.value = g.url || "";
    const saveBtn = document.createElement("button");
    saveBtn.type = "button";
    saveBtn.className = "primaryBtn";
    saveBtn.textContent = "保存";
    saveBtn.onclick = () => run(async () => {
      if (!hasMethod("EditSubscription")) { setMessage("此构建不支持编辑订阅。"); return; }
      showResult(await App().EditSubscription(g.id, editName.value.trim(), editUrl.value.trim()));
      await refresh();
    });
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.textContent = "取消";
    cancelBtn.onclick = () => { editForm.hidden = true; };
    editRow.append(editName, editUrl, saveBtn, cancelBtn);
    editForm.appendChild(editRow);
    main.appendChild(editForm);

    const menuBtn = document.createElement("button");
    menuBtn.type = "button";
    menuBtn.className = "menuBtn";
    menuBtn.textContent = "···";
    menuBtn.setAttribute("aria-label", "分组菜单");
    const menu = document.createElement("div");
    menu.className = "menu";
    menu.hidden = true;
    menuBtn.onclick = (ev) => {
      ev.stopPropagation();
      const willShow = menu.hidden;
      closeMenus();
      menu.hidden = !willShow;
    };

    const addMenuItem = (label, fn, danger) => {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = label;
      if (danger) b.className = "dangerItem";
      b.onclick = () => { menu.hidden = true; run(fn); };
      menu.appendChild(b);
    };

    if (isSub) {
      addMenuItem("更新", async () => {
        if (!hasMethod("UpdateSubscription")) { setMessage("此构建不支持更新订阅。"); return; }
        setMessage("正在更新「" + g.name + "」…");
        showResult(await App().UpdateSubscription(g.id));
        await refresh();
      });
      addMenuItem(g.enabled === false ? "启用" : "禁用", async () => {
        if (!hasMethod("SetGroupEnabled")) { setMessage("此构建不支持禁用分组。"); return; }
        renderStatus(await App().SetGroupEnabled(g.id, g.enabled === false));
        await refresh();
      });
      addMenuItem("编辑", async () => { editForm.hidden = false; editName.focus(); });
      addMenuItem("删除", async () => {
        if (!window.confirm("删除订阅分组「" + g.name + "」及其节点？")) return;
        if (!hasMethod("DeleteGroup")) { setMessage("此构建不支持删除分组。"); return; }
        renderStatus(await App().DeleteGroup(g.id));
        await refresh();
      }, true);
    } else {
      const hint = document.createElement("div");
      hint.className = "menuHint";
      hint.textContent = "自建节点无订阅更新；在「节点列表」逐个删除节点。";
      menu.appendChild(hint);
    }

    card.append(main, menuBtn, menu);
    wrap.appendChild(card);
  }
}

$("addSubBtn").onclick = () => run(async () => {
  const name = $("subName").value.trim();
  const url = $("subUrl").value.trim();
  if (!url) { setMessage("请先填写订阅地址。"); return; }
  if (!hasMethod("AddSubscription")) { setMessage("此构建不支持添加订阅。"); return; }
  setMessage("正在拉取订阅…");
  showResult(await App().AddSubscription(name, url));
  $("subName").value = "";
  $("subUrl").value = "";
  await refresh();
});
$("importBtn").onclick = () => run(async () => {
  const text = $("importText").value.trim();
  if (!text) { setMessage("请先粘贴节点链接。"); return; }
  showResult(await App().ImportText(text));
  $("importText").value = "";
  await refresh();
});

/* ---------- 设置控件绑定（连接与启动 / 路由 / DNS / 关于） ---------- */
function bindSwitch(id, key) {
  $(id).onchange = () => run(async () => {
    if (!settings) return;
    settings[key] = $(id).checked;
    await saveSettings();
  });
}
function bindNumber(id, key, min, max) {
  $(id).onchange = () => run(async () => {
    if (!settings) return;
    let v = parseInt($(id).value, 10);
    if (!isFinite(v)) v = settings[key];
    if (typeof min === "number") v = Math.max(min, v);
    if (typeof max === "number") v = Math.min(max, v);
    $(id).value = v;
    settings[key] = v;
    await saveSettings();
  });
}
function bindText(id, key) {
  $(id).onchange = () => run(async () => {
    if (!settings) return;
    const v = $(id).value.trim();
    if (!v) { $(id).value = settings[key]; setMessage("不能为空，已恢复原值。"); return; }
    settings[key] = v;
    await saveSettings();
  });
}
bindSwitch("autoConnect", "autoConnect");
bindSwitch("closeToTray", "closeToTray");
bindSwitch("trayShowSpeed", "trayShowSpeed");
bindNumber("proxyPort", "proxyPort", 1, 65535);
bindSwitch("allowLan", "allowLan");
bindNumber("latencyConcurrency", "latencyConcurrency", 1, 100);
bindNumber("latencyTimeout", "latencyTimeout", 100);
bindSwitch("blockQuic", "blockQuic");
bindSwitch("bypassLan", "bypassLan");
bindSwitch("ruleSetAutoUpdate", "ruleSetAutoUpdate");
bindNumber("ruleSetUpdateInterval", "ruleSetUpdateInterval", 1);
bindText("localDns", "localDns");
bindText("remoteDns", "remoteDns");
bindSwitch("dnsCache", "dnsCache");
bindSwitch("autoCheckUpdate", "autoCheckUpdate");

$("routeModeSmart").onchange = () => { if ($("routeModeSmart").checked) setMode("smart"); };
$("routeModeGlobal").onchange = () => { if ($("routeModeGlobal").checked) setMode("global"); };
[["defaultRuleDirect", "direct"], ["defaultRuleProxy", "proxy"], ["defaultRuleBlock", "block"]]
  .forEach(([id, value]) => {
    $(id).onchange = () => run(async () => {
      if (!settings || !$(id).checked) return;
      settings.defaultRule = value;
      await saveSettings();
    });
  });

const rsBind = (id, key) => {
  $(id).onchange = () => run(async () => {
    if (!settings) return;
    settings.ruleSets[key] = $(id).checked;
    await saveSettings();
  });
};
rsBind("rsGeositeCn", "geosite-cn");
rsBind("rsGeoipCn", "geoip-cn");
rsBind("rsGeo", "geolocation-!cn");
rsBind("rsAds", "ads");
rsBind("rsPrivate", "private");

function syncSettingsUI() {
  if (!settings) return;
  applyFollowSystem(settings.followSystem);
  $("autoConnect").checked = settings.autoConnect;
  $("closeToTray").checked = settings.closeToTray;
  $("trayShowSpeed").checked = settings.trayShowSpeed;
  $("proxyPort").value = settings.proxyPort;
  $("allowLan").checked = settings.allowLan;
  $("latencyConcurrency").value = settings.latencyConcurrency;
  $("latencyTimeout").value = settings.latencyTimeout;
  $("blockQuic").checked = settings.blockQuic;
  $("bypassLan").checked = settings.bypassLan;
  $("defaultRuleDirect").checked = settings.defaultRule === "direct";
  $("defaultRuleProxy").checked = settings.defaultRule === "proxy";
  $("defaultRuleBlock").checked = settings.defaultRule === "block";
  $("rsGeositeCn").checked = !!settings.ruleSets["geosite-cn"];
  $("rsGeoipCn").checked = !!settings.ruleSets["geoip-cn"];
  $("rsGeo").checked = !!settings.ruleSets["geolocation-!cn"];
  $("rsAds").checked = !!settings.ruleSets["ads"];
  $("rsPrivate").checked = !!settings.ruleSets["private"];
  $("ruleSetAutoUpdate").checked = settings.ruleSetAutoUpdate;
  $("ruleSetUpdateInterval").value = settings.ruleSetUpdateInterval;
  $("localDns").value = settings.localDns;
  $("remoteDns").value = settings.remoteDns;
  $("dnsCache").checked = settings.dnsCache;
  $("runningLog").checked = settings.runningLog;
  $("autoCheckUpdate").checked = settings.autoCheckUpdate;
}

/* ---------- 分应用代理 ---------- */
function processRuleRows() {
  const rows = [];
  settings.directProcesses.forEach((p) => rows.push({ process: p, kind: "direct", nodeName: "" }));
  settings.processExits.forEach((e) => rows.push({ process: e.process, kind: "pinned", nodeName: e.nodeName }));
  rows.sort((a, b) => a.process.localeCompare(b.process));
  return rows;
}
async function setProcessRule(process, kind, nodeName) {
  settings.directProcesses = settings.directProcesses.filter((x) => x !== process);
  settings.processExits = settings.processExits.filter((x) => x.process !== process);
  if (kind === "direct") settings.directProcesses.push(process);
  if (kind === "pinned") settings.processExits.push({ process: process, nodeName: nodeName });
  // kind === "proxy"：移除规则即默认代理
  await saveSettings();
  renderProcessRules();
}
function renderProcessRules() {
  if (!settings) return;
  const ul = $("processRules");
  ul.textContent = "";
  const query = $("processSearch").value.trim().toLowerCase();
  let rows = processRuleRows();
  if (processFilter === "direct" || processFilter === "pinned") {
    rows = rows.filter((r) => r.kind === processFilter);
  }
  if (query) rows = rows.filter((r) => r.process.includes(query));

  if (processFilter === "proxy") {
    const li = document.createElement("li");
    li.textContent = "未设置规则的进程默认走代理（代理 = 无规则，不在此列出）。";
    ul.appendChild(li);
    return;
  }
  if (!rows.length) {
    const li = document.createElement("li");
    li.textContent = query || processFilter !== "all"
      ? "没有符合筛选的进程规则。"
      : "暂无进程规则，未设置进程默认走代理。";
    ul.appendChild(li);
    return;
  }
  for (const r of rows) {
    const li = document.createElement("li");
    const main = document.createElement("span");
    main.className = "ruleRowMain";
    main.textContent = r.process + " → " +
      (r.kind === "direct" ? "直连（本地 IP）" : "指定出口 " + r.nodeName);
    const btns = document.createElement("span");
    btns.className = "ruleRowBtns";
    const mkBtn = (label, active, fn) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "smallBtn" + (active ? " active" : "");
      b.textContent = label;
      b.onclick = () => run(fn);
      return b;
    };
    const exitSel = document.createElement("select");
    exitSel.setAttribute("aria-label", "指定出口节点");
    nodes.filter((n) => !n.disabled).forEach((n) => {
      const opt = document.createElement("option");
      opt.value = n.name;
      opt.textContent = n.name;
      exitSel.appendChild(opt);
    });
    if (r.nodeName) exitSel.value = r.nodeName;
    btns.append(
      mkBtn("直连", r.kind === "direct", () => setProcessRule(r.process, "direct", "")),
      mkBtn("代理", false, () => setProcessRule(r.process, "proxy", "")),
      exitSel,
      mkBtn("指定出口", r.kind === "pinned", async () => {
        if (!exitSel.value) { setMessage("请先选择出口节点。"); return; }
        await setProcessRule(r.process, "pinned", exitSel.value);
      })
    );
    li.append(main, btns);
    ul.appendChild(li);
  }
}
$("processSearch").oninput = () => renderProcessRules();
document.querySelectorAll(".filterBtn").forEach((btn) => {
  btn.onclick = () => {
    processFilter = btn.dataset.filter;
    document.querySelectorAll(".filterBtn").forEach((b) =>
      b.classList.toggle("active", b === btn));
    renderProcessRules();
  };
});

$("refreshProcesses").onclick = () => run(async () => {
  const names = await App().ListProcesses();
  const dl = $("processList");
  dl.textContent = "";
  (names || []).forEach((n) => {
    const opt = document.createElement("option");
    opt.value = n;
    dl.appendChild(opt);
  });
  setMessage(names && names.length ? "已列出 " + names.length + " 个进程，输入框可选择" : "进程列表为空，请手动输入进程名");
});
$("addDirect").onclick = () => run(async () => {
  const p = $("processName").value.trim().toLowerCase();
  if (!p) { setMessage("请先填写进程名。"); return; }
  await setProcessRule(p, "direct", "");
});
$("addPinned").onclick = () => run(async () => {
  const p = $("processName").value.trim().toLowerCase();
  const nodeName = $("exitNodeSelect").value;
  if (!p || !nodeName) { setMessage("请填写进程名并选择出口节点。"); return; }
  await setProcessRule(p, "pinned", nodeName);
});

/* ---------- 连接信息 / 网络诊断 ---------- */
$("disconnectAllBtn").onclick = () => run(async () => {
  const st = await App().Disconnect();
  renderStatus(st);
  setMessage((st && st.message) || "已断开所有连接。");
});
$("diagConnBtn").onclick = () => run(async () => {
  $("diagConnResult").textContent = "查询中…";
  const ip = await refreshExitIp();
  $("diagConnResult").textContent = ip
    ? "连通，出口 IP：" + ((settings && settings.hideExitIp) ? "已隐藏" : ip)
    : "查询失败（未连接或网络不通）";
  if (status) renderStatus(status);
});
$("diagPingBtn").onclick = () => run(async () => {
  const cur = nodes.find((n) => n.selected);
  if (!cur) { $("diagPingResult").textContent = "未选择当前节点。"; return; }
  if (!hasMethod("TestNodeDelay")) { $("diagPingResult").textContent = "此构建不支持单节点测速。"; return; }
  $("diagPingResult").textContent = "测试中…";
  const r = await App().TestNodeDelay(cur.id);
  cur.delayMs = r.delayMs;
  renderNodes();
  $("diagPingResult").textContent = cur.name + "：" + delayText(r.delayMs || 0) +
    (r.error ? "（" + r.error + "）" : "");
});

/* ---------- 运行日志 ---------- */
bindSwitch("runningLog", "runningLog");
function renderLog() {
  const query = $("logSearch").value.trim().toLowerCase();
  if (!fullLog) {
    $("logView").textContent = "（日志为空；调试模式默认关，打开开关后重新连接再看）";
    return;
  }
  const lines = fullLog.split("\n");
  const shown = query ? lines.filter((l) => l.toLowerCase().includes(query)) : lines;
  $("logView").textContent = shown.length ? shown.join("\n") : "（没有匹配的日志行）";
}
$("showLog").onclick = () => run(async () => {
  fullLog = (await App().GetRunningLog()) || "";
  renderLog();
});
$("logSearch").oninput = () => { if (fullLog) renderLog(); };
$("clearLog").onclick = () => run(async () => {
  if (hasMethod("ClearRunningLog")) {
    const st = await App().ClearRunningLog();
    if (st && typeof st === "object" && "connected" in st) renderStatus(st);
    fullLog = "";
    renderLog();
    setMessage("运行日志已清空。");
  } else {
    fullLog = "";
    $("logView").textContent = "";
    setMessage("显示已清空（后端 ClearRunningLog 未接通，点「查看」可能重新读到旧日志）。");
  }
});

/* ---------- 备份与恢复 ---------- */
$("exportBackup").onclick = () => run(async () => {
  const text = await App().ExportBackup();
  const blob = new Blob([text], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mubox-backup.json";
  a.click();
  URL.revokeObjectURL(a.href);
  setMessage("备份已导出（仅节点与订阅）");
});
$("importBackupBtn").onclick = () => run(async () => {
  const text = $("backupText").value.trim();
  if (!text) { setMessage("请先粘贴备份内容。"); return; }
  showResult(await App().ImportBackup(text));
  $("backupText").value = "";
  await refresh();
});

/* ---------- 刷新 / 轮询 ---------- */
async function refresh() {
  nodes = (await App().ListNodes()) || [];
  groups = hasMethod("ListGroups") ? ((await App().ListGroups()) || []) : [];
  settings = normalizeSettings(await App().GetSettings());
  syncSettingsUI();
  renderStatus(await App().GetStatus());
  renderNodes();
  renderGroups();
  renderProcessRules();
}

run(refresh);
let polling = false;
setInterval(() => {
  if (polling || connecting) return;
  polling = true;
  App().GetStatus()
    .then(renderStatus)
    .catch(() => { /* 轮询失败静默，下轮再试 */ })
    .finally(() => { polling = false; });
}, 2000);

/* ---------- 窗口缩放记忆：拖动边角改变大小，下次恢复 ---------- */
let windowSaveTimer = null;
window.addEventListener("resize", () => {
  clearTimeout(windowSaveTimer);
  windowSaveTimer = setTimeout(() => {
    if (hasMethod("SaveWindowState")) {
      App().SaveWindowState(
        window.outerWidth || window.innerWidth,
        window.outerHeight || window.innerHeight,
        window.screenX || 0,
        window.screenY || 0
      ).catch(() => {});
    }
  }, 400);
});
