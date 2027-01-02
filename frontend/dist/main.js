"use strict";
const $ = (id) => document.getElementById(id);
const App = () => window.go.main.App;

let nodes = [];
let groups = [];
let settings = null;
let status = null;
let connecting = false;
let switchInFlight = false;
let pendingSwitchNode = null;
let testing = false;
let testingGroupId = ""; // group currently delay-testing (bolt = cancel)
let lastStatusMessage = "";
let stateRecoveryShown = false; // .bak 回退提示只弹一次
let lastExitIp = "";
let fullLog = "";
let processFilter = "all";
let connectedSinceMs = 0;
let wasConnected = false;
let trayHidden = false; // backend window-visibility: hidden to tray, stop polling
let exitIpFetchToken = 0;
let lastExitNodeKey = "";
const collapsedGroups = new Set();
let selectedNodeGroup = "";
let groupRailScrollTop = 0; // 节点页订阅竖列滚动位置：重绘后恢复，不回最初（Liu）
const expandedNodeGroups = new Set(); // 未选中分组展开显示节点（Liu）
const delayEls = new Map(); // node id -> 延迟文本元素（测速进度实时更新）

/* Toast 提示通道（Beta2）：底部常驻绿字 2026-12-23 按刘要求删除后，
   setMessage 曾是空操作，订阅更新等结果全隐形（未连接点更新无任何
   反应）。现在成功走自动消失的小提示条，错误走确认框，进行中走
   常驻进度条（返回 dismiss 函数）。不是常驻底部绿字。 */
let lastToastText = "";
let lastToastAt = 0;
function showToast(text, kind, sticky) {
  if (!text) return () => {};
  // Beta4：长消息（>80 字或多行名单）不再塞提示条占满顶部/裁切，
  // 改走主题对话框滚动显示；提示条只留短进度/短成功/短警告。
  const textLines = String(text).split("\n").filter((s) => s.trim());
  if (!sticky && (String(text).length > 80 || textLines.length > 2)) {
    showMessageDialog(
      kind === "error" ? t("errorTitle") : t("noticeTitle"),
      textLines, { kind: kind || "success" });
    return () => {};
  }
  const stack = $("toastStack");
  if (!stack) return () => {};
  const el = document.createElement("div");
  el.className = "toast" + (kind ? " " + kind : "");
  el.textContent = text;
  stack.appendChild(el);
  while (stack.children.length > 4) stack.firstChild.remove();
  let timer = 0;
  const dismiss = () => { if (timer) clearTimeout(timer); el.remove(); };
  if (!sticky) timer = setTimeout(dismiss, kind === "error" ? 8000 : 4500);
  el.onclick = dismiss;
  return dismiss;
}
function setMessage(text, kind) {
  if (!text) return;
  const now = Date.now();
  if (text === lastToastText && now - lastToastAt < 3000) return; // 状态行去重
  lastToastText = text; lastToastAt = now;
  showToast(text, kind || "success");
}
function errText(e) { return (e && e.message) ? e.message : String(e); }
async function run(fn) {
  try { await fn(); } catch (e) {
    showMessageDialog(t("errorTitle"), [t("opFailed", { err: errText(e) })], { kind: "error" });
  }
}
function hasMethod(name) {
  try { return !!(window.go && window.go.main && window.go.main.App && typeof window.go.main.App[name] === "function"); }
  catch (e) { return false; }
}

/* ---------- i18n：zh-CN / en-US，静态文案 data-i18n，动态文案 t() ---------- */
const I18N = {
  "zh-CN": {
    mainNavAria: "主导航", navDashboard: "仪表盘", navNodes: "节点列表", mergedSubs: "合并订阅", mergedSubsTitle: "开启后节点页多一个合并机场分组，所有订阅节点放一起", mergedGroup: "合并机场", airportSubs: "机场订阅",
    navGroupNetwork: "网络", navConnect: "连接与启动", navRoute: "路由设置", navDns: "DNS 设置",
    navPerApp: "分应用代理", navDiagnose: "网络诊断", navLog: "运行日志",
    navGroupSettings: "设置", followSystem: "跟随系统", followSystemTitle: "跟随系统深浅色，关闭时固定浅色",
    appLanguage: "应用语言", navBackup: "备份与恢复",     appLanguage: "应用语言", navBackup: "备份与恢复", navAbout: "关于应用",
    modeAria: "模式", modeSmart: "智能分流", modeGlobal: "全局代理",
    openNodesTitle: "打开节点列表",
    configLabel: "配置", nodeLabel: "节点", noNodeSelected: "未选择节点", selfBuilt: "自建节点",
    connecting: "连接中…",
    statusConnected: "已连接", statusDisconnected: "未连接",
    todayTraffic: "今日代理流量", realtimeSpeed: "实时速度", clearTraffic: "清除统计",
    trafficCleared: "今日流量统计已清除。", clearTrafficUnsupported: "此构建不支持清除流量统计。",
    exitIpPrefix: "出口 IP：", exitIpHidden: "已隐藏", exitIpQuerying: "查询中…", exitIpFailed: "查询失败",
    refresh: "刷新", hideExitIpTitle: "隐藏/显示出口 IP", connDuration: "已连接时长",
    updateSubs: "更新订阅", updateAllSubs: "更新全部订阅", delayTest: "延迟测试",
    delayTestAllSub: "一键测速全部节点", reconnect: "重连生效",
    testAll: "一键测速", sortLabel: "排序", sortByDelay: "按延迟", sortByName: "按名称", sortByCountry: "按国家/地区", sortDefault: "默认顺序", layoutLabel: "布局", layout1: "单排", layout2: "双排", layout4: "四排", fastest: "选最快", clearDelays: "清空延迟",
    nodeSearchPh: "搜索节点（按名称过滤）", cancel: "取消", cancelTest: "取消测速",
    emptyNodes: "暂无节点，点右上角＋添加订阅或导入链接。",
    emptyNodesSearch: "没有名称包含该关键词的节点。",
    groupNodeCount: "{n} 个节点", currentMark: "当前 ✓ ", test: "测速", delete: "删除",
    delayTimeout: "超时", delayUntested: "未测",
    confirmDeleteNode: "删除节点「{name}」？", groupDisabledMsg: "该分组已禁用，节点不可选。",
    testAllUnsupported: "此构建不支持一键测速。",
    delaysCleared: "延迟已清空。", delaysClearedLocal: "延迟显示已清空（此构建后端不支持清空，重启后可能恢复）。",
    testDone: "测速完成。", testCancelled: "已取消测速。", fastestUnsupported: "此构建不支持选最快。",
    testingProgress: "测速中 {done} / {total}",
    addSub: "添加订阅", subNamePh: "订阅名称，如 顺畅网络", subUrlPh: "订阅地址 https://...",
    importLinks: "导入链接", importTextPh: "粘贴节点链接（一行一个），下一步选择导入分组",
    importBtn: "导入", targetGroup: "导入到分组", newGroup: "＋ 新建分组", newGroupNamePh: "新分组名称", renameGroup: "改名", emptyGroups: "暂无分组，点右上角＋添加订阅或导入链接。",
    badgeDisabled: "已禁用", subKind: "订阅", expireAt: "到期 {date}",
    selfBuiltMeta: "自建节点 · 剪贴板导入", updatedAt: "更新于 {time}",
    editSubNamePh: "订阅名称", save: "保存", groupMenuAria: "分组菜单",
    menuUpdate: "更新", menuEnable: "启用", menuDisable: "禁用", menuEdit: "编辑", menuDelete: "删除",
    selfBuiltMenuHint: "自建节点无订阅更新；在「节点列表」右键节点编辑或删除。",
    confirmDeleteGroup: "删除订阅分组「{name}」及其节点？", updatingGroup: "正在更新「{name}」…",
    updateSubUnsupported: "此构建不支持更新订阅。", groupToggleUnsupported: "此构建不支持禁用分组。",
    editSubUnsupported: "此构建不支持编辑订阅。", deleteGroupUnsupported: "此构建不支持删除分组。",
    fillSubUrl: "请先填写订阅地址。", fetchingSub: "正在拉取订阅…",
    addSubUnsupported: "此构建不支持添加订阅。", fillImport: "请先粘贴节点链接。",
    autoConnect: "自动连接", autoConnectSub: "启动应用后自动连接上次节点",
    autoStartNoConnect: "开机自启不连接", autoStartNoConnectSub: "登录后以管理员权限静默驻托盘、不自动连接，打开不再弹授权",
    closeToTray: "关闭窗口最小化到托盘", closeToTraySub: "连接中点关闭隐藏到托盘保连接；未连接点关闭直接退出",
    proxyPort: "代理端口", proxyPortSub: "本地 Mixed 代理端口，改动需重连",
    allowLan: "允许来自局域网的连接", allowLanSub: "代理端口监听局域网地址",
    latencyConcurrency: "延迟测试并发数", latencyConcurrencySub: "一键测速时同时测试的节点数",
    latencyTimeout: "延迟超时时间 (ms)", latencyTimeoutSub: "单个节点测速超时",
    routeMode: "路由模式", routeModeSub: "切换后需重连生效",
    defaultRule: "默认规则", defaultRuleSub: "未命中任何规则时的处理（智能分流）",
    ruleDirect: "直连", ruleProxy: "代理", ruleBlock: "拦截",
    delayTestUrl: "延迟测试地址", delayTestUrlSub: "测速时请求的地址，返回 204 视为可达",
    tunMtu: "TUN MTU", tunMtuSub: "吞吐对比档位，修改后断开重连生效",
    tunMtuAuto: "MTU 自动探测", tunMtuAutoSub: "连接时按物理网卡 MTU 推算（1500 网卡 = 1400），探测不到回退 1400，默认关，重连生效",
    tunStrictRoute: "严格路由防泄漏", tunStrictRouteSub: "strict_route：拦截 TUN 外流量防 DNS 泄漏；个别电脑会连不上网，默认关，重连生效",
    tunUdpTimeout: "UDP NAT 超时", tunUdpTimeoutSub: "UDP 映射保留时长，默认 300 秒，重连生效",
    tunUdpNatMax: "UDP NAT 会话上限", tunUdpNatMaxSub: "默认自动（按内存 4096–16384），重连生效", tunUdpNatAuto: "自动",
    tunUdpFiltering: "UDP NAT 过滤", tunUdpFilteringSub: "默认端点无关（兼容性最好），重连生效",
    udpFilterEndpoint: "端点无关", udpFilterAddress: "地址相关", udpFilterAddrPort: "地址+端口相关",
    hy2Bbr: "HY2 BBR 档位", hy2BbrSub: "仅对未自带档位的 Hysteria2 节点生效，节点自带值优先，默认跟随节点，重连生效", hy2BbrFollow: "跟随节点",
    hy2Up: "HY2 上行带宽 (Mbps)", hy2Down: "HY2 下行带宽 (Mbps)",
    hy2BandwidthSub: "0 = 跟随节点/BBR；上下行都填会启用 Brutal 拥塞控制，节点自带值优先，重连生效",
    frontBandwidth: "前置带宽测速", frontBandwidthSub: "连接链式代理后手动测每个前置经出口的下载速率（每前置约 8MB），只推荐不自动切换",
    frontBandwidthRun: "开始测速", frontBandwidthRunning: "测速中…（逐个前置下载约 8MB）",
    frontBandwidthLine: "{name}：{mbps} Mbps", frontBandwidthFail: "{name}：失败（{err}）",
    blockQuic: "屏蔽 QUIC", blockQuicSub: "拦截 UDP 443，迫使浏览器回落 TCP",
    bypassLan: "绕过局域网", bypassLanSub: "局域网 / 私有地址直连",
    icmpEcho: "ICMP Echo 分流", icmpEchoSub: "处理 Ping（ICMP Echo）流量，改动需重连生效",
    manageRuleSets: "管理规则集", ruleSetsHint: "智能分流生效，远程下载。",
    ruleSetAutoUpdate: "规则集定时更新", ruleSetAutoUpdateSub: "按间隔自动更新远程规则集",
    ruleSetInterval: "更新间隔（分钟）", ruleSetIntervalSub: "默认 1440（24 小时）",
    githubMirror: "GitHub 镜像", githubMirrorSub: "规则集等 GitHub 下载使用的镜像前缀，留空为原站",
    githubMirrorPh: "留空 = 原站",
    subUpdateTimeout: "订阅更新超时（秒）", subUpdateTimeoutSub: "拉取订阅的超时时间，1–120 秒",
    localDns: "本地 DNS", localDnsSub: "直连流量使用的 DoH，改动需重连",
    remoteDns: "远程 DNS", remoteDnsSub: "经代理使用的 DoH，改动需重连",
    dnsCache: "DNS 缓存", dnsCacheSub: "缓存解析结果",
    backupDnsEnabled: "启用备用 DNS", backupDnsEnabledSub: "主 DNS 失败时使用备用 DNS，改动需重连",
    backupDns: "备用 DNS 地址", backupDnsSub: "备用 DoH 地址，改动需重连",
    backupDnsPh: "https://8.8.8.8/dns-query",
    dnsStrategy: "解析策略", dnsStrategySub: "域名解析的 IP 版本偏好，改动需重连",
    strategyAuto: "自动",
    strategyIpv4Only: "仅 IPv4", strategyIpv6Only: "仅 IPv6",
    perAppHint: "勾选直连 = 本地 IP；未勾选默认代理；可指定出口。仅智能分流生效，全局代理不生效，改动需重连。",
    perAppGlobalHint: "当前是全局代理模式，下面的进程规则不会生效；切到智能分流并重连后生效。",
    processSearchPh: "搜索进程", filterAria: "筛选", filterAll: "全部", filterPinned: "指定节点",
    addProcess: "添加进程", processNamePh: "进程名，如 chrome.exe",
    refreshProcesses: "刷新进程列表", autoDomestic: "自动判定国内直连", setDirect: "设为直连", exitNodeAria: "指定出口节点",
    setPinned: "指定出口",
    proxyDefaultHint: "未设置规则的进程默认走代理（代理 = 无规则，不在此列出）。",
    noProcessRulesFiltered: "没有符合筛选的进程规则。",
    noProcessRules: "暂无进程规则，未设置进程默认走代理。",
    ruleDirectLocal: "直连（本地 IP）", rulePinnedTo: "指定出口 {node}",
    selectExitFirst: "请先选择出口节点。",
    listedProcesses: "已列出 {n} 个进程，输入框可选择",
    processListEmpty: "进程列表为空，请手动输入进程名",
    fillProcessName: "请先填写进程名。", fillProcessAndExit: "请填写进程名并选择出口节点。",
    diagConn: "连通性检查", diagConnSub: "查询当前出口 IP", check: "检查",
    querying: "查询中…", diagConnOk: "连通，出口 IP：{ip}",
    diagConnFail: "查询失败（未连接或网络不通）",
    dnsLeak: "DNS 泄露检测", dnsLeakSub: "检测解析服务器是否与出口一致，泄露时给出判定",
    dnsLeakBtn: "开始检测", dnsLeakChecking: "检测中…",
        dnsLeakUnsupported: "此构建不支持 DNS 泄露检测。",
    ipv6Leak: "IPv6 泄露检测", ipv6LeakSub: "检测 IPv6 是否经代理出口、是否会原生直连泄露",
    ipv6LeakBtn: "开始检测", ipv6LeakChecking: "检测中…",
    ipv6LeakUnsupported: "此构建不支持 IPv6 泄露检测。",
    leakBadgeNoLeak: "未泄露", leakBadgeLeakRisk: "泄露风险", leakBadgeEvidence: "推断未泄露",
    leakBadgeInconclusive: "无法判定", leakBadgeDisconnected: "未连接",
    leakBadgeNoSurface: "无泄漏面", leakBadgeBrokenV6: "IPv6 不通",
    dnsVerdictNoLeak: "解析器出口（{ips}）与出口 IP（{exit}）一致，未见 DNS 泄露。",
    dnsVerdictLeakRisk: "解析器出口（{ips}）与出口 IP（{exit}）不一致，存在 DNS 泄露风险；也可能是远程 DoH 服务商出口与节点出口不同，请结合远程 DNS 检查判断。",
    dnsVerdictEvidence: "whoami 服务全部失败（{n} 个），没有实测到解析器出口；但远程 DoH 正常且系统 DNS 经 TUN 进入核心，推断未见泄露——这是推断，不是实测，服务恢复后请复测。",
    dnsVerdictInconclusive: "无法判定：证据不足（whoami 失败 {n} 个），请结合下方明细判断。",
    dnsVerdictDisconnected: "未连接：系统解析器出口为本地网络出口，连接后再检测才能判断是否泄露。",
    ipv6VerdictNoSurface: "本机没有全局 IPv6 地址，没有原生 IPv6 泄漏面。",
    ipv6VerdictDisconnected: "未连接：连接后再检测才能判断 IPv6 是否泄露（当前原生 IPv6 出口：{native}）。",
    ipv6VerdictLeakRiskNative: "当前接管模式不是 TUN，未走代理的应用可经原生 IPv6（{native}）直连，存在 IPv6 泄露风险；切换 TUN 接管可捕获 IPv6 流量。",
    ipv6VerdictLeakRiskSame: "代理 IPv6 出口与原生 IPv6 出口相同（{addr}），IPv6 可能未真正经节点出口，请检查链路。",
    ipv6VerdictNoLeak: "IPv6 经代理出口（{proxy}），未见 IPv6 泄露。",
    ipv6VerdictEvidence: "解析策略为仅 IPv4：AAAA 查询被拦截、应用拿不到 IPv6 地址，字面 IPv6 流量由 TUN 捕获；推断未见 IPv6 泄露（代理 IPv6 探针因此无法实测，这不是泄漏）。",
    ipv6VerdictBroken: "IPv6 地址已放行但代理 IPv6 出口不通（原生 IPv6 可达）：IPv6 目标会失败或重试，这不是泄漏；可将解析策略切为仅 IPv4 避免等待。",
    ipv6VerdictInconclusive: "无法判定：IPv6 探针证据不足（端点可能不可达），请结合下方明细判断。",
    lblResolverEgress: "解析器出口", lblNativeV6: "原生 IPv6 出口", lblProxyV6: "代理 IPv6 出口",
    lblGlobalV6: "本机全局 IPv6", lblTakeoverMode: "接管模式", lblDnsStrategy: "解析策略",
    lblStrictRoute: "严格路由", lblViaSystem: "系统解析器", lblViaDirect: "直查",
    lblRemoteDns: "远程 DNS", lblLocalDns: "本地 DNS", lblBackupDns: "备用 DNS",
    lblOn: "开", lblOff: "关", lblNone: "无",
    lblTakeoverTun: "TUN", lblTakeoverProxy: "代理", lblTakeoverSystem: "系统代理",
    lblStrategyPreferIpv4: "自动（双栈，IPv4 优先）",
    leakErrTimeout: "查询超时", leakErrNoIp: "回答中无可用 IP", leakErrNotRun: "未执行查询",
    leakErrDns: "域名解析失败", leakErrConnect: "连接失败", leakErrHttp: "HTTP 错误",
    leakErrNotV6: "返回的不是 IPv6 地址", leakErrNotConnected: "未连接，未测",
    routeTest: "路由测试", routeTestSub: "输入域名或 IP（可选进程名），查看命中的规则与出口",
    routeTestTargetPh: "域名或 IP，如 www.google.com",
    routeTestProcessPh: "进程名（可选），如 chrome.exe",
    routeTesting: "测试中…", routeTestNeedTarget: "请先输入域名或 IP。",
    routeTestUnsupported: "此构建不支持路由测试。",
    lblTarget: "目标", lblAction: "动作", lblOutbound: "出口", lblRule: "命中规则",
    lblDetail: "详情", lblVerdict: "判定", lblSystemResolver: "系统解析器",
    lblExitIp: "出口 IP", lblServer: "解析服务器", lblAnswers: "解析结果",
    lblLatency: "耗时", lblError: "错误",
    debugMode: "调试模式", debugModeSub: "开启后记录详细日志",
    viewLog: "查看", clearLog: "清空", logSearchPh: "搜索日志",
    logEmpty: "（日志为空；调试模式默认关，打开开关后重新连接再看）",
    logNoMatch: "（没有匹配的日志行）", logCleared: "运行日志已清空。",
    logClearedLocal: "显示已清空（此构建后端不支持清空日志，点「查看」可能重新读到旧日志）。",
    exportBackup: "导出备份", exportBackupHint: "含订阅与全部自建分组节点；设置 / 规则 / 主题 / 链式勾选不在备份内。",
    importBackup: "导入备份", importBackupHint: "选择备份文件恢复节点与订阅。",
    backupExported: "备份已导出（仅节点与订阅）",
    appProduct: "产品", appVersion: "应用版本", appCompany: "公司", appLicense: "许可证", kernelVersion: "内核版本",
    aboutDescLabel: "说明", aboutDesc: "基于 Sing-box 内核构建", aboutAddrLabel: "地址",
    checkUpdate: "检查更新", checkingUpdate: "检查中…",
    autoCheckUpdate: "自动检查更新", autoCheckUpdateSub: "启动时自动检查新版本，有更新时提示",
    updateAvailable: "有新版本 {latest}（当前 {current}）",
    updateLatest: "已是最新版本 {current}。",
    updateCurrentVer: "当前版本", updateLatestVer: "最新版本", updateReleasePage: "发布页",
    updateUnsupported: "此构建不支持检查更新。", updateDownload: "下载安装包", updateLater: "稍后", updateTitle: "发现新版本",
    rollbackLabel: "退回上一版本", rollbackBtn: "退回 v{version}",
    rollbackNone: "无可用备份（更新时自动备份上一版本）",
    rollbackAvailable: "可退回 v{version}（{time} 备份）",
    rollbackSame: "备份与当前版本相同 v{version}",
    rollbackInvalid: "备份校验失败，无法退回",
    rollbackConfirmTitle: "退回上一版本？",
    rollbackConfirmText: "将断开代理并退出 MuBox，把程序退回 v{version} 后自动重新打开。节点与设置保留不变。",
    rollbackConfirmBtn: "断开并退回", rollbackUnsupported: "此构建不支持退回上一版本。",
    opFailed: "操作失败：{err}",
    noticeTitle: "提示", errorTitle: "操作失败", connectFailedTitle: "连接失败",
    watchdogTitle: "连接已断开",
    watchdogBody1: "内核连续 3 次探活失败（每 3 秒一次，约 {sec} 秒窗口），已自动恢复系统代理并断开连接。",
    watchdogBody2: "这不是 kill switch：窗口内流量可能已失败或直连。恢复系统代理后流量走直连，请重新连接后再使用。",
    addedFiltered: "新增 {added} 个，过滤 {skipped} 个，共 {total} 个。",
    errorsPrefix: "错误：{errors}", cannotEmpty: "不能为空，已恢复原值。",
    confirmUpdateAll: "更新全部订阅？", updatingAllSubs: "正在更新全部订阅…",
    noSubsToUpdate: "没有订阅分组可更新。", updatingSubsCount: "正在逐个更新 {n} 个订阅…",
    kernelMissing: "注意：此构建未包含 sing-box 内核，连接会明确报错。",
    modeSwitchedMsg: "模式已切换，点仪表盘「重连生效」后生效。",
    addAria: "添加", addSocks: "手动添加 SOCKS", addNodeManual: "手动添加节点", back: "← 返回", clipboardImport: "剪贴板导入",
    clipboardImporting: "正在从剪贴板导入…", clipboardUnsupported: "此构建不支持剪贴板导入。",
    clipboardNoResult: "剪贴板里没有可导入的节点链接。",
    confirmSaveImport: "确认保存", dnsPreResolve: "DNS 预解析",
    dnsPreResolveSub: "将节点域名预解析为 IP，绕过 DNS 污染",
    autoUpdate: "自动更新", dnsServer: "DNS 服务器", aliDns: "阿里 DNS",
    dnsOverride: "DNS 覆写", dnsOverrideSub: "将预解析的 IP 覆写进配置",
    confirmBtn: "确定", subOptions: "订阅选项", updateResultTitle: "更新结果", resultTitle: "操作结果",
    importPreviewInfo: "「{name}」共 {n} 个节点，确认后保存。",
    importPreviewExisting: "「{name}」已存在，将更新为 {n} 个节点，确认后保存。",
    importPreviewUnsupported: "此构建不支持导入确认。",
    editNodeTitle: "编辑自建节点", serverConfig: "服务器配置", nodeDetailTitle: "节点详情（只读）",
    detailBtn: "详情", nodeCtxManual: "右键：编辑 / 删除", nodeCtxSub: "右键：详情", secServer: "服务器设置", secTransport: "传输配置", secTls: "TLS 设置",
    fConfigName: "配置名称", fServer: "服务器地址", fPort: "服务器端口", fUuid: "UUID",
    fPassword: "密码", fUsername: "用户名", fFlow: "Flow", fPacketEncoding: "包编码",
    fTransport: "传输协议", fHost: "Host", fPath: "Path", fServiceName: "ServiceName",
    fSecurity: "传输层加密", fSni: "SNI（服务器名称）", fAlpn: "ALPN", fFp: "指纹（TLS）", fFingerprintSha256: "节点指纹 SHA256",
    fPublicKey: "公钥（pbk）", fShortId: "ShortId（sid）", fInsecure: "允许不安全（跳过证书验证）",
    fObfs: "混淆类型（obfs）", fObfsPassword: "混淆密码", fUpMbps: "上传速度 Mbps", fDownMbps: "下载速度 Mbps",
    secNone: "无", showSecret: "显示/隐藏", nodeNameLabel: "节点名称",
    chainFrontsLabel: "链式代理前置（可多选，自动测速切换）", chainFrontsTab: "链式前置 · 已选 {n}",
    missingFrontTitle: "失效前置引用（{n}）", missingFrontBadge: "失效引用",
    missingFrontDesc: "订阅更新后找不到对应节点，连接时会明确报错。清除只删引用记录，不动正常勾选。",
    missingFrontCombo: "组合「{name}」", missingFrontClear: "清除", missingFrontClearAll: "清除全部失效引用",
    missingFrontConfirmTitle: "清除失效引用",
    missingFrontConfirm: "清除以下失效引用？只删引用记录，正常勾选、节点和订阅不受影响，清除立即生效。\n{list}",
    missingFrontCleared: "已清除 {n} 个失效前置引用。",
    missingFrontOtherExits: "其他出口也有失效引用：", missingFrontUnsupported: "此构建不支持清除失效引用。",
    noCandidates: "暂无可选的前置节点。", editSaved: "节点已保存。",
    selectedFrontsCount: "已选 {n} 个 · 连接时自动选延迟最低",
    editUnsupported: "此构建不支持编辑自建节点。", fillNodeName: "请先填写节点名称。",
    saving: "保存中…",
    socksServer: "服务器", socksServerPh: "服务器地址", socksPort: "端口",
    socksUsername: "用户名（可选）", socksPassword: "密码（可选）",
    socksFillRequired: "请填写节点名称、服务器和端口。",
    socksPortInvalid: "端口必须是 1–65535 之间的整数。",
    socksUnsupported: "此构建不支持手动添加 SOCKS。",
    socksAddFailed: "添加 SOCKS 节点失败。", socksAdded: "SOCKS 节点已添加。",
    ruleSetUpdateAll: "更新全部", ruleSetNeverUpdated: "未更新（远程）",
    ruleSetUpdatedAt: "上次更新 {time}", ruleSetUpdating: "更新中…",
    ruleSetUpdateUnsupported: "此构建不支持更新规则集。",
    ruleSetUpdated: "规则集已更新。", ruleSetsUpdatedAll: "全部规则集已更新。",
  },
  "en-US": {
    mainNavAria: "Main navigation", navDashboard: "Dashboard", navNodes: "Nodes", mergedSubs: "Merge Subscriptions", mergedSubsTitle: "Adds a merged group pooling all subscription nodes", mergedGroup: "Merged", airportSubs: "Subscriptions",
    navGroupNetwork: "Network", navConnect: "Connection & Startup", navRoute: "Routing", navDns: "DNS",
    navPerApp: "Per-App Proxy", navDiagnose: "Diagnostics", navLog: "Log",
    navGroupSettings: "Settings", followSystem: "Follow System",
    followSystemTitle: "Follow system light/dark; off means fixed light",
    appLanguage: "Language", navBackup: "Backup & Restore",     appLanguage: "Language", navBackup: "Backup & Restore", navAbout: "About",
    modeAria: "Mode", modeSmart: "Smart Routing", modeGlobal: "Global Proxy",
    openNodesTitle: "Open nodes",
    configLabel: "Profile", nodeLabel: "Node", noNodeSelected: "No node selected", selfBuilt: "My Nodes",
    connecting: "Connecting…",
    statusConnected: "Connected", statusDisconnected: "Disconnected",
    todayTraffic: "Today's Proxy Traffic", realtimeSpeed: "Live Speed", clearTraffic: "Clear Stats",
    trafficCleared: "Today's traffic stats cleared.", clearTrafficUnsupported: "This build cannot clear traffic stats.",
    exitIpPrefix: "Exit IP: ", exitIpHidden: "Hidden", exitIpQuerying: "Checking…", exitIpFailed: "Check failed",
    refresh: "Refresh", hideExitIpTitle: "Hide/show exit IP", connDuration: "Connected For",
    updateSubs: "Update Subs", updateAllSubs: "Update all subscriptions", delayTest: "Delay Test",
    delayTestAllSub: "Test all nodes", reconnect: "Reconnect to Apply",
    testAll: "Test All", sortLabel: "Sort", sortByDelay: "By delay", sortByName: "By name", sortByCountry: "By country/region", sortDefault: "Default order", layoutLabel: "Layout", layout1: "1 col", layout2: "2 cols", layout4: "4 cols", fastest: "Pick Fastest", clearDelays: "Clear Delays",
    nodeSearchPh: "Search nodes by name", cancel: "Cancel", cancelTest: "Cancel Test",
    emptyNodes: "No nodes yet. Tap + at the top right to add a subscription or import links.",
    emptyNodesSearch: "No node name matches that keyword.",
    groupNodeCount: "{n} nodes", currentMark: "Current ✓ ", test: "Test", delete: "Delete",
    delayTimeout: "Timeout", delayUntested: "Untested",
    confirmDeleteNode: "Delete node \"{name}\"?", groupDisabledMsg: "This group is disabled; its nodes cannot be selected.",
    testAllUnsupported: "This build does not support testing all nodes.",
    delaysCleared: "Delays cleared.",
    delaysClearedLocal: "Delay display cleared (this build's backend cannot clear them; they may return after restart).",
    testDone: "Delay test finished.", testCancelled: "Delay test cancelled.",
    fastestUnsupported: "This build does not support picking the fastest node.",
    testingProgress: "Testing {done} / {total}",
    addSub: "Add Subscription", subNamePh: "Subscription name", subUrlPh: "Subscription URL https://...",
    importLinks: "Import Links", importTextPh: "Paste node links (one per line), then choose the target group",
    importBtn: "Import", targetGroup: "Import to group", newGroup: "+ New group", newGroupNamePh: "New group name", renameGroup: "Rename", emptyGroups: "No groups yet. Tap + at the top right to add a subscription or import links.",
    badgeDisabled: "Disabled", subKind: "Subscription", expireAt: "Expires {date}",
    selfBuiltMeta: "My Nodes · clipboard import", updatedAt: "Updated {time}",
    editSubNamePh: "Subscription name", save: "Save", groupMenuAria: "Group menu",
    menuUpdate: "Update", menuEnable: "Enable", menuDisable: "Disable", menuEdit: "Edit", menuDelete: "Delete",
    selfBuiltMenuHint: "My Nodes has no subscription update; right-click a node in Nodes to edit or delete it.",
    confirmDeleteGroup: "Delete subscription group \"{name}\" and its nodes?",
    updatingGroup: "Updating \"{name}\"…",
    updateSubUnsupported: "This build does not support updating subscriptions.",
    groupToggleUnsupported: "This build does not support disabling groups.",
    editSubUnsupported: "This build does not support editing subscriptions.",
    deleteGroupUnsupported: "This build does not support deleting groups.",
    fillSubUrl: "Enter the subscription URL first.", fetchingSub: "Fetching subscription…",
    addSubUnsupported: "This build does not support adding subscriptions.",
    fillImport: "Paste node links first.",
    autoConnect: "Auto Connect", autoConnectSub: "Connect to the last node on startup",
    autoStartNoConnect: "Start at Logon Without Connecting", autoStartNoConnectSub: "Starts elevated in the tray at logon without connecting; no UAC prompt when opening",
    closeToTray: "Close to Tray", closeToTraySub: "Connected: close hides to tray, connection stays up. Disconnected: close quits",
    proxyPort: "Proxy Port", proxyPortSub: "Local mixed proxy port; reconnect to apply",
    allowLan: "Allow LAN Connections", allowLanSub: "Listen on LAN addresses for the proxy port",
    latencyConcurrency: "Delay Test Concurrency", latencyConcurrencySub: "Nodes tested at once in Test All",
    latencyTimeout: "Delay Timeout (ms)", latencyTimeoutSub: "Per-node delay test timeout",
    routeMode: "Routing Mode", routeModeSub: "Reconnect to apply after switching",
    defaultRule: "Default Rule", defaultRuleSub: "For traffic matching no rule (smart routing)",
    ruleDirect: "Direct", ruleProxy: "Proxy", ruleBlock: "Block",
    delayTestUrl: "Delay Test URL", delayTestUrlSub: "URL requested by delay tests; 204 means reachable",
    tunMtu: "TUN MTU", tunMtuSub: "Throughput A/B option; disconnect and reconnect to apply",
    tunMtuAuto: "MTU Auto-Probe", tunMtuAutoSub: "Derive from the physical adapter MTU at connect (1500 adapter = 1400); falls back to 1400; off by default; reconnect to apply",
    tunStrictRoute: "Strict Route (Anti-Leak)", tunStrictRouteSub: "strict_route blocks traffic outside the TUN against DNS leaks; may break connectivity on some PCs; off by default; reconnect to apply",
    tunUdpTimeout: "UDP NAT Timeout", tunUdpTimeoutSub: "How long UDP mappings are kept; default 300s; reconnect to apply",
    tunUdpNatMax: "UDP NAT Session Cap", tunUdpNatMaxSub: "Auto by default (4096-16384 by memory); reconnect to apply", tunUdpNatAuto: "Auto",
    tunUdpFiltering: "UDP NAT Filtering", tunUdpFilteringSub: "Endpoint-independent by default (best compatibility); reconnect to apply",
    udpFilterEndpoint: "Endpoint-independent", udpFilterAddress: "Address-dependent", udpFilterAddrPort: "Address+port-dependent",
    hy2Bbr: "HY2 BBR Profile", hy2BbrSub: "Only for Hysteria2 nodes without their own profile; node values win; follows the node by default; reconnect to apply", hy2BbrFollow: "Follow node",
    hy2Up: "HY2 Up Bandwidth (Mbps)", hy2Down: "HY2 Down Bandwidth (Mbps)",
    hy2BandwidthSub: "0 = follow node/BBR; setting both enables Brutal congestion control; node values win; reconnect to apply",
    frontBandwidth: "Front Bandwidth Test", frontBandwidthSub: "After connecting a chain, manually measure each front's download rate through the exit (about 8 MB per front); recommends only, never auto-switches",
    frontBandwidthRun: "Run Test", frontBandwidthRunning: "Testing... (downloading about 8 MB per front)",
    frontBandwidthLine: "{name}: {mbps} Mbps", frontBandwidthFail: "{name}: failed ({err})",
    blockQuic: "Block QUIC", blockQuicSub: "Block UDP 443 so browsers fall back to TCP",
    bypassLan: "Bypass LAN", bypassLanSub: "LAN / private addresses go direct",
    icmpEcho: "ICMP Echo Routing", icmpEchoSub: "Handle Ping (ICMP Echo) traffic; reconnect to apply",
    manageRuleSets: "Rule Sets", ruleSetsHint: "Applied in smart routing, downloaded remotely.",
    ruleSetAutoUpdate: "Auto-update Rule Sets", ruleSetAutoUpdateSub: "Update remote rule sets on an interval",
    ruleSetInterval: "Update Interval (min)", ruleSetIntervalSub: "Default 1440 (24 hours)",
    githubMirror: "GitHub Mirror", githubMirrorSub: "Mirror prefix for GitHub downloads such as rule sets; empty = origin",
    githubMirrorPh: "Empty = origin",
    subUpdateTimeout: "Subscription Timeout (s)", subUpdateTimeoutSub: "Subscription fetch timeout, 1–120 seconds",
    localDns: "Local DNS", localDnsSub: "DoH for direct traffic; reconnect to apply",
    remoteDns: "Remote DNS", remoteDnsSub: "DoH through the proxy; reconnect to apply",
    dnsCache: "DNS Cache", dnsCacheSub: "Cache resolution results",
    backupDnsEnabled: "Enable Backup DNS", backupDnsEnabledSub: "Use backup DNS when the primary fails; reconnect to apply",
    backupDns: "Backup DNS", backupDnsSub: "Backup DoH address; reconnect to apply",
    backupDnsPh: "https://8.8.8.8/dns-query",
    dnsStrategy: "Resolution Strategy", dnsStrategySub: "IP version preference for DNS; reconnect to apply",
    strategyAuto: "Auto",
    strategyIpv4Only: "IPv4 Only", strategyIpv6Only: "IPv6 Only",
    perAppHint: "Checked direct = local IP; unchecked = proxy by default; a specific exit can be pinned. Smart routing only, not global; reconnect to apply.",
    perAppGlobalHint: "Global proxy mode is active, so the process rules below will not apply; switch to smart routing and reconnect.",
    processSearchPh: "Search processes", filterAria: "Filter", filterAll: "All", filterPinned: "Pinned",
    addProcess: "Add Process", processNamePh: "Process name, e.g. chrome.exe",
    refreshProcesses: "Refresh Process List", autoDomestic: "Auto Direct (Domestic)", setDirect: "Set Direct", exitNodeAria: "Pinned exit node",
    setPinned: "Pin Exit",
    proxyDefaultHint: "Processes without a rule use the proxy by default (proxy = no rule, not listed here).",
    noProcessRulesFiltered: "No process rules match the filter.",
    noProcessRules: "No process rules yet; unset processes use the proxy by default.",
    ruleDirectLocal: "Direct (local IP)", rulePinnedTo: "Pinned exit {node}",
    selectExitFirst: "Select an exit node first.",
    listedProcesses: "Listed {n} processes; pick from the input",
    processListEmpty: "Process list is empty; type a process name manually",
    fillProcessName: "Enter a process name first.",
    fillProcessAndExit: "Enter a process name and select an exit node.",
    diagConn: "Connectivity Check", diagConnSub: "Query the current exit IP", check: "Check",
    querying: "Checking…", diagConnOk: "Connected, exit IP: {ip}",
    diagConnFail: "Check failed (not connected or network unreachable)",
    dnsLeak: "DNS Leak Test", dnsLeakSub: "Check whether resolvers match the exit; gives a verdict on leaks",
    dnsLeakBtn: "Run Test", dnsLeakChecking: "Testing…",
        dnsLeakUnsupported: "This build does not support the DNS leak test.",
    ipv6Leak: "IPv6 Leak Test", ipv6LeakSub: "Check whether IPv6 exits via the proxy or could leak natively",
    ipv6LeakBtn: "Run Test", ipv6LeakChecking: "Testing…",
    ipv6LeakUnsupported: "This build does not support the IPv6 leak test.",
    leakBadgeNoLeak: "No leak", leakBadgeLeakRisk: "Leak risk", leakBadgeEvidence: "Inferred safe",
    leakBadgeInconclusive: "Inconclusive", leakBadgeDisconnected: "Disconnected",
    leakBadgeNoSurface: "No surface", leakBadgeBrokenV6: "IPv6 broken",
    dnsVerdictNoLeak: "Resolver egress ({ips}) matches the exit IP ({exit}); no DNS leak seen.",
    dnsVerdictLeakRisk: "Resolver egress ({ips}) differs from the exit IP ({exit}); DNS leak risk. It may also be the remote DoH provider egress differing from the node exit — check the remote DNS result.",
    dnsVerdictEvidence: "All whoami services failed ({n}); no resolver egress was measured. Remote DoH works and system DNS enters the core via TUN, so no leak is inferred — an inference, not a measurement; retest when services recover.",
    dnsVerdictInconclusive: "Inconclusive: not enough evidence ({n} whoami failures); see details below.",
    dnsVerdictDisconnected: "Disconnected: the system resolver egress is the local network egress; connect and retest to judge leakage.",
    ipv6VerdictNoSurface: "This machine has no global IPv6 address, so there is no native IPv6 leak surface.",
    ipv6VerdictDisconnected: "Disconnected: connect and retest to judge IPv6 leakage (current native IPv6 egress: {native}).",
    ipv6VerdictLeakRiskNative: "Takeover mode is not TUN: apps that ignore the proxy can go direct via native IPv6 ({native}); IPv6 leak risk. TUN takeover captures IPv6 traffic.",
    ipv6VerdictLeakRiskSame: "Proxy IPv6 egress equals the native IPv6 egress ({addr}); IPv6 may not really exit via the node — check the chain.",
    ipv6VerdictNoLeak: "IPv6 exits via the proxy ({proxy}); no IPv6 leak seen.",
    ipv6VerdictEvidence: "Resolution strategy is IPv4 only: AAAA queries are intercepted so apps get no IPv6 addresses, and literal IPv6 traffic is captured by TUN; no IPv6 leak inferred (the proxy IPv6 probe therefore cannot measure — that is not a leak).",
    ipv6VerdictBroken: "IPv6 addresses are allowed but the proxy IPv6 egress fails (native IPv6 works): IPv6 destinations will fail or retry. This is not a leak; switch the strategy to IPv4 only to avoid waits.",
    ipv6VerdictInconclusive: "Inconclusive: IPv6 probe evidence is insufficient (endpoints may be unreachable); see details below.",
    lblResolverEgress: "Resolver egress", lblNativeV6: "Native IPv6 egress", lblProxyV6: "Proxy IPv6 egress",
    lblGlobalV6: "Global IPv6 addresses", lblTakeoverMode: "Takeover mode", lblDnsStrategy: "Resolution strategy",
    lblStrictRoute: "Strict route", lblViaSystem: "system resolver", lblViaDirect: "direct query",
    lblRemoteDns: "Remote DNS", lblLocalDns: "Local DNS", lblBackupDns: "Backup DNS",
    lblOn: "On", lblOff: "Off", lblNone: "None",
    lblTakeoverTun: "TUN", lblTakeoverProxy: "Proxy", lblTakeoverSystem: "System proxy",
    lblStrategyPreferIpv4: "Auto (dual-stack, IPv4 first)",
    leakErrTimeout: "Query timed out", leakErrNoIp: "No usable IP in answer", leakErrNotRun: "Not run",
    leakErrDns: "DNS resolution failed", leakErrConnect: "Connection failed", leakErrHttp: "HTTP error",
    leakErrNotV6: "Reply was not an IPv6 address", leakErrNotConnected: "Not connected, not tested",
    routeTest: "Route Test", routeTestSub: "Enter a domain or IP (optional process) to see the matched rule and exit",
    routeTestTargetPh: "Domain or IP, e.g. www.google.com",
    routeTestProcessPh: "Process name (optional), e.g. chrome.exe",
    routeTesting: "Testing…", routeTestNeedTarget: "Enter a domain or IP first.",
    routeTestUnsupported: "This build does not support the route test.",
    lblTarget: "Target", lblAction: "Action", lblOutbound: "Outbound", lblRule: "Matched rule",
    lblDetail: "Detail", lblVerdict: "Verdict", lblSystemResolver: "System resolver",
    lblExitIp: "Exit IP", lblServer: "Resolver", lblAnswers: "Answers",
    lblLatency: "Latency", lblError: "Error",
    debugMode: "Debug Mode", debugModeSub: "Record detailed logs when on",
    viewLog: "View", clearLog: "Clear", logSearchPh: "Search log",
    logEmpty: "(Log is empty; debug mode is off by default — turn it on and reconnect, then view again)",
    logNoMatch: "(No matching log lines)", logCleared: "Running log cleared.",
    logClearedLocal: "Display cleared (this build's backend cannot clear the log; View may read the old log again).",
    exportBackup: "Export Backup", exportBackupHint: "Subscriptions and all manual-group nodes; settings / rules / theme / chain selections are not backed up.",
    importBackup: "Import Backup", importBackupHint: "Choose a backup file to restore nodes and subscriptions.",
    backupExported: "Backup exported (nodes and subscriptions only)",
    appProduct: "Product", appVersion: "App Version", appCompany: "Company", appLicense: "License", kernelVersion: "Core Version",
    aboutDescLabel: "About", aboutDesc: "Built on the Sing-box core", aboutAddrLabel: "Address",
    checkUpdate: "Check for Updates", checkingUpdate: "Checking…",
    autoCheckUpdate: "Auto-check for Updates",
    autoCheckUpdateSub: "Check for a new version on startup and notify when one is available",
    updateAvailable: "New version {latest} available (current {current})",
    updateLatest: "Already on the latest version {current}.",
    updateCurrentVer: "Current version", updateLatestVer: "Latest version", updateReleasePage: "Release page",
    updateUnsupported: "This build does not support checking for updates.", updateDownload: "Download installer", updateLater: "Later", updateTitle: "New version available",
    rollbackLabel: "Roll Back", rollbackBtn: "Roll back to v{version}",
    rollbackNone: "No backup available (the previous version is backed up on update)",
    rollbackAvailable: "v{version} available (backed up {time})",
    rollbackSame: "Backup is the current version v{version}",
    rollbackInvalid: "Backup failed verification; rollback unavailable",
    rollbackConfirmTitle: "Roll back to the previous version?",
    rollbackConfirmText: "MuBox will disconnect, quit, restore v{version}, and reopen. Nodes and settings are kept.",
    rollbackConfirmBtn: "Disconnect and roll back", rollbackUnsupported: "This build does not support rollback.",
    opFailed: "Operation failed: {err}",
    noticeTitle: "Notice", errorTitle: "Operation Failed", connectFailedTitle: "Connection Failed",
    watchdogTitle: "Connection Lost",
    watchdogBody1: "The core failed 3 liveness probes in a row (one every 3s, about a {sec}s window). The system proxy has been restored and the connection closed.",
    watchdogBody2: "This is not a kill switch: traffic in that window may have failed or gone direct. Traffic now goes direct; reconnect before use.",
    addedFiltered: "Added {added}, filtered {skipped}, {total} total.",
    errorsPrefix: "Errors: {errors}", cannotEmpty: "Cannot be empty; restored the previous value.",
    confirmUpdateAll: "Update all subscriptions?", updatingAllSubs: "Updating all subscriptions…",
    noSubsToUpdate: "No subscription groups to update.",
    updatingSubsCount: "Updating {n} subscriptions one by one…",
    kernelMissing: "Note: this build has no sing-box core; connecting will report an explicit error.",
    modeSwitchedMsg: "Mode switched; tap \"Reconnect to Apply\" on the dashboard to apply.",
    addAria: "Add", addSocks: "Add SOCKS Manually", addNodeManual: "Add Node Manually", back: "← Back", clipboardImport: "Import from Clipboard",
    clipboardImporting: "Importing from clipboard…",
    clipboardUnsupported: "This build does not support clipboard import.",
    clipboardNoResult: "No importable node links found on the clipboard.",
    confirmSaveImport: "Confirm Save", dnsPreResolve: "DNS Pre-resolve",
    dnsPreResolveSub: "Pre-resolve node domains to IPs, bypassing DNS pollution",
    autoUpdate: "Auto Update", dnsServer: "DNS Server", aliDns: "AliDNS",
    dnsOverride: "DNS Override", dnsOverrideSub: "Write pre-resolved IPs into the config",
    confirmBtn: "Confirm", subOptions: "Subscription Options", updateResultTitle: "Update Result", resultTitle: "Result",
    importPreviewInfo: "\"{name}\" has {n} nodes. Confirm to save.",
    importPreviewExisting: "\"{name}\" already exists and will update to {n} nodes. Confirm to save.",
    importPreviewUnsupported: "This build does not support import confirmation.",
    editNodeTitle: "Edit My Node", serverConfig: "Server Configuration", nodeDetailTitle: "Node Detail (read-only)",
    detailBtn: "Detail", nodeCtxManual: "Right-click: Edit / Delete", nodeCtxSub: "Right-click: Detail", secServer: "Server Settings", secTransport: "Transport", secTls: "TLS Settings",
    fConfigName: "Config Name", fServer: "Server Address", fPort: "Server Port", fUuid: "UUID",
    fPassword: "Password", fUsername: "Username", fFlow: "Flow", fPacketEncoding: "Packet Encoding",
    fTransport: "Transport", fHost: "Host", fPath: "Path", fServiceName: "ServiceName",
    fSecurity: "Transport Encryption", fSni: "SNI (Server Name)", fAlpn: "ALPN", fFp: "Fingerprint (TLS)", fFingerprintSha256: "Node Fingerprint SHA256",
    fPublicKey: "Public Key (pbk)", fShortId: "ShortId (sid)", fInsecure: "Allow Insecure (skip cert verify)",
    fObfs: "Obfs Type", fObfsPassword: "Obfs Password", fUpMbps: "Upload Mbps", fDownMbps: "Download Mbps",
    secNone: "None", showSecret: "Show/Hide", nodeNameLabel: "Node Name",
    chainFrontsLabel: "Chain-proxy fronts (multi-select, auto-switch by delay)", chainFrontsTab: "Chain Fronts · {n} selected",
    missingFrontTitle: "Stale front references ({n})", missingFrontBadge: "Stale reference",
    missingFrontDesc: "No matching node after the subscription update; connecting reports an explicit error. Clearing removes only the reference record, never normal checks.",
    missingFrontCombo: "Combo \"{name}\"", missingFrontClear: "Clear", missingFrontClearAll: "Clear all stale references",
    missingFrontConfirmTitle: "Clear stale references",
    missingFrontConfirm: "Clear these stale references? Only the reference records are removed; normal checks, nodes and subscriptions are untouched, effective immediately.\n{list}",
    missingFrontCleared: "Cleared {n} stale front reference(s).",
    missingFrontOtherExits: "Other exits also have stale references: ", missingFrontUnsupported: "This build cannot clear stale references.",
    noCandidates: "No front nodes available.", editSaved: "Node saved.",
    selectedFrontsCount: "Selected {n} · lowest delay auto-picked on connect",
    editUnsupported: "This build does not support editing My Nodes.",
    fillNodeName: "Enter a node name first.",
    saving: "Saving…",
    socksServer: "Server", socksServerPh: "Server address", socksPort: "Port",
    socksUsername: "Username (optional)", socksPassword: "Password (optional)",
    socksFillRequired: "Enter the node name, server and port.",
    socksPortInvalid: "Port must be an integer between 1 and 65535.",
    socksUnsupported: "This build does not support adding SOCKS manually.",
    socksAddFailed: "Failed to add the SOCKS node.", socksAdded: "SOCKS node added.",
    ruleSetUpdateAll: "Update All", ruleSetNeverUpdated: "Not updated (remote)",
    ruleSetUpdatedAt: "Last updated {time}", ruleSetUpdating: "Updating…",
    ruleSetUpdateUnsupported: "This build does not support updating rule sets.",
    ruleSetUpdated: "Rule set updated.", ruleSetsUpdatedAll: "All rule sets updated.",
  },
};
let currentLang = "zh-CN";
function t(key, vars) {
  let text = (I18N[currentLang] && I18N[currentLang][key]) || I18N["zh-CN"][key] || key;
  if (vars) Object.keys(vars).forEach((k) => { text = text.split("{" + k + "}").join(String(vars[k])); });
  return text;
}
function applyLanguage(lang) {
  currentLang = lang === "en-US" ? "en-US" : "zh-CN";
  document.documentElement.lang = currentLang;
  try { window.localStorage.setItem("mubox-language", currentLang); } catch (e) { /* 忽略 */ }
  document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach((el) => { el.placeholder = t(el.dataset.i18nPh); });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => { el.setAttribute("aria-label", t(el.dataset.i18nAria)); });
  const sel = $("languageSelect");
  if (sel) sel.value = currentLang;
  if (status) renderStatus(status);
  renderNodes();
  renderProcessRules();
  renderRuleSetTimes();
  if (!$("manualEditPanel").hidden) { captureCandidateChecks(); renderManualCandidates(); }
  if (fullLog) renderLog();
  if (lastRollbackInfo) renderRollbackInfo(lastRollbackInfo);
  if (lastDnsLeak) renderDnsLeak(lastDnsLeak);
  if (lastIpv6Leak) renderIpv6Leak(lastIpv6Leak);
}
/* 后端结果字段防御式读取：兼容 camelCase / PascalCase 等大小写变体 */
function pick(obj) {
  if (!obj || typeof obj !== "object") return undefined;
  const names = Array.prototype.slice.call(arguments, 1);
  for (const n of names) {
    if (obj[n] !== undefined && obj[n] !== null && obj[n] !== "") return obj[n];
  }
  const lower = {};
  Object.keys(obj).forEach((k) => { lower[k.toLowerCase()] = obj[k]; });
  for (const n of names) {
    const v = lower[String(n).toLowerCase()];
    if (v !== undefined && v !== null && v !== "") return v;
  }
  return undefined;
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
  if (ms < 0) return t("delayTimeout");
  return t("delayUntested");
}
/* 统一主题对话框（Beta4）：结果汇总/提示/确认共用同一应用内
   玻璃主题组件（.overlay + .card.socksDialog.resultDialog，
   变量跟随浅/深主题），替代全部原生弹窗的 wails.localhost
   白框（刘确认预览图：圆角20、主题蓝按钮、删除红色）。
   连续弹窗进同一队列逐个显示，不重叠、不丢失；Esc/点遮罩
   =取消（确认框）或关闭（提示框）；关闭后焦点回原元素。 */
let themedDialogQueue = Promise.resolve();
function enqueueThemedDialog(task) {
  const run = themedDialogQueue.then(task, task);
  themedDialogQueue = run.catch(() => {});
  return run;
}
function ensureThemedDialogOverlay() {
  let overlay = $("resultOverlay");
  if (overlay) return overlay;
  // index.html 正常必有此节点；缺失时动态补建，永不回退原生弹窗
  overlay = document.createElement("div");
  overlay.id = "resultOverlay";
  overlay.className = "overlay themedDialogOverlay";
  overlay.hidden = true;
  overlay.innerHTML =
    '<div class="card socksDialog resultDialog themedDialog" role="dialog" aria-modal="true" aria-labelledby="resultTitle">' +
    '<h2 id="resultTitle"></h2><div id="resultBody" class="resultBody"></div>' +
    '<div class="row resultActions">' +
    '<button id="resultCancelBtn" type="button" hidden></button>' +
    '<button id="resultOkBtn" class="primaryBtn" type="button"></button>' +
    "</div></div>";
  document.body.appendChild(overlay);
  return overlay;
}
function showThemedDialog(opts) {
  return enqueueThemedDialog(() => new Promise((resolve) => {
    const overlay = ensureThemedDialogOverlay();
    const titleEl = $("resultTitle");
    const body = $("resultBody");
    const okBtn = $("resultOkBtn");
    const cancelBtn = $("resultCancelBtn");
    const prevFocus = document.activeElement;
    const isConfirm = !!opts.confirm;
    titleEl.textContent = opts.title || t("resultTitle");
    titleEl.className = opts.kind === "error" ? "dialogTitleError" :
      (opts.kind === "warn" ? "dialogTitleWarn" : "");
    body.textContent = "";
    const lines = (Array.isArray(opts.lines) ? opts.lines : [opts.lines])
      .flatMap((s) => String(s == null ? "" : s).split("\n"))
      .filter((s) => s.trim() !== "");
    for (const line of lines) {
      const div = document.createElement("div");
      div.className = "resultLine" +
        (line.startsWith("⚠") ? " warn" :
          line.startsWith("跳过不支持节点") ? " mutedLine" :
            (opts.kind === "error" ? " errorLine" : ""));
      div.textContent = line;
      body.appendChild(div);
    }
    body.hidden = lines.length === 0;
    cancelBtn.hidden = !isConfirm;
    cancelBtn.textContent = opts.cancelLabel || t("cancel");
    okBtn.textContent = opts.confirmLabel || t("confirmBtn");
    okBtn.className = opts.danger ? "primaryBtn dangerBtn" : "primaryBtn";
    let done = false;
    const finish = (value) => {
      if (done) return;
      done = true;
      overlay.hidden = true;
      okBtn.onclick = null;
      cancelBtn.onclick = null;
      overlay.removeEventListener("click", onBackdrop);
      document.removeEventListener("keydown", onKey, true);
      if (prevFocus && typeof prevFocus.focus === "function" &&
          document.contains(prevFocus)) prevFocus.focus();
      resolve(value);
    };
    const onBackdrop = (e) => { if (e.target === overlay) finish(false); };
    const onKey = (e) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); finish(false); }
    };
    okBtn.onclick = () => finish(true);
    cancelBtn.onclick = () => finish(false);
    overlay.addEventListener("click", onBackdrop);
    document.addEventListener("keydown", onKey, true);
    overlay.hidden = false;
    // 危险确认默认聚焦取消，防回车误删；其余聚焦确定
    (opts.danger ? cancelBtn : okBtn).focus();
  }));
}
function showMessageDialog(title, lines, opts) {
  return showThemedDialog(Object.assign({}, opts, { title, lines, confirm: false }));
}
function showConfirmDialog(title, text, opts) {
  return showThemedDialog(Object.assign({}, opts, {
    title, lines: text ? [text] : [], confirm: true,
  }));
}
/* 结果汇总：行序按刘确认的预览图（每机场一行、⚠ 橙色行、
   跳过不支持折叠灰行、错误红行），走统一队列。 */
function showResultDialog(title, lines) {
  return showMessageDialog(title || t("resultTitle"), lines, {});
}
function showResult(res, title) {
  if (!res) return;
  const parts = [];
  const hasDetails = !!(res.details && res.details.length);
  if (hasDetails) {
    // 订阅更新每机场一行（成功含路线/节点数，失败含分类原因，
    // ⚠ 失效前置行紧随其机场）；message 是重复的汇总头，不再拼
    parts.push(...res.details);
  } else {
    if (res.message) parts.push(res.message);
    if (typeof res.added === "number" && res.added > 0) {
      parts.push(t("addedFiltered", { added: res.added, skipped: res.skipped || 0, total: res.total || 0 }));
    }
  }
  // 不支持节点折叠一行（后端结构化聚合），明细在日志
  if (res.skippedLine) parts.push(res.skippedLine);
  const errors = (res.errors || []).filter(Boolean);
  const detailText = parts.join("\n");
  const errLines = errors.filter((e) => !detailText.includes(e));
  if (hasDetails || errLines.length) {
    // 汇总/失败走主题对话框，不许静默、不再原生弹窗
    showResultDialog(title || (hasDetails ? t("updateResultTitle") : t("resultTitle")),
      [...parts, ...errLines]);
  } else if (parts.length) {
    showToast(parts.join("\n"), "success");
  }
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
  if (!Array.isArray(s.manualProcesses)) s.manualProcesses = [];
  if (!Array.isArray(s.processExits)) s.processExits = [];
  s.blockQuic = bool(s.blockQuic, true);
  s.runningLog = bool(s.runningLog, false);
  s.followSystem = bool(s.followSystem, true);
  s.hideExitIp = bool(s.hideExitIp, false);
  s.nodeSortMode = ["delay", "name", "country", "default"].includes(s.nodeSortMode) ? s.nodeSortMode : "default";
  s.nodeLayout = [1, 2, 4].includes(s.nodeLayout) ? s.nodeLayout : 2;
  s.autoConnect = bool(s.autoConnect, false);
  s.closeToTray = bool(s.closeToTray, true);
  s.proxyPort = num(s.proxyPort, 2080);
  s.allowLan = bool(s.allowLan, false);
  s.latencyConcurrency = num(s.latencyConcurrency, 5);
  s.latencyTimeout = num(s.latencyTimeout, 5000);
  s.defaultRule = ["direct", "proxy", "block"].includes(s.defaultRule) ? s.defaultRule : "proxy";
  s.bypassLan = bool(s.bypassLan, true);
  s.localDns = str(s.localDns, "https://223.5.5.5/dns-query");
  s.remoteDns = str(s.remoteDns, "https://1.1.1.1/dns-query");
  s.dnsCache = bool(s.dnsCache, true);
  s.ruleSetAutoUpdate = bool(s.ruleSetAutoUpdate, true);
  s.ruleSetUpdateInterval = num(s.ruleSetUpdateInterval, 1440);
  s.autoCheckUpdate = bool(s.autoCheckUpdate, true);
  s.language = ["en-US","zh-CN","auto"].includes(s.language) ? s.language : "auto";
  s.icmpEcho = bool(s.icmpEcho, false);
  s.githubMirror = typeof s.githubMirror === "string" ? s.githubMirror.trim() : "";
  s.subUpdateTimeoutSec = Math.min(120, Math.max(1, Math.round(num(s.subUpdateTimeoutSec, 30))));
  s.backupDnsEnabled = bool(s.backupDnsEnabled, true);
  s.backupDns = typeof s.backupDns === "string" ? s.backupDns.trim() : "";
  s.dnsStrategy = ["auto", "ipv4_only", "ipv6_only"].includes(s.dnsStrategy)
    ? s.dnsStrategy : "ipv4_only";
  delete s.excludeSystemProcesses; // 已删除功能：旧存档残留值一律丢弃
  s.delayTestUrl = str(s.delayTestUrl, "https://www.gstatic.com/generate_204");
  s.takeoverMode = ["tun","proxy","system"].includes(s.takeoverMode) ? s.takeoverMode : "tun";
  delete s.tunStack; // 已删除旧栈选项：旧存档残留值一律丢弃（新栈唯一）
  s.tunMtu = [1280,1400,1500].includes(s.tunMtu) ? s.tunMtu : 1400;
  s.tunMtuAuto = bool(s.tunMtuAuto, false);
  s.tunStrictRoute = bool(s.tunStrictRoute, false);
  s.tunUdpTimeoutSec = [60,180,300,600].includes(s.tunUdpTimeoutSec) ? s.tunUdpTimeoutSec : 300;
  s.tunUdpNatMax = [0,4096,8192,16384].includes(s.tunUdpNatMax) ? s.tunUdpNatMax : 0;
  s.tunUdpFiltering = ["endpoint_independent","address_dependent","address_and_port_dependent"].includes(s.tunUdpFiltering) ? s.tunUdpFiltering : "endpoint_independent";
  s.hy2BbrProfile = ["","conservative","standard","aggressive"].includes(s.hy2BbrProfile) ? s.hy2BbrProfile : "";
  s.hy2UpMbps = Math.min(10000, Math.max(0, Math.round(num(s.hy2UpMbps, 0))));
  s.hy2DownMbps = Math.min(10000, Math.max(0, Math.round(num(s.hy2DownMbps, 0))));
  s.blockProcesses = Array.isArray(s.blockProcesses) ? s.blockProcesses : [];
  s.customRules = Array.isArray(s.customRules) ? s.customRules : [];
  s.dnsTimeoutSec = [3,5,10,20].includes(s.dnsTimeoutSec) ? s.dnsTimeoutSec : 10;
  s.customRuleSets = Array.isArray(s.customRuleSets) ? s.customRuleSets : [];
  s.combos = Array.isArray(s.combos) ? s.combos : [];
  s.activeCombo = typeof s.activeCombo === "string" ? s.activeCombo : "";
  s.failoverEnabled = bool(s.failoverEnabled, false);
  s.failoverCandidates = Array.isArray(s.failoverCandidates) ? s.failoverCandidates : [];
  s.healthIntervalSec = num(s.healthIntervalSec, 60);
  s.collapsedGroups = Array.isArray(s.collapsedGroups) ? s.collapsedGroups : [];
  s.mergedSubscriptions = bool(s.mergedSubscriptions, false);
  s.autoStart = bool(s.autoStart, false);
  s.autoStartNoConnect = bool(s.autoStartNoConnect, false);
  if (s.autoStartNoConnect) s.autoStart = true;
  s.startMinimized = bool(s.startMinimized, false);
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
let currentPage = "dashboard";
const pageHistory = [];
// 网络诊断：点返回（或切走）恢复原样——清空全部检测结果/输入、收起排行与运行配置，
// 下次进入是初始页面；在途检测用序号作废，迟到结果不再回写已清空的页面（Liu 2026-12-23）
let diagRunSeq = 0;
let lastDnsLeak = null;
let lastRollbackInfo = null; // 关于页退回行状态，applyLanguage 重绘用
let lastIpv6Leak = null;
function resetDiagnosePage() {
  diagRunSeq++;
  ["diagConnResult", "dnsLeakVerdict", "dnsLeakDetail", "ipv6LeakVerdict",
   "ipv6LeakDetail", "diagRouteResult", "dnsQueryResult",
   "trafficRankResult", "exportConfigResult"].forEach((id) => {
    const el = $(id); if (el) el.textContent = "";
  });
  ["routeTestTarget", "routeTestProcess", "dnsQueryHost"].forEach((id) => {
    const el = $(id); if (el) el.value = "";
  });
  [["trafficRankResult", "trafficRankToggleBtn"],
   ["exportConfigResult", "exportConfigToggleBtn"]].forEach(([resultId, toggleId]) => {
    const el = $(resultId), btn = $(toggleId);
    if (el) el.hidden = true;
    if (btn) { btn.hidden = true; btn.textContent = "折叠"; btn.setAttribute("aria-expanded", "true"); }
  });
  ["dnsLeakBadge", "ipv6LeakBadge"].forEach((id) => {
    const el = $(id); if (el) { el.hidden = true; el.textContent = ""; el.className = "leakBadge"; }
  });
  lastDnsLeak = null; lastIpv6Leak = null;
  ["dnsLeakBtn", "ipv6LeakBtn"].forEach((id) => {
    const btn = $(id); if (btn) btn.disabled = false;
  });
  const content = document.querySelector(".content");
  if (content) content.scrollTop = 0;
}
function gotoPage(page, isBack) {
  // 离开网络诊断页重置检测结果，下次进入是初始页面。
  if (currentPage === "diagnose" && page !== "diagnose") resetDiagnosePage();
  if (page === "log") loadLog(); // 进运行日志自动读取
  if (!isBack && page !== currentPage) pageHistory.push(currentPage);
  currentPage = page;
  document.querySelectorAll(".navItem").forEach((b) =>
    b.classList.toggle("active", b.dataset.page === page));
  document.querySelectorAll(".page").forEach((p) =>
    p.classList.toggle("active", p.id === "page-" + page));
  // Rule-set times live on the route page; reload on entry so a
  // background auto-update shows even if its event was missed.
  if (page === "route" && typeof loadRuleSets === "function") loadRuleSets(false).catch(() => null);
  if (page === "nodes") scheduleVirtualUpdate();
  if (page !== "nodes") {
    // 服务器配置底部已无取消/返回（Liu 2026-12-23），顶部返回即收起面板
    const mep = $("manualEditPanel");
    if (mep && !mep.hidden && typeof hideManualEditPanel === "function") hideManualEditPanel();
    else if (mep) mep.hidden = true;
  }
  closeMenus();
}
function goBackPage() {
  // Liu: 返回直接回主界面，不一层一层退。
  pageHistory.length = 0;
  gotoPage("dashboard", true);
}
// 各子页面标题前加返回按钮，直接回主界面
document.querySelectorAll(".page").forEach((p) => {
  if (p.id === "page-dashboard") return;
  const title = p.querySelector(".pageTitle");
  if (!title) return;
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "backBtn";
  btn.dataset.i18n = "back";
  btn.textContent = "← 返回";
  btn.onclick = goBackPage;
  const row = title.closest(".pageTitleRow");
  if (row) row.insertBefore(btn, title);
  else {
    const wrap = document.createElement("div");
    wrap.className = "pageTitleRow";
    title.parentNode.insertBefore(wrap, title);
    wrap.append(btn, title);
  }
});
document.querySelectorAll(".navItem").forEach((btn) => {
  btn.onclick = () => gotoPage(btn.dataset.page);
});

/* ---------- 跟随系统（侧边栏开关，默认开，关=固定浅色） ---------- */
const systemDarkQuery = window.matchMedia("(prefers-color-scheme: dark)");
function applyTheme() {
  const follow = document.documentElement.classList.contains("follow-system");
  document.documentElement.dataset.theme = (follow && systemDarkQuery.matches) ? "dark" : "light";
}
function applyFollowSystem(follow) {
  $("followSystem").checked = !!follow;
  document.documentElement.classList.toggle("follow-system", !!follow);
  applyTheme();
  try { window.localStorage.setItem("mubox-follow-system", follow ? "1" : "0"); } catch (e) { /* 忽略 */ }
}
// 系统深/浅色实时切换：只换主题类，250ms 过渡，不重启、不重连
if (typeof systemDarkQuery.addEventListener === "function") {
  systemDarkQuery.addEventListener("change", applyTheme);
} else if (typeof systemDarkQuery.addListener === "function") {
  systemDarkQuery.addListener(applyTheme);
}

/* ---------- 自绘标题栏（圆角外壳）：最小化/关闭进托盘，固定大小无最大化 ---------- */
(function initWindowControls() {
  const rt = () => window.runtime || {};
  $("winMinBtn").onclick = () => { if (rt().WindowMinimise) rt().WindowMinimise(); };
  // 红叉直达后端 HideToTray：连接中隐藏进托盘不断连，未连接真退出
  // （不依赖 WindowClose 触发 OnBeforeClose，真机曾直接退出）
  $("winCloseBtn").onclick = async () => {
    try { if (window.go && window.go.main && window.go.main.App) await window.go.main.App.HideToTray(); return; } catch (e) {}
    if (rt().WindowHide) rt().WindowHide();
  };
  // 固定标准大小（880x660）：标题栏双击不最大化、不改变大小
  $("titlebar").ondblclick = (ev) => { ev.preventDefault(); };
  if (window.MUBOX_CAT_IMAGE) {
    $("catImg").src = window.MUBOX_CAT_IMAGE;
  }
})();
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
/* ---------- 合并订阅（侧边栏开关，默认关，持久化） ---------- */
$("mergedSubs").onchange = () => run(async () => {
  if (!settings) return;
  settings.mergedSubscriptions = $("mergedSubs").checked;
  if (!settings.mergedSubscriptions && selectedNodeGroup === t("mergedGroup")) {
    selectedNodeGroup = ""; // renderNodes falls back to selected node's group
  }
  await saveSettings();
  renderNodes();
});

/* ---------- 仪表盘 ---------- */
function maskExitIp(ip) {
  const v = typeof ip === "string" ? ip.trim() : "";
  const v4 = v.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (v4) return v4[1] + "." + v4[2] + ".***.***";
  if (v.includes(":")) return v.split(":").slice(0, 2).join(":") + ":***";
  return "***";
}
function isValidIp(ip) {
  const v = typeof ip === "string" ? ip.trim() : "";
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(v) || /^[0-9a-fA-F:]*:[0-9a-fA-F:]+$/.test(v);
}
function exitIpDisplay() {
  if (settings && settings.hideExitIp) {
    return t("exitIpPrefix") + (lastExitIp ? maskExitIp(lastExitIp) : "***");
  }
  return t("exitIpPrefix") + (lastExitIp || "—");
}
// Zero-value Status guard (v1.0.5Beta1): some results once
// carried an empty status (kernelBuiltIn:false, no mode/node),
// which popped the "no sing-box core" warning on a healthy build
// and flashed the UI disconnected. The backend now always fills
// a real status; this is the frontend belt-and-braces.
function isZeroStatus(st) {
  return !!st && typeof st === "object" && !st.connected &&
    st.kernelBuiltIn === false && !st.mode && !st.nodeName &&
    !st.selectedId && !st.message && !st.trafficUp && !st.trafficDown;
}
function renderStatus(st) {
  if (!st) return;
  // A zero status arriving after a trustworthy one is stale junk,
  // never a real disconnect: keep showing the last real state.
  // With no trustworthy predecessor (genuine stub build) it still
  // renders, so the missing-kernel warning keeps working there.
  if (isZeroStatus(st) && status && (status.kernelBuiltIn === true || status.connected)) return;
  status = st;
  const connected = !!st.connected;
  const capsule = $("statusCapsule");
  capsule.textContent = connecting ? t("connecting") : (connected ? t("statusConnected") : t("statusDisconnected"));
  capsule.classList.toggle("on", connected && !connecting);
  capsule.classList.toggle("busy", connecting);
  const mode = (settings && settings.mode) || st.mode || "global";
  $("modeSmart").classList.toggle("active", mode === "smart");
  $("modeGlobal").classList.toggle("active", mode === "global");
  $("routeModeSmart").checked = mode === "smart";
  $("routeModeGlobal").checked = mode === "global";
  $("perAppGlobalHint").hidden = mode !== "global";

  // Backend selectedId is authoritative: tray switch / select-fastest /
  // failover change the selection without touching the local nodes list,
  // whose stale `selected` flag kept the config capsule on the old group
  // (Liu: airport node selected, capsule still showed the old group).
  const selNode = nodes.find((n) => st.selectedId && n.id === st.selectedId) ||
    nodes.find((n) => n.selected) ||
    nodes.find((n) => st.nodeName && n.name === st.nodeName);
  if (st.selectedId) nodes.forEach((n) => { n.selected = n.id === st.selectedId; });
  $("nodeCapsuleName").textContent = st.nodeName
    ? displayNodeName(st.nodeName, selNode && selNode.country)
    : t("noNodeSelected");
  $("configCapsuleName").textContent = st.selectedGroup ||
    (selNode ? (selNode.groupName || selNode.source || t("selfBuilt")) : "—");
  const capsuleFlag = $("nodeCapsuleFlag");
  const capsuleCountry = normalizeCountry(selNode && selNode.country);
  if (capsuleCountry) {
    capsuleFlag.hidden = false;
    paintFlagIcon(capsuleFlag, capsuleCountry);
  } else {
    capsuleFlag.hidden = true;
    delete capsuleFlag.dataset.country;
    capsuleFlag.textContent = "";
    capsuleFlag.classList.remove("flagSvg");
    capsuleFlag.removeAttribute("title");
  }
  const chain = $("chainLine");
  if (st.chainText) {
    chain.textContent = "";
    const fronts = Array.isArray(st.chainFronts) && st.chainFronts.length ? st.chainFronts : [];
    if (fronts.length) {
      chain.appendChild(document.createTextNode("链式："));
      fronts.forEach((frontName, i) => {
        if (i) chain.appendChild(document.createTextNode(" / "));
        const frontNode = nodes.find((n) => n.name === frontName);
        const flag = createFlagIcon(frontNode && frontNode.country);
        if (flag) chain.appendChild(flag);
        chain.appendChild(document.createTextNode(displayNodeName(frontName, frontNode && frontNode.country)));
      });
      chain.appendChild(document.createTextNode(" → "));
      const exitFlag = createFlagIcon(selNode && selNode.country);
      if (exitFlag) chain.appendChild(exitFlag);
      chain.appendChild(document.createTextNode(displayNodeName(st.nodeName, selNode && selNode.country)));
    } else {
      chain.textContent = st.chainText;
    }
    chain.hidden = false;
  } else { chain.textContent = ""; chain.hidden = true; }
  // 节点切换/重连后自动刷新出口 IP：选中节点变化或刚连接时
  // 清掉旧出口并重新获取（旧逻辑只在未连接->已连接时获取，
  // 连接中换节点出口 IP 不更新，Liu 真机反馈）。
  const nodeKey = (st.selectedId || st.nodeName || "") + "|" + (st.connectedAt || "");
  if (connected && (!wasConnected || nodeKey !== lastExitNodeKey)) {
    lastExitIp = "";
    scheduleExitIpAutoFetch();
  }
  lastExitNodeKey = connected ? nodeKey : "";
  if (st.exitIp && isValidIp(st.exitIp) && st.exitIp !== lastExitIp) lastExitIp = st.exitIp;
  if (!connected) { lastExitIp = ""; exitIpFetchToken++; }
  wasConnected = connected;
  $("exitIpLine").textContent = exitIpDisplay();
  $("hideExitIpBtn").textContent = (settings && settings.hideExitIp) ? "🙈" : "👁";

  const cat = $("catBtn");
  cat.classList.toggle("connected", connected && !connecting);
  cat.classList.toggle("connecting", connecting);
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

  const traffic = "↑ " + fmtBytes(st.trafficUp) + "  ↓ " + fmtBytes(st.trafficDown);
  $("trafficLine").textContent = traffic;
  $("speedLine").textContent = "↑ " + fmtSpeed(st.speedUp) + "  ↓ " + fmtSpeed(st.speedDown);
  $("reconnectBtn").hidden = !(connected && st.activeMode && mode !== st.activeMode);

  // Connected implies the kernel exists: never warn missing-core
  // on a live connection, whatever a stale status claims.
  const kernelMissing = st.kernelBuiltIn === false && !connected;
  if (kernelMissing) {
    if (lastStatusMessage !== t("kernelMissing")) setMessage(t("kernelMissing"), "error");
  } else if (st.message && st.message !== lastStatusMessage) {
    setMessage(st.message);
  }
  lastStatusMessage = kernelMissing ? t("kernelMissing") : (st.message || "");
  // 启动时从 .bak 恢复（或主/备均损坏）：弹窗提示一次，不静默用默认状态
  if (st.stateRecovery && !stateRecoveryShown) {
    stateRecoveryShown = true;
    showMessageDialog(t("noticeTitle"), [st.stateRecovery], { kind: "error" });
  }
}

function fmtDuration(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  const pad = (x) => String(x).padStart(2, "0");
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  return h > 0 ? pad(h) + ":" + pad(m) + ":" + pad(sec) : pad(m) + ":" + pad(sec);
}
function updateConnDuration() {
  // Hidden to tray: skip DOM writes so Chromium can trim/freeze the
  // renderer instead of being woken every second (memory, Liu 212MB).
  // trayHidden is backend-reported: WebView2 does not reliably set
  // document.hidden when the host window is hidden to tray.
  if (document.hidden || trayHidden) return;
  if (connectedSinceMs) $("connDuration").textContent = fmtDuration(Date.now() - connectedSinceMs);
}
setInterval(updateConnDuration, 1000);

/* ---------- 底部中间卡：60 秒实时流量曲线 ----------
   数据源复用现有状态轮询（后端 1 秒 clash_api 计数、前端 1 秒
   GetStatus），三处对齐 1 秒真实显示；前端 1 秒采样当前速度滚动 60 点。
   蓝线下行（speedDown）、绿线上行（speedUp）。仅仪表盘可见且窗口未隐藏时采样绘制，托盘隐藏
   停绘；断开时归零并变灰。 */
const trafficChartDown = new Array(60).fill(0);
const trafficChartUp = new Array(60).fill(0);
function drawTrafficChart() {
  const cv = $("trafficChart");
  if (!cv) return;
  const dpr = window.devicePixelRatio || 1;
  const w = cv.clientWidth, h = cv.clientHeight;
  if (!w || !h) return;
  if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
    cv.width = Math.round(w * dpr); cv.height = Math.round(h * dpr);
  }
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);
  const connected = !!(status && status.connected);
  const max = Math.max(1024, ...trafficChartDown, ...trafficChartUp);
  const line = (data, stroke, fill) => {
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = (i / (data.length - 1)) * (w - 2) + 1;
      const y = h - 3 - (Math.max(0, v) / max) * (h - 10);
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    if (fill) {
      ctx.save();
      ctx.lineTo(w - 1, h - 2); ctx.lineTo(1, h - 2); ctx.closePath();
      ctx.fillStyle = fill; ctx.fill(); ctx.restore();
      ctx.beginPath();
      data.forEach((v, i) => {
        const x = (i / (data.length - 1)) * (w - 2) + 1;
        const y = h - 3 - (Math.max(0, v) / max) * (h - 10);
        i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
      });
    }
    ctx.strokeStyle = stroke; ctx.lineWidth = 1.8;
    ctx.lineJoin = "round"; ctx.stroke();
  };
  if (connected) {
    line(trafficChartDown, "#2d87f5", "rgba(45,135,245,0.22)");
    line(trafficChartUp, "#2dbd7d", null);
  } else {
    const cs = getComputedStyle(document.documentElement);
    line(trafficChartDown, cs.getPropertyValue("--muted").trim() || "#999", null);
    line(trafficChartUp, cs.getPropertyValue("--border").trim() || "#ccc", null);
  }
}
function sampleTrafficChart() {
  if (document.hidden || trayHidden) return;
  const page = $("page-dashboard");
  if (!page || !page.classList.contains("active")) return;
  const connected = !!(status && status.connected);
  trafficChartDown.push(connected ? Math.max(0, status.speedDown || 0) : 0);
  trafficChartUp.push(connected ? Math.max(0, status.speedUp || 0) : 0);
  trafficChartDown.shift(); trafficChartUp.shift();
  drawTrafficChart();
}
setInterval(sampleTrafficChart, 1000);
// 配置胶囊只显示，不可点击跳转（Liu）
$("nodeCapsule").onclick = () => gotoPage("nodes");

$("catBtn").onclick = () => run(async () => {
  if (connecting) return;
  connecting = true;
  renderStatus(status || {});
  try {
    // No frontend-invented timeout: the backend connect may
    // legitimately take longer than any UI guess, and declaring
    // "连接超时" while it later succeeds (or is still working)
    // is a fake state. Stay in the honest connecting state
    // until the backend itself returns, then render its status.
    const st = await ((status && status.connected) ? App().Disconnect() : App().Connect());
    connecting = false;
    renderStatus(st);
    if (st && st.message) setMessage(st.message);
    // The green prompt line was removed at Liu's request, so a
    // failed start was completely silent — the cat simply did
    // nothing. Surface connect failures in a dialog he can
    // screenshot; success/disconnect stay quiet.
    if (st && !st.connected && st.message && st.message !== "已断开") {
      showMessageDialog(t("connectFailedTitle"), [st.message], { kind: "error" });
    }
  } finally {
    connecting = false;
    renderStatus(await App().GetStatus().catch(() => status || {}));
  }
});
$("reconnectBtn").onclick = () => run(async () => {
  const st = await App().Reconnect();
  renderStatus(st);
  if (st && st.message) setMessage(st.message);
});
async function refreshExitIp() {
  const res = await App().ExitIP();
  const raw = (res && typeof res === "object") ? (res.ip || res.exitIp || "") : res;
  const ip = isValidIp(raw) ? String(raw).trim() : "";
  if (ip) lastExitIp = ip;
  return ip;
}
// 连接成功后自动获取出口 IP（失败重试 1s/3s/6s，仍失败显示 —，不假报）
function scheduleExitIpAutoFetch() {
  const token = ++exitIpFetchToken;
  [0, 1000, 3000, 6000].forEach((delay) => {
    setTimeout(async () => {
      if (token !== exitIpFetchToken || lastExitIp) return;
      if (!(status && status.connected)) return;
      const ip = await refreshExitIp().catch(() => "");
      if (ip && status) renderStatus(status);
    }, delay);
  });
}
$("exitIpBtn").onclick = () => run(async () => {
  if (!(settings && settings.hideExitIp)) $("exitIpLine").textContent = t("exitIpPrefix") + t("exitIpQuerying");
  const ip = await refreshExitIp();
  $("exitIpLine").textContent = (settings && settings.hideExitIp)
    ? exitIpDisplay()
    : t("exitIpPrefix") + (ip || t("exitIpFailed"));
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
});
$("modeSmart").onclick = () => setMode("smart");
$("modeGlobal").onclick = () => setMode("global");

$("clearTrafficBtn").onclick = () => run(async () => {
  if (!hasMethod("ClearTraffic")) { setMessage(t("clearTrafficUnsupported")); return; }
  const st = await App().ClearTraffic();
  if (st && typeof st === "object") renderStatus(st);
  else renderStatus(await App().GetStatus().catch(() => status || {}));
  setMessage((st && st.message) || t("trafficCleared"));
});
let subUpdating = false; // 订阅更新防重复点（全部/单个/顾问共用）
async function updateSubscriptionsUI(scope) {
  // scope: "all" 或单个分组对象。立刻显示进行中进度条并禁用按钮，
  // 完成 showResult 汇总每机场成功/失败；失败弹框，不再静默。
  if (subUpdating) { showToast(t("updatingAllSubs"), "progress"); return; }
  const btn = $("updateAllSubsBtn");
  subUpdating = true;
  if (btn) btn.disabled = true;
  const dismiss = showToast(
    scope === "all" ? t("updatingAllSubs") : t("updatingGroup", { name: scope.name }),
    "progress", true);
  try {
    if (scope === "all") {
      if (hasMethod("UpdateAllSubscriptions")) {
        showResult(await App().UpdateAllSubscriptions(), t("updateResultTitle"));
      } else {
        const subs = groups.filter((g) => g.kind === "subscription" && g.enabled !== false);
        if (!subs.length) { showToast(t("noSubsToUpdate")); return; }
        if (!hasMethod("UpdateSubscription")) { showMessageDialog(t("noticeTitle"), [t("updateSubUnsupported")]); return; }
        for (const g of subs) showResult(await App().UpdateSubscription(g.id), t("updateResultTitle"));
      }
    } else {
      if (!hasMethod("UpdateSubscription")) { showMessageDialog(t("noticeTitle"), [t("updateSubUnsupported")]); return; }
      showResult(await App().UpdateSubscription(scope.id), t("updateResultTitle"));
    }
    await refresh();
  } finally {
    dismiss();
    subUpdating = false;
    if (btn) btn.disabled = false;
  }
}
$("updateAllSubsBtn").onclick = () => run(async () => {
  if (subUpdating) { showToast(t("updatingAllSubs"), "progress"); return; }
  if (!await showConfirmDialog(t("confirmUpdateAll"), "")) return;
  await updateSubscriptionsUI("all");
});
$("homeDelayTestBtn").onclick = () => {
  gotoPage("nodes");
  $("testAllBtn").click();
};


/* ---------- 节点列表 ---------- */
function delayClass(ms) {
  if (ms > 0 && ms < 150) return "good";
  if (ms >= 150 && ms <= 300) return "warn";
  if (ms > 300 || ms < 0) return "bad";
  return "untested";
}
function normalizeCountry(country) {
  const code = typeof country === "string" ? country.trim().toUpperCase() : "";
  if (!/^[A-Z]{2}$/.test(code)) return "";
  return code === "UK" ? "GB" : code;
}
function displayNodeName(name, country) {
  const original = typeof name === "string" ? name : "";
  const code = normalizeCountry(country);
  if (!code || !original) return original;
  const prefixes = code === "GB" ? ["UK", "GB"] : [code];
  for (const prefix of prefixes) {
    const m = original.match(new RegExp("^\\s*[\\[【(]?\\s*" + prefix + "\\s*[\\]】)]?\\s*([-_·|/]\\s*)?", "i"));
    if (!m) continue;
    const rest = original.slice(m[0].length);
    if (!rest) continue;
    // 仅当代码后是分隔符/括号，或直接接非 ASCII（如中文）时才去前缀，避免误伤 USA、JP01 等原名
    const suffix = m[0].slice(m[0].toUpperCase().indexOf(prefix) + prefix.length);
    const hadSeparator = suffix.length > 0;
    if (hadSeparator || rest.charCodeAt(0) > 127) return rest;
  }
  return original;
}
function protocolText(protocol) {
  return typeof protocol === "string" ? protocol.trim().toUpperCase() : "";
}
/* 内嵌 SVG 矢量国旗（viewBox 24x16，离线、无外链、缩放不糊）；
   覆盖机场常用国家/地区，未覆盖的回退 CSS 渐变旗/两字母。 */
function flagStar(cx, cy, r, fill) {
  let pts = "";
  for (let i = 0; i < 10; i++) {
    const rad = i % 2 ? r * 0.42 : r;
    const a = -Math.PI / 2 + i * Math.PI / 5;
    pts += (cx + rad * Math.cos(a)).toFixed(2) + "," + (cy + rad * Math.sin(a)).toFixed(2) + " ";
  }
  return '<polygon points="' + pts.trim() + '" fill="' + fill + '"/>';
}
function flagH(colors) { const h = 16 / colors.length; return colors.map((c, i) => '<rect y="' + (i * h).toFixed(2) + '" width="24" height="' + (h + 0.05).toFixed(2) + '" fill="' + c + '"/>').join(""); }
function flagV(colors) { const w = 24 / colors.length; return colors.map((c, i) => '<rect x="' + (i * w).toFixed(2) + '" width="' + (w + 0.05).toFixed(2) + '" height="16" fill="' + c + '"/>').join(""); }
function flagCross(bg, fg, inner) {
  return '<rect width="24" height="16" fill="' + bg + '"/><rect x="6" width="4.4" height="16" fill="' + fg + '"/><rect y="5.8" width="24" height="4.4" fill="' + fg + '"/>' +
    (inner ? '<rect x="7" width="2.4" height="16" fill="' + inner + '"/><rect y="6.8" width="24" height="2.4" fill="' + inner + '"/>' : "");
}
const FLAG_SVG = {
  JP: '<rect width="24" height="16" fill="#fff"/><circle cx="12" cy="8" r="3.6" fill="#bc002d"/>',
  HK: '<rect width="24" height="16" fill="#de2910"/>' + [0,1,2,3,4].map(i=>'<ellipse cx="'+(12+3.4*Math.sin(i*1.2566)).toFixed(2)+'" cy="'+(8-3.4*Math.cos(i*1.2566)).toFixed(2)+'" rx="1.5" ry="2.6" fill="#fff" transform="rotate('+(i*72)+' '+(12+3.4*Math.sin(i*1.2566)).toFixed(2)+' '+(8-3.4*Math.cos(i*1.2566)).toFixed(2)+')"/>').join(""),
  CN: '<rect width="24" height="16" fill="#de2910"/>' + flagStar(5,4.5,2.6,"#ffde00") + flagStar(9.5,2.2,0.9,"#ffde00") + flagStar(11,4.2,0.9,"#ffde00") + flagStar(11,6.8,0.9,"#ffde00") + flagStar(9.5,8.8,0.9,"#ffde00"),
  TW: '<rect width="24" height="16" fill="#fe0000"/><rect width="12" height="8" fill="#000095"/><circle cx="6" cy="4" r="2.2" fill="#fff"/><circle cx="6" cy="4" r="1.15" fill="#000095"/>',
  SG: flagH(["#ef3340","#fff"]) + '<circle cx="4.6" cy="4" r="2.5" fill="#fff"/><circle cx="5.7" cy="4" r="2.1" fill="#ef3340"/>' + flagStar(8.6,2.2,0.75,"#fff") + flagStar(10.2,3.4,0.75,"#fff") + flagStar(9.4,5.4,0.75,"#fff") + flagStar(7.4,5.4,0.75,"#fff") + flagStar(6.8,3.4,0.75,"#fff"),
  KR: '<rect width="24" height="16" fill="#fff"/><path d="M8.4 8a3.6 3.6 0 0 1 7.2 0 1.8 1.8 0 0 1-3.6 0 1.8 1.8 0 0 0-3.6 0z" fill="#cd2e3a"/><path d="M15.6 8a3.6 3.6 0 0 1-7.2 0 1.8 1.8 0 0 1 3.6 0 1.8 1.8 0 0 0 3.6 0z" fill="#0047a0"/>',
  US: Array.from({length:7},(_,i)=>'<rect y="'+(i*16/7).toFixed(2)+'" width="24" height="2.34" fill="'+(i%2?"#fff":"#b22234")+'"/>').join("") + '<rect width="10.5" height="8.6" fill="#3c3b6e"/>' + [0,1,2,3].map(r=>[0,1,2,3,4].map(c=>flagStar(1.3+c*2,1.3+r*2,0.55,"#fff")).join("")).join(""),
  GB: '<rect width="24" height="16" fill="#012169"/><path d="M0 0l24 16M24 0L0 16" stroke="#fff" stroke-width="3.2"/><path d="M0 0l24 16M24 0L0 16" stroke="#c8102e" stroke-width="1.1"/><rect x="9.6" width="4.8" height="16" fill="#fff"/><rect y="5.6" width="24" height="4.8" fill="#fff"/><rect x="10.6" width="2.8" height="16" fill="#c8102e"/><rect y="6.6" width="24" height="2.8" fill="#c8102e"/>',
  DE: flagH(["#000","#dd0000","#ffcc00"]), FR: flagV(["#0055a4","#fff","#ef4135"]),
  NL: flagH(["#ae1c28","#fff","#21468b"]), LU: flagH(["#ef3340","#fff","#00a2e1"]),
  CA: '<rect width="24" height="16" fill="#fff"/><rect width="6" height="16" fill="#d80621"/><rect x="18" width="6" height="16" fill="#d80621"/><path d="M12 3l1 2.2 2-.8-1 2.1 2.2.6-2.4 1.6.7 2.3-2.5-1.2L9.5 12l.7-2.3L7.8 8.1 10 7.5 9 5.4l2 .8z" fill="#d80621"/>',
  AU: '<rect width="24" height="16" fill="#00247d"/>' + flagStar(6,11.5,1.8,"#fff") + flagStar(18,3.5,1.1,"#fff") + flagStar(18,12,1.1,"#fff") + flagStar(15.6,7.6,1,"#fff") + flagStar(20.4,7.6,1,"#fff") + flagStar(19.2,9.6,0.7,"#fff") + '<path d="M0 0l10 6.5M10 0L0 6.5" stroke="#fff" stroke-width="1.4"/><rect x="4" width="2" height="6.5" fill="#fff"/><rect y="2.2" width="10" height="2" fill="#fff"/><rect x="4.45" width="1.1" height="6.5" fill="#c8102e"/><rect y="2.65" width="10" height="1.1" fill="#c8102e"/>',
  NZ: '<rect width="24" height="16" fill="#00247d"/>' + flagStar(18,3.5,1.2,"#cc142b") + flagStar(18,12,1.2,"#cc142b") + flagStar(15.8,7.6,1.1,"#cc142b") + flagStar(20.2,7.6,1.1,"#cc142b") + '<path d="M0 0l10 6.5M10 0L0 6.5" stroke="#fff" stroke-width="1.4"/><rect x="4" width="2" height="6.5" fill="#fff"/><rect y="2.2" width="10" height="2" fill="#fff"/><rect x="4.45" width="1.1" height="6.5" fill="#c8102e"/><rect y="2.65" width="10" height="1.1" fill="#c8102e"/>',
  IN: flagH(["#ff9933","#fff","#138808"]) + '<circle cx="12" cy="8" r="1.9" fill="none" stroke="#000080" stroke-width="0.7"/><circle cx="12" cy="8" r="0.45" fill="#000080"/>',
  TH: '<rect width="24" height="16" fill="#a51931"/><rect y="2.7" width="24" height="10.6" fill="#f4f5f8"/><rect y="5.3" width="24" height="5.4" fill="#2d2a4a"/>',
  VN: '<rect width="24" height="16" fill="#da251d"/>' + flagStar(12,8,3.6,"#ffde00"),
  MY: Array.from({length:7},(_,i)=>'<rect y="'+(i*16/7).toFixed(2)+'" width="24" height="2.34" fill="'+(i%2?"#fff":"#cc0001")+'"/>').join("") + '<rect width="12" height="8.6" fill="#010066"/><circle cx="4.4" cy="4.3" r="2.4" fill="#fc0"/><circle cx="5.5" cy="4.3" r="2" fill="#010066"/>' + flagStar(9,4.3,1.7,"#fc0"),
  PH: flagH(["#0038a8","#ce1126"]) + '<path d="M0 0l10 8L0 16z" fill="#fff"/>' + flagStar(3.4,8,1.3,"#fcd116"),
  RU: flagH(["#fff","#0039a6","#d52b1e"]), SI: flagH(["#fff","#005da4","#ed1c24"]), SK: flagH(["#fff","#0b4ea2","#ee1c25"]),
  TR: '<rect width="24" height="16" fill="#e30a17"/><circle cx="9.5" cy="8" r="4" fill="#fff"/><circle cx="10.5" cy="8" r="3.2" fill="#e30a17"/>' + flagStar(16.5,8,1.9,"#fff"),
  IT: flagV(["#009246","#fff","#ce2b37"]), MX: flagV(["#006847","#fff","#ce1126"]),
  ES: '<rect width="24" height="16" fill="#aa151b"/><rect y="4" width="24" height="8" fill="#f1bf00"/>',
  CH: '<rect width="24" height="16" fill="#da291c"/><rect x="10" y="3" width="4" height="10" fill="#fff"/><rect x="7" y="6" width="10" height="4" fill="#fff"/>',
  SE: flagCross("#006aa7","#fecc00"), DK: flagCross("#c8102e","#fff"), FI: flagCross("#fff","#002f6c"),
  NO: flagCross("#ba0c2f","#fff","#00205b"), IS: flagCross("#02529c","#fff","#dc1e35"),
  PL: flagH(["#fff","#dc143c"]), ID: flagH(["#e70011","#fff"]), MC: flagH(["#ce1126","#fff"]),
  BR: '<rect width="24" height="16" fill="#009739"/><path d="M12 1.6L22 8 12 14.4 2 8z" fill="#ffdf00"/><circle cx="12" cy="8" r="3.1" fill="#002776"/><path d="M9.2 6.8a9 9 0 0 0 5.8 2.2" stroke="#fff" stroke-width="0.8" fill="none"/>',
  AE: flagH(["#00732f","#fff","#000"]) + '<path d="M0 0h6.5L4 8l2.5 8H0z" fill="#ff0000"/>',
  MO: '<rect width="24" height="16" fill="#00785f"/><circle cx="12" cy="8.6" r="3.4" fill="none" stroke="#fff" stroke-width="0.9"/>' + flagStar(12,4.6,1,"#ffde00"),
  IE: flagV(["#169b62","#fff","#ff883e"]), AT: flagH(["#ed2939","#fff","#ed2939"]),
  PT: '<rect width="24" height="16" fill="#da291c"/><rect width="9.6" height="16" fill="#046a38"/><circle cx="9.6" cy="8" r="2.7" fill="#ffe900"/><circle cx="9.6" cy="8" r="1.5" fill="#da291c"/>',
  GR: Array.from({length:5},(_,i)=>'<rect y="'+(i*3.2).toFixed(1)+'" width="24" height="1.65" fill="#0d5eaf"/>').join("") + '<rect width="24" height="16" fill="none"/><rect width="8.9" height="8.9" fill="#0d5eaf"/><rect x="3.55" width="1.8" height="8.9" fill="#fff"/><rect y="3.55" width="8.9" height="1.8" fill="#fff"/>',
  UA: flagH(["#005bbb","#ffd500"]),
  ZA: '<rect width="24" height="16" fill="#e03c31"/><rect y="10.7" width="24" height="5.3" fill="#001489"/><path d="M0 0l9 8L0 16z" fill="#007749"/><path d="M0 2.2L6.4 8 0 13.8z" fill="#ffb81c"/><path d="M0 3.6L4.6 8 0 12.4z" fill="#000"/><rect y="6.4" width="24" height="3.2" fill="#007749"/>',
  AR: flagH(["#74acdf","#fff","#74acdf"]) + '<circle cx="12" cy="8" r="1.5" fill="#f6b40e"/>',
  CL: flagH(["#fff","#d52b1e"]) + '<rect width="8" height="8" fill="#0039a6"/>' + flagStar(4,4,1.7,"#fff"),
  IL: '<rect width="24" height="16" fill="#fff"/><rect y="2.4" width="24" height="2.2" fill="#0038b8"/><rect y="11.4" width="24" height="2.2" fill="#0038b8"/><path d="M12 5.4l2.3 4H9.7zM12 10.6L9.7 6.6h4.6z" fill="none" stroke="#0038b8" stroke-width="0.65"/>',
  PK: '<rect width="24" height="16" fill="#01411c"/><rect width="6" height="16" fill="#fff"/><circle cx="14.5" cy="8" r="3.6" fill="#fff"/><circle cx="15.7" cy="7.2" r="3" fill="#01411c"/>' + flagStar(18.6,5,1.1,"#fff"),
  KZ: '<rect width="24" height="16" fill="#00afca"/><rect width="4" height="16" fill="#fec50c"/><circle cx="13.5" cy="8" r="3" fill="#fec50c"/>',
  MN: flagV(["#c4272f","#0066b3","#c4272f"]) + '<circle cx="4" cy="8" r="1.7" fill="#f9cf02"/>',
  KH: '<rect width="24" height="16" fill="#032ea1"/><rect y="4" width="24" height="8" fill="#e00025"/><path d="M8 11V7.5h2V6h4v1.5h2V11z" fill="#fff"/>',
  MM: flagH(["#fecb00","#34b233","#ea2839"]) + flagStar(12,8,3,"#fff"),
  BD: '<rect width="24" height="16" fill="#006a4e"/><circle cx="11" cy="8" r="4.4" fill="#f42a41"/>',
  QA: '<rect width="24" height="16" fill="#8a1538"/><path d="M0 0h7l2 1.8-2 1.8 2 1.8-2 1.8 2 1.8-2 1.8 2 1.8-2 1.8 2 1.8-2 1.8H0z" fill="#fff"/>',
  EG: flagH(["#ce1126","#fff","#000"]), IQ: flagH(["#ce1126","#fff","#000"]), YE: flagH(["#ce1126","#fff","#000"]),
  NG: flagV(["#008751","#fff","#008751"]),
  KE: '<rect width="24" height="16" fill="#000"/><rect y="5" width="24" height="6" fill="#bb0000"/><rect y="11.8" width="24" height="4.2" fill="#006600"/><rect y="4.4" width="24" height="0.7" fill="#fff"/><rect y="11" width="24" height="0.7" fill="#fff"/><ellipse cx="12" cy="8" rx="2.2" ry="4.6" fill="#bb0000" stroke="#fff" stroke-width="0.7"/>',
  MA: '<rect width="24" height="16" fill="#c1272d"/>' + flagStar(12,8,2.6,"none").replace('fill="none"','fill="none" stroke="#006233" stroke-width="0.8"'),
  DZ: flagV(["#006233","#fff"]) + '<circle cx="12" cy="8" r="3" fill="#d21034"/><circle cx="12.8" cy="8" r="2.4" fill="#fff"/>' + flagStar(12.6,8,1.1,"#d21034"),
  PE: flagV(["#d91023","#fff","#d91023"]), CO: '<rect width="24" height="16" fill="#fcd116"/><rect y="8" width="24" height="4" fill="#003893"/><rect y="12" width="24" height="4" fill="#ce1126"/>',
  VE: flagH(["#fcd116","#00247d","#cf142b"]),
  CU: Array.from({length:5},(_,i)=>'<rect y="'+(i*3.2).toFixed(1)+'" width="24" height="1.65" fill="#002a8f"/>').join("") + '<path d="M0 0l10 8L0 16z" fill="#cf142b"/>' + flagStar(3.4,8,1.4,"#fff"),
  CZ: flagH(["#fff","#d7141a"]) + '<path d="M0 0l10 8L0 16z" fill="#11457e"/>',
  HU: flagH(["#ce2939","#fff","#477050"]), BE: flagV(["#000","#fdda24","#ef3340"]),
  RO: flagV(["#002b7f","#fcd116","#ce1126"]), BG: flagH(["#fff","#00966e","#d62612"]),
  HR: flagH(["#e8112d","#fff","#001489"]), RS: flagH(["#c6363c","#0c4076","#fff"]),
  LT: flagH(["#fdb913","#006a44","#c1272d"]), LV: '<rect width="24" height="16" fill="#9e3039"/><rect y="6.4" width="24" height="3.2" fill="#fff"/>',
  EE: flagH(["#0072ce","#000","#fff"]), BY: '<rect width="24" height="16" fill="#d22730"/><rect y="10.7" width="24" height="5.3" fill="#007c30"/><rect width="3.4" height="16" fill="#fff"/>',
  AM: flagH(["#d90012","#0033a0","#f2a800"]), AZ: flagH(["#00b5e2","#ef3340","#509e2f"]),
  GE: '<rect width="24" height="16" fill="#fff"/><rect x="10.4" width="3.2" height="16" fill="#ff0000"/><rect y="6.4" width="24" height="3.2" fill="#ff0000"/>',
  UZ: '<rect width="24" height="16" fill="#1eb53a"/><rect width="24" height="10.2" fill="#fff"/><rect width="24" height="5.1" fill="#0099b5"/><circle cx="4.6" cy="2.6" r="1.5" fill="#fff"/><circle cx="5.3" cy="2.6" r="1.25" fill="#0099b5"/>',
  SA: '<rect width="24" height="16" fill="#165d31"/><rect x="5" y="5.4" width="14" height="1.6" fill="#fff"/><rect x="6" y="10" width="12" height="0.9" fill="#fff"/>',
  KW: flagH(["#007a3d","#fff","#ce1126"]) + '<path d="M0 0h7L4 8l3 8H0z" fill="#000"/>',
  OM: flagH(["#ef3340","#fff","#009639"]) + '<rect width="6" height="16" fill="#ef3340"/>',
  BH: '<rect width="24" height="16" fill="#ce1126"/><path d="M0 0h6l2.5 2L6 4l2.5 2L6 8l2.5 2L6 12l2.5 2L6 16H0z" fill="#fff"/>',
  JO: flagH(["#000","#fff","#007a3d"]) + '<path d="M0 0l9 8L0 16z" fill="#ce1126"/>' + flagStar(3,8,1,"#fff"),
  LB: '<rect width="24" height="16" fill="#fff"/><rect width="24" height="4" fill="#ed1c24"/><rect y="12" width="24" height="4" fill="#ed1c24"/><path d="M12 4.5l3.4 5H8.6z" fill="#00a651"/>',
  NP: '<rect width="24" height="16" fill="#fff"/><path d="M4 1h13L8 7h9L4 15z" fill="#dc143c" stroke="#003893" stroke-width="1"/>',
  LK: '<rect width="24" height="16" fill="#8d153a"/><rect width="5.5" height="16" fill="#00534e"/><rect x="5.5" width="2.7" height="16" fill="#eb7400"/><rect x="8.2" width="0.8" height="16" fill="#ffbe29"/>' + flagStar(16.5,8,2.4,"#ffbe29"),
  BN: '<rect width="24" height="16" fill="#f7e017"/><path d="M0 13L24 3v4L0 16z" fill="#000"/><path d="M0 11L24 1v2.4L0 13.4z" fill="#fff"/>',
  LA: '<rect width="24" height="16" fill="#ce1126"/><rect y="4" width="24" height="8" fill="#002868"/><circle cx="12" cy="8" r="2.6" fill="#fff"/>',
  AF: flagV(["#000","#d32011","#007a36"]), IR: flagH(["#239f40","#fff","#da0000"]),
  PS: flagH(["#000","#fff","#007a3d"]) + '<path d="M0 0l9 8L0 16z" fill="#ee1c25"/>',
  MT: flagV(["#fff","#cf142b"]), CY: '<rect width="24" height="16" fill="#fff"/><circle cx="12" cy="7.4" r="3.2" fill="#d57800"/><path d="M8 12.6h8" stroke="#4e5b31" stroke-width="1"/>',
  AD: flagV(["#10069f","#fedd00","#d50032"]), MD: flagV(["#003da5","#ffd100","#c60c30"]),
  AL: '<rect width="24" height="16" fill="#e41e20"/><path d="M12 3l4 4-2.6.6L16 11l-4-1.8L8 11l2.6-3.4L8 7z" fill="#000"/>',
  MK: '<rect width="24" height="16" fill="#d20000"/><circle cx="12" cy="8" r="2.2" fill="#ffe600"/><path d="M12 0v16M0 8h24M2 1l20 14M22 1L2 15" stroke="#ffe600" stroke-width="1.5"/>',
  ME: '<rect width="24" height="16" fill="#c40308"/><rect x="0.8" y="0.8" width="22.4" height="14.4" fill="none" stroke="#d3ae3b" stroke-width="1.2"/><circle cx="12" cy="8" r="2.8" fill="#d3ae3b"/>',
  BA: '<rect width="24" height="16" fill="#002395"/><path d="M8 0h8L8 16z" fill="#fecb00"/>' + flagStar(5,2.6,1,"#fff") + flagStar(6.4,6,1,"#fff") + flagStar(7.8,9.4,1,"#fff") + flagStar(9.2,12.8,1,"#fff"),
  XK: '<rect width="24" height="16" fill="#244aa5"/><path d="M7 6h10l-2 5H9z" fill="#d0a650"/>' + [0,1,2,3,4,5].map(i=>flagStar(6.5+i*2.2,3.2,0.8,"#fff")).join(""),
  IS2: flagCross("#02529c","#fff","#dc1e35")
};
function flagSvg(code) {
  const inner = FLAG_SVG[code];
  if (!inner) return "";
  return '<svg viewBox="0 0 24 16" preserveAspectRatio="none" aria-hidden="true" focusable="false">' + inner + "</svg>";
}
function paintFlagIcon(el, code) {
  el.dataset.country = code;
  el.title = code;
  const svg = flagSvg(code);
  if (svg) { el.innerHTML = svg; el.classList.add("flagSvg"); }
  else { el.textContent = code; el.classList.remove("flagSvg"); }
}
function createFlagIcon(country) {
  const code = normalizeCountry(country);
  if (!code) return null;
  const el = document.createElement("span");
  el.className = "flagIcon";
  paintFlagIcon(el, code);
  el.setAttribute("aria-hidden", "true");
  return el;
}
function setDelayEl(el, n) {
  el.className = "nDelay " + delayClass(n.delayMs || 0);
  el.textContent = delayText(n.delayMs || 0);
}
function sortNodes(list, mode) {
  const m = mode || (settings && settings.nodeSortMode) || "default";
  if (m === "default") return list; // 订阅原顺序
  const indexed = list.map((n, i) => ({ n: n, i: i }));
  const byName = (a, b) => String(a.n.name || "").localeCompare(String(b.n.name || ""), "zh-CN") || (a.i - b.i);
  if (m === "name") return indexed.sort(byName).map((x) => x.n);
  if (m === "country") {
    return indexed.sort((a, b) => {
      const ca = normalizeCountry(a.n.country), cb = normalizeCountry(b.n.country);
      if (!ca && cb) return 1; // 未知国家沉底
      if (ca && !cb) return -1;
      if (ca !== cb) return ca < cb ? -1 : 1;
      return byName(a, b);
    }).map((x) => x.n);
  }
  // delay：有延迟低到高、未测居中、超时沉底
  const rank = (ms) => (ms > 0 ? 0 : (ms === 0 ? 1 : 2));
  return indexed.sort((a, b) => {
    const ra = rank(a.n.delayMs || 0), rb = rank(b.n.delayMs || 0);
    if (ra !== rb) return ra - rb;
    return ((a.n.delayMs || 0) - (b.n.delayMs || 0)) || (a.i - b.i);
  }).map((x) => x.n);
}

/* 节点右键菜单：浮层定位在鼠标处，点外/Esc/滚动关闭 */
let nodeCtxMenuEl = null;
function hideNodeContextMenu() { if (nodeCtxMenuEl) nodeCtxMenuEl.hidden = true; }
function showNodeContextMenu(x, y, items) {
  if (!nodeCtxMenuEl) {
    nodeCtxMenuEl = document.createElement("div");
    nodeCtxMenuEl.className = "menu nodeCtxMenu";
    nodeCtxMenuEl.setAttribute("role", "menu");
    document.body.appendChild(nodeCtxMenuEl);
    document.addEventListener("click", (ev) => {
      if (!ev.target.closest(".nodeCtxMenu")) hideNodeContextMenu();
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") hideNodeContextMenu();
    });
    window.addEventListener("resize", hideNodeContextMenu);
    document.addEventListener("scroll", hideNodeContextMenu, true);
  }
  closeMenus();
  nodeCtxMenuEl.textContent = "";
  for (const it of items) {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("role", "menuitem");
    if (it.danger) b.className = "dangerItem";
    b.textContent = it.label;
    b.onclick = (ev) => { ev.stopPropagation(); hideNodeContextMenu(); it.fn(); };
    nodeCtxMenuEl.appendChild(b);
  }
  nodeCtxMenuEl.hidden = false;
  const w = nodeCtxMenuEl.offsetWidth, h = nodeCtxMenuEl.offsetHeight;
  nodeCtxMenuEl.style.left = Math.max(4, Math.min(x, window.innerWidth - w - 4)) + "px";
  nodeCtxMenuEl.style.top = Math.max(4, Math.min(y, window.innerHeight - h - 4)) + "px";
}


/* ---------- 虚拟列表（内存优化第二步） ----------
   背景实测：合并机场 186 张卡全进 DOM，停留 1 分钟渲染进程
   114.2MB、总数 233.3MB，Chromium 不回收已渲染卡片。
   改法：数据全量留在 JS 数组（搜索/排序/测速/勾选都走数据层），
   DOM 只渲染可视区+缓冲约 24-40 张。spacer 撑起与全量渲染相同
   的总高（滚动条长度不变），window 绝对定位 translateY 到当前
   窗口偏移，滚动时只重建窗口内卡片。行高先用估计 pitch 渲染
   第一窗，再以实测卡高+gap 校准 spacer 总高。
   不叠加 content-visibility：窗口内本来就只有几十张，再叠只会
   引入高度估算与滚动跳动，对内存没有额外收益。 */
// 硬上限：任何虚拟窗口 DOM 卡数永不超过 64（批次 C）。调用方
// 传的 maxItems 只能更小；缓冲行算错、窗口异常放大时这道闸
// 兜底，合并机场几百节点滚动也不会把 DOM 撑爆。
const VIRTUAL_MAX_ITEMS = 64;
function virtualWindowRange(total, cols, pitch, gap, viewTop, viewH, bufferRows, maxItems) {
  const cap = Math.max(1, Math.min(VIRTUAL_MAX_ITEMS,
    Math.floor(maxItems) > 0 ? Math.floor(maxItems) : VIRTUAL_MAX_ITEMS));
  const rows = Math.ceil(total / cols);
  const totalH = rows > 0 ? rows * pitch - gap : 0;
  if (!total || viewH <= 0 && viewTop > totalH) {
    return { start: 0, end: 0, offsetY: 0, totalH: totalH, rows: rows };
  }
  const visibleStartRow = Math.floor(viewTop / pitch);
  const visibleEndRow = Math.ceil((viewTop + Math.max(viewH, 0)) / pitch);
  let startRow = visibleStartRow - bufferRows;
  let endRow = visibleEndRow + bufferRows;
  if (endRow <= 0 || startRow >= rows) {
    return { start: 0, end: 0, offsetY: 0, totalH: totalH, rows: rows };
  }
  startRow = Math.max(0, startRow);
  endRow = Math.min(rows, endRow);
  // 硬上限裁剪：先裁缓冲行（上缓冲优先裁，保住可视区），可视
  // 行本身就超上限时裁底部——滚动即可露出，DOM 绝不超 cap。
  const maxRows = Math.max(1, Math.floor(cap / cols));
  if (endRow - startRow > maxRows) {
    let excess = (endRow - startRow) - maxRows;
    const trimTop = Math.min(excess, Math.max(0, visibleStartRow - startRow));
    startRow += trimTop;
    excess -= trimTop;
    endRow -= excess;
  }
  const start = startRow * cols;
  return {
    start: start,
    end: Math.min(total, endRow * cols, start + cap),
    offsetY: startRow * pitch,
    totalH: totalH, rows: rows,
  };
}
const virtualLists = new Set();
let virtualReleased = false;
/* 托盘隐藏释放 DOM（刘实测隐藏后台总数仍 233.0MB、渲染 115.2MB，
   WebView2 不释放）：隐藏时清空虚拟窗口卡片与出口下拉 option，
   数据层（nodes/groups/搜索/排序/勾选/滚动位置）全保留，spacer
   总高保留所以滚动位置不动；恢复时按原位置只重建可视窗口。
   用现成 Go 侧 window-visibility 事件 + visibilitychange，
   不新造 IPC。注意：DOM 释放后渲染进程堆内存未必归还 OS，
   任务管理器数字可能不立刻降，收益以实测为准、不承诺数字。 */
function releaseVirtualDom() {
  if (virtualReleased) return;
  virtualReleased = true;
  virtualLists.forEach((st) => {
    st.windowEl.textContent = "";
    if (st.pool) st.pool.clear();
    st.start = -1; st.end = -1;
  });
  delayEls.clear();
  const sel = $("exitNodeSelect");
  if (sel) { releaseVirtualDom._exitValue = sel.value; sel.textContent = ""; }
  renderNodes._exitKey = null;
}
function restoreVirtualDom() {
  if (!virtualReleased) return;
  virtualReleased = false;
  const sel = $("exitNodeSelect");
  if (sel && !sel.options.length) {
    nodes.filter((n) => !n.disabled && !n.info).forEach((n) => {
      const opt = document.createElement("option");
      opt.value = n.name;
      opt.textContent = n.name;
      sel.appendChild(opt);
    });
    renderNodes._exitKey = nodes.filter((n) => !n.disabled && !n.info)
      .map((n) => n.name).join("\u0001");
    if (releaseVirtualDom._exitValue) sel.value = releaseVirtualDom._exitValue;
  }
  refreshVirtualLists(true);
}
const virtualScrollers = new WeakSet();
let virtualRafPending = false;
function scheduleVirtualUpdate() {
  if (virtualRafPending) return;
  virtualRafPending = true;
  const raf = window.requestAnimationFrame || ((fn) => setTimeout(fn, 16));
  raf(() => {
    virtualRafPending = false;
    virtualLists.forEach((st) => st.update(false));
  });
}
function refreshVirtualLists(force) {
  virtualLists.forEach((st) => st.update(!!force));
}
function clearVirtualLists(owner) {
  virtualLists.forEach((st) => { if (st.owner === owner) virtualLists.delete(st); });
}
function createVirtualList(opts) {
  const st = {
    owner: opts.owner || "",
    scroller: opts.scroller, spacer: opts.spacer, windowEl: opts.windowEl,
    items: opts.items || [], build: opts.build, refresh: opts.refresh || null,
    dispose: opts.dispose || null,
    gap: opts.gap || 0, pitch: opts.defaultPitch || 52,
    maxItems: Math.min(VIRTUAL_MAX_ITEMS, opts.maxItems || VIRTUAL_MAX_ITEMS),
    measured: false, start: -1, end: -1, cols: 0,
    // 窗口内元素池（index -> el）：滚动一步只新建进窗的几张、
    // 移除出窗的几张，重叠部分原样复用。旧版每步把整个窗口
    // ~40 张全拆全建（国旗 SVG 反复解析），且 buildNodeCard 把
    // 每张新卡的 delayEl 登记进 delayEls 只增不剪，脱离文档的
    // 旧卡整棵子树被留住——刘真机滚合并页渲染进程涨到 279.8MB
    // （虚拟前 114.2MB）。复用+登记时剪除断开引用后，DOM 与
    // 登记表都恒定在窗口大小。
    pool: new Map(),
  };
  st.colsOf = () => {
    if (opts.colsFn) return opts.colsFn();
    try {
      const tpl = getComputedStyle(st.windowEl).gridTemplateColumns || "";
      const n = tpl.split(" ").filter(Boolean).length;
      return n > 0 ? n : 2;
    } catch (e) { return 2; }
  };
  st.update = (force) => {
    if (!st.spacer.isConnected) { virtualLists.delete(st); return; }
    const cols = st.colsOf();
    const sRect = st.scroller.getBoundingClientRect();
    const lRect = st.spacer.getBoundingClientRect();
    const viewTop = sRect.top - lRect.top;
    const viewH = st.scroller.clientHeight || 0;
    // 缓冲行数按列数收：窗口总卡数控制在约 44 张以内
    const visibleRows = Math.max(1, Math.ceil(viewH / st.pitch));
    const bufferRows = Math.max(2, Math.min(5,
      Math.floor((Math.floor(44 / cols) - visibleRows) / 2)));
    const range = virtualWindowRange(st.items.length, cols, st.pitch,
      st.gap, viewTop, viewH, bufferRows, st.maxItems);
    st.spacer.style.height = range.totalH + "px";
    if (virtualReleased) {
      if (st.windowEl.firstChild) st.windowEl.textContent = "";
      st.pool.clear();
      st.start = -1; st.end = -1;
      return;
    }
    if (!force && range.start === st.start && range.end === st.end && cols === st.cols) return;
    st.start = range.start; st.end = range.end; st.cols = cols;
    st.windowEl.style.transform = "translateY(" + range.offsetY + "px)";
    const nextPool = new Map();
    for (let i = range.start; i < range.end; i++) {
      let el = st.pool.get(i);
      if (el) {
        // 复用：数据层状态（选中/延迟/勾选）可能已变，同步一次
        if (st.refresh) st.refresh(el, st.items[i], i);
      } else {
        el = st.build(st.items[i], i);
      }
      nextPool.set(i, el);
      st.windowEl.appendChild(el); // 已在窗内的 appendChild 只调整顺序
    }
    st.pool.forEach((el, i) => {
      if (!nextPool.has(i)) {
        el.remove();
        // 出窗即注销登记（如 delayEls），否则登记表留住整棵旧卡
        if (st.dispose) st.dispose(el, st.items[i], i);
      }
    });
    st.pool = nextPool;
    // 实测校准 pitch：窗口实际高度/行数（候选行名换行时行高不一，
    // 用窗口均高自适应；节点卡等高，实测即真值）。校准后 spacer
    // 总高与偏移重算一次，避免滚动条长度与全量渲染不一致。
    const winRows = Math.ceil((range.end - range.start) / cols);
    if (winRows > 0 && st.windowEl.offsetHeight > 0) {
      if (Math.abs((st.windowEl.offsetHeight + st.gap) / winRows - st.pitch) <= 0.5) st.measured = true;
      const realPitch = (st.windowEl.offsetHeight + st.gap) / winRows;
      if (!st.measured && Math.abs(realPitch - st.pitch) > 0.5) {
        st.pitch = realPitch;
        st.measured = true;
        st.start = -1; st.end = -1;
        st.update(true);
      }
    }
  };
  virtualLists.add(st);
  if (st.scroller && !virtualScrollers.has(st.scroller)) {
    virtualScrollers.add(st.scroller);
    st.scroller.addEventListener("scroll", scheduleVirtualUpdate, { passive: true });
  }
  st.update(true);
  return st;
}
window.addEventListener("resize", scheduleVirtualUpdate);

function buildNodeCard(n, groupName, mergedOn) {
  const grpOfNode = groups.find((g) => g.id === (n.groupId || "manual"));
  const isManual = !grpOfNode || grpOfNode.kind !== "subscription";
  const li = document.createElement("li");
  li.className = "nodeRow" + (n.selected ? " selected" : "") + (n.disabled ? " disabled" : "");
  if (n.id) li.dataset.nodeId = n.id;
  const nameEl = document.createElement("span");
  nameEl.className = "nName";
  nameEl.textContent = displayNodeName(n.name, n.country);
  const delayEl = document.createElement("span");
  setDelayEl(delayEl, n);
  li._delayEl = delayEl;
  if (n.id) {
    // 登记前剪掉已脱离文档的旧引用：旧卡整棵子树靠 parentNode
    // 链被 delayEl 留住，不剪则滚动越多留得越多（279.8MB 根因）。
    const arr = (delayEls.get(n.id) || []).filter((el) => el.isConnected);
    arr.push(delayEl);
    delayEls.set(n.id, arr);
  }
  const subEl = document.createElement("span");
  subEl.className = "nSub";
  const proto = protocolText(n.protocol);
  const srcLabel = (groupName === t("mergedGroup") && mergedOn)
    ? (n.groupName || n.source || "") : "";
  const subText = [srcLabel, proto].filter(Boolean).join(" · ");
  if (subText) {
    const protoEl = document.createElement("span");
    protoEl.className = "nProtocol";
    protoEl.textContent = subText;
    subEl.append(protoEl, document.createTextNode(" "));
  }
  subEl.appendChild(delayEl);
  const textEl = document.createElement("span");
  textEl.className = "nText";
  textEl.append(nameEl, subEl);

  const flag = createFlagIcon(n.country);
  if (flag) li.appendChild(flag);
  li.appendChild(textEl);
  if (n.selected) {
    const cur = document.createElement("span");
    cur.className = "curMark";
    cur.textContent = t("currentMark").trim();
    li.appendChild(cur);
  }

  // 节点卡不显示编辑/删除/详情按钮（Liu）：自建/自定义节点右键
  // 菜单编辑+删除（编辑里勾选链式前置），订阅节点右键看详情。
  li.title = isManual ? t("nodeCtxManual") : t("nodeCtxSub");
  li.oncontextmenu = (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    if (isManual) {
      showNodeContextMenu(ev.clientX, ev.clientY, [
        { label: t("menuEdit"), fn: () => openManualEdit(n) },
        { label: t("delete"), danger: true, fn: () => run(async () => {
          if (!await showConfirmDialog(t("confirmDeleteNode", { name: n.name }), "", { confirmLabel: t("delete"), danger: true })) return;
          if (hasMethod("DeleteNodeByID")) renderStatus(await App().DeleteNodeByID(n.id));
          await refresh();
        }) },
      ]);
    } else {
      showNodeContextMenu(ev.clientX, ev.clientY, [
        { label: t("detailBtn"), fn: () => openNodeDetail(n) },
      ]);
    }
  };

  li.onclick = () => {
    if (n.disabled) { setMessage(t("groupDisabledMsg")); return; }
    // Optimistic highlight at once: a connected switch restarts
    // the core (seconds), and waiting for it before showing the
    // click is the 卡顿 Liu feels. Only classes move — no full
    // list rebuild. Rapid clicks coalesce to the latest node.
    nodes.forEach((x) => { x.selected = (x === n); });
    document.querySelectorAll(".nodeRow").forEach((row) => {
      const on = row.dataset.nodeId === n.id;
      row.classList.toggle("selected", on);
      const mark = row.querySelector(".curMark");
      if (on && !mark) {
        const cur = document.createElement("span");
        cur.className = "curMark";
        cur.textContent = t("currentMark").trim();
        row.appendChild(cur);
      } else if (!on && mark) mark.remove();
    });
    if (switchInFlight) { pendingSwitchNode = n; return; }
    switchInFlight = true;
    connecting = true;
    if (status) renderStatus({ ...status, nodeName: n.name, selectedId: n.id, selectedGroup: n.groupName || n.source || "" });
    run(async () => {
      let target = n;
      try {
        for (;;) {
          const st = hasMethod("SelectNodeByID")
            ? await App().SelectNodeByID(target.id)
            : await App().SelectNode(target.index);
          renderStatus(st);
          if (st && st.message) setMessage(st.message);
          if (!pendingSwitchNode || pendingSwitchNode === target) break;
          target = pendingSwitchNode;
          pendingSwitchNode = null;
        }
      } catch (e) {
        await refresh().catch(() => null); // revert optimistic UI
        throw e;
      } finally {
        switchInFlight = false;
        pendingSwitchNode = null;
        connecting = false;
        renderStatus(await App().GetStatus().catch(() => status || {}));
      }
    });
  };
  return li;
}

/* 虚拟窗口复用卡片时同步数据层状态；出窗时注销 delayEls 登记，
   登记表只留窗口内活卡，滚动多少次都不增长。 */
function refreshNodeCard(li, n) {
  li.classList.toggle("selected", !!n.selected);
  li.classList.toggle("disabled", !!n.disabled);
  if (li._delayEl) setDelayEl(li._delayEl, n);
  const mark = li.querySelector(".curMark");
  if (n.selected && !mark) {
    const cur = document.createElement("span");
    cur.className = "curMark";
    cur.textContent = t("currentMark").trim();
    li.appendChild(cur);
  } else if (!n.selected && mark) mark.remove();
}
function disposeNodeCard(li, n) {
  if (!n || !n.id || !li._delayEl) return;
  const arr = delayEls.get(n.id);
  if (!arr) return;
  const next = arr.filter((el) => el !== li._delayEl && el.isConnected);
  if (next.length) delayEls.set(n.id, next); else delayEls.delete(n.id);
}

function nodeLayoutCols() {
  return settings && [1, 2, 4].includes(settings.nodeLayout)
    ? settings.nodeLayout : 2;
}
function nodeLayoutMetrics(cols) {
  // pitch 已包含行距：双排卡 42+6，四排紧凑卡 38+5。
  // 虚拟总高、窗口偏移与定位当前节点必须共用同一口径，
  // 定位时不能再额外加 gap，否则越靠后偏得越多。
  return cols === 4 ? { pitch: 43, gap: 5 } : { pitch: 48, gap: 6 };
}

function renderNodes() {
  clearVirtualLists("nodes");
  delayEls.clear();
  const wrap = $("nodeGroups");
  // renderNodes 会重建订阅竖列；先记下当前纵向位置，选后面的分组后
  // 滚动条停在原处，不自动回到最初（Liu 2026-12-23）。
  const prevRailList = wrap.querySelector(".groupRailList");
  if (prevRailList) groupRailScrollTop = prevRailList.scrollTop;
  wrap.textContent = "";
  // 节点页内左右分栏（Liu 2026-12-25 确认预览）：左列机场订阅竖排
  // （不进左侧栏，侧栏原样），右列展开该组节点；两列各自内部
  // 下拉滚动、互不带动。顶部横排分组胶囊取消；交互（Liu）：
  // 左键点分组=选中并自动展开该组节点，右键点分组=编辑菜单，
  // 不再放 ··· 按钮；折叠箭头/拖拽排序逻辑原样复用。
  const layout = document.createElement("div");
  layout.className = "nodesLayout";
  const rail = document.createElement("div");
  rail.className = "groupRail";
  const railHead = document.createElement("div");
  railHead.className = "groupRailHead";
  railHead.textContent = t("airportSubs");
  const railList = document.createElement("div");
  railList.className = "groupRailList";
  railList.onscroll = () => { groupRailScrollTop = railList.scrollTop; };
  rail.append(railHead, railList);
  const pane = document.createElement("div");
  pane.className = "nodeGroupPane";
  layout.append(rail, pane);
  wrap.appendChild(layout);
  const query = $("nodeSearch").value.trim().toLowerCase();
  const visible = query
    ? nodes.filter((n) => (n.name || "").toLowerCase().includes(query))
    : nodes;
  if (!nodes.length) {
    const p = document.createElement("p");
    p.className = "emptyHint";
    p.textContent = t("emptyNodes");
    pane.appendChild(p);
  } else if (!visible.length) {
    const p = document.createElement("p");
    p.className = "emptyHint";
    p.textContent = t("emptyNodesSearch");
    pane.appendChild(p);
  }
  // 分组顺序：优先 ListGroups 的顺序，其余按节点出现顺序
  const order = [];
  const byGroup = new Map();
  const keyOf = (n) => n.groupName || n.source || t("selfBuilt");
  groups.forEach((g) => { if (!byGroup.has(g.name)) { byGroup.set(g.name, []); order.push(g.name); } });
  visible.forEach((n) => {
    const k = keyOf(n);
    if (!byGroup.has(k)) { byGroup.set(k, []); order.push(k); }
    byGroup.get(k).push(n);
  });
  // 合并订阅：虚拟「合并机场」分组排最前，池化所有订阅分组节点
  // （自建/手动节点如英国出口不进）；原分组保留。显示不去重：
  // 同一节点被两个机场收录时两张卡都显示，来源标记区分，
  // 节点数 = 各订阅之和。测速/选最快后端按指纹去重只测一次。
  const mergedName = t("mergedGroup");
  const mergedOn = !!(settings && settings.mergedSubscriptions);
  if (mergedOn) {
    const subGroupIds = new Set(groups.filter((g) => g.kind === "subscription").map((g) => g.id));
    const pooled = visible.filter((n) => subGroupIds.has(n.groupId));
    byGroup.set(mergedName, pooled);
    order.unshift(mergedName);
  }

  // 页内竖排订阅：可下拉滚动，项=分组名+节点数，选中高亮绿底；
  // 点项只显示该组节点（自建节点同为一项）。搜索时跨组显示匹配。
  // 含空分组（原配置管理卡片）：0 节点订阅也能更新/编辑/删除，不丢失功能
  const nonEmpty = order.slice();
  if (!nonEmpty.includes(selectedNodeGroup)) {
    const selNode = nodes.find((n) => n.selected);
    selectedNodeGroup = selNode && nonEmpty.includes(keyOf(selNode)) ? keyOf(selNode) : (nonEmpty[0] || "");
  }
  // 用量/到期/更新时间放各自分组里面（Liu）：只在该分组块顶部显示，
  // 不再在胶囊下方把所有分组的信息堆在一起。无数据不编造。
  // 组头两行：meta 行（订阅/禁用/更新时间）+ 独立流量行
  // （已用/总量/剩余 · 到期，数据来自后端 ListGroups 的
  // trafficText/expireText，源头 subscription-userinfo）。
  // 选中组在右侧节点区顶部直接可见，不用进订阅编辑/选项
  // （Liu Beta1/2 反馈流量不显示）；无数据不占行、不编造，
  // 合并机场/自建无此行（不做假汇总）。订阅内原显示不动。
  const groupMetaText = (name) => {
    const grp = groups.find((g) => g.name === name);
    if (!grp) return "";
    const parts = [];
    if (grp.kind === "subscription") parts.push(t("subKind"));
    if (grp.enabled === false) parts.push(t("badgeDisabled"));
    const upd = fmtUpdatedAt(grp.updatedAt);
    if (upd) parts.push(t("updatedAt", { time: upd }));
    return parts.join(" · ");
  };
  const groupTrafficText = (name) => {
    const grp = groups.find((g) => g.name === name);
    if (!grp || grp.kind !== "subscription") return "";
    const parts = [];
    if (grp.trafficText) parts.push(grp.trafficText);
    if (grp.expireText) parts.push(t("expireAt", { date: grp.expireText }) +
      (grp.remainingDays >= 0 ? "（剩余 " + grp.remainingDays + " 天）" : ""));
    return parts.join(" · ");
  };
  const groupUsageText = (name) =>
    [groupMetaText(name), groupTrafficText(name)].filter(Boolean).join(" · ");
  const capsuleBar = railList; // 竖列容器（变量名沿用，下方项逻辑不变）
  for (const name of nonEmpty) {
    const cap = document.createElement("button");
    cap.type = "button";
    cap.className = "groupCapsule" + (name === selectedNodeGroup && !query ? " active" : "");
    const dot = document.createElement("span");
    dot.className = "groupCapsuleDot";
    const label = document.createElement("span");
    label.className = "groupCapsuleLabel";
    label.textContent = name;
    const cnt = document.createElement("span");
    cnt.className = "groupCapsuleCount";
    cnt.textContent = String(byGroup.get(name).length);
    cap.append(dot, label, cnt);
    // 胶囊不再放订阅选项圆圈按钮（Liu：编辑里已有，删重复入口）；
    // 订阅选项保留在分组编辑页内嵌控件与 ··· 菜单。
    const grp = groups.find((g) => g.name === name);
    if (grp && grp.enabled === false) {
      cap.classList.add("disabledGroupCapsule");
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = t("badgeDisabled");
      cap.appendChild(badge);
    }
    if (grp) {
      // 编辑菜单只走右键（Liu：移除 ··· 按钮）：更新/启停/编辑/
      // 选项/改名/删除全在 showGroupMenu，手动组/合并机场按原规则。
      // 右键按下先关拖拽，防右键拖动误触发换位；松开恢复。
      // 右键不走 onclick，不会切换选中分组。
      cap.setAttribute("aria-label", name + "，" + t("groupMenuAria"));
      cap.onmousedown = (ev) => {
        if (ev.button !== 2) return;
        cap.draggable = false;
        const restore = () => {
          cap.draggable = !query;
          window.removeEventListener("mouseup", restore, true);
        };
        window.addEventListener("mouseup", restore, true);
      };
      cap.oncontextmenu = (ev) => { ev.preventDefault(); ev.stopPropagation(); showGroupMenu(grp, ev.clientX, ev.clientY); };
    }
    const collapsed = settings && (settings.collapsedGroups || []).includes(grp ? grp.id : name);
    const isSel = name === selectedNodeGroup;
    const expanded = isSel ? !collapsed : expandedNodeGroups.has(name);
    const fold = document.createElement("span");
    fold.className = "groupCapsuleFold";
    fold.textContent = expanded ? "▾" : "▸";
    // No hover tooltip on rail items (Liu 2026-12-27).
    fold.onclick = (ev) => {
      ev.stopPropagation();
      if (isSel) toggleGroupCollapse(grp ? grp.id : name);
      else { expandedNodeGroups.has(name) ? expandedNodeGroups.delete(name) : expandedNodeGroups.add(name); renderNodes(); }
    };
    cap.appendChild(fold);
    cap.onclick = () => {
      // 左键点分组自动展开（Liu）：选中该组且折叠态一并解除，
      // 右侧立即展开节点；折叠解除写回设置持久化，重启不回折叠。
      selectedNodeGroup = name;
      $("nodeSearch").value = "";
      expandedNodeGroups.add(name);
      const collapseKey = grp ? grp.id : name;
      if (settings && (settings.collapsedGroups || []).includes(collapseKey)) {
        settings.collapsedGroups = settings.collapsedGroups.filter((id) => id !== collapseKey);
        const persist = settings.collapsedGroups.slice();
        if (hasMethod("SetCollapsedGroups")) run(async () => { await App().SetCollapsedGroups(persist); });
        else run(async () => { await saveSettings(); });
      }
      renderNodes();
    };
    if (grp && !query) {
      // 分组自由排序：竖列里拖拽项上下换位（Liu：可拖拽自由更换
      // 位置），按指针落在目标项上/下半决定插到其前/后；点击切换
      // 照常；drop 后新顺序经 ReorderGroups 写回后端持久化，重启保持。
      // 合并机场是虚拟组无 grp，不可拖、固定顶部。
      cap.draggable = true;
      // No hover tooltip on rail items (Liu 2026-12-27): usage /
      // expiry / updated-at live in the expanded group header.
      cap.ondragstart = (ev) => {
        ev.dataTransfer.setData("text/plain", grp.id);
        ev.dataTransfer.effectAllowed = "move";
        cap.classList.add("dragging");
      };
      cap.ondragend = () => cap.classList.remove("dragging");
      cap.ondragover = (ev) => {
        ev.preventDefault(); ev.dataTransfer.dropEffect = "move";
        const r = cap.getBoundingClientRect();
        const after = ev.clientY > r.top + r.height / 2;
        cap.classList.toggle("dragOverAfter", after);
        cap.classList.toggle("dragOverBefore", !after);
      };
      cap.ondragleave = () => cap.classList.remove("dragOverBefore", "dragOverAfter");
      cap.ondrop = (ev) => {
        ev.preventDefault();
        const after = cap.classList.contains("dragOverAfter");
        cap.classList.remove("dragOverBefore", "dragOverAfter");
        const dragId = ev.dataTransfer.getData("text/plain");
        if (!dragId || dragId === grp.id) return;
        const from = groups.findIndex((g) => g.id === dragId);
        let to = groups.findIndex((g) => g.id === grp.id);
        if (from < 0 || to < 0) return;
        if (after) to += 1;
        const [moved] = groups.splice(from, 1);
        if (from < to) to -= 1;
        groups.splice(to, 0, moved);
        renderNodes();
        if (hasMethod("ReorderGroups")) {
          run(async () => { await App().ReorderGroups(groups.map((g) => g.id)); });
        }
      };
    }
    capsuleBar.appendChild(cap);
  }
  if (nonEmpty.length) {
    capsuleBar.scrollTop = groupRailScrollTop;
  }

  const collapsedIds = (settings && settings.collapsedGroups) || [];
  const isCollapsed = (name) => {
    const g = groups.find((x) => x.name === name);
    return collapsedIds.includes(g ? g.id : name);
  };
  const showGroups = query
    ? (mergedOn && selectedNodeGroup === mergedName
        ? [mergedName].filter((name) => byGroup.get(name).length > 0)
        : nonEmpty.filter((name) => name !== mergedName && byGroup.get(name).length > 0))
    : nonEmpty.filter((name) => name === selectedNodeGroup ? !isCollapsed(name) : expandedNodeGroups.has(name));
  for (const name of showGroups) {
    const items = byGroup.get(name);
    const block = document.createElement("div");
    block.className = "groupBlock";
    // 用量显示在各自分组里面：分组块顶部一行本组用量/到期/更新时间；
    // 单个选中分组也显示，多分组时带分组名区分。无用量数据时多分组
    // 仍保留分组名行，单分组不占行。
    const usage = groupUsageText(name);
    if (name === mergedName && mergedOn) {
      const head = document.createElement("div");
      head.className = "groupInfoLine";
      const parts = groups.filter((g) => g.kind === "subscription")
        .map((g) => g.name + " " + nodes.filter((n) => n.groupId === g.id).length);
      head.textContent = name + "：" + parts.join(" · ") + "，更新时各订阅分别更新";
      block.appendChild(head);
    } else if (usage || showGroups.length > 1 || name !== selectedNodeGroup) {
      const head = document.createElement("div");
      head.className = "groupInfoLine";
      const meta = groupMetaText(name);
      head.textContent = meta
        ? (showGroups.length > 1 || name !== selectedNodeGroup ? name + "：" + meta : name + " · " + meta)
        : name;
      block.appendChild(head);
      // 流量行紧贴组头下方、节点列表上方：选中订阅组直接可见。
      // 更新订阅后 updateSubscriptionsUI 走 refresh()->ListGroups
      // ->renderNodes()，本行随新 trafficText/expireText 刷新。
      const traffic = groupTrafficText(name);
      if (traffic) {
        const line = document.createElement("div");
        line.className = "groupTrafficLine";
        line.textContent = traffic;
        block.appendChild(line);
      }
    }
    const ul = document.createElement("ul");
    ul.className = "nodeList virtSpacer";
    const win = document.createElement("div");
    win.className = "nodeList nodeListWindow";
    ul.appendChild(win);
    block.appendChild(ul);
    pane.appendChild(block);
    const metrics = nodeLayoutMetrics(nodeLayoutCols());
    createVirtualList({
      owner: "nodes",
      scroller: pane, // 节点区独立滚动，虚拟窗口跟右列走
      spacer: ul, windowEl: win,
      items: sortNodes(items),
      colsFn: nodeLayoutCols,
      maxItems: 64, // 合并机场虚拟分页硬上限（批次 C）
      defaultPitch: metrics.pitch, gap: metrics.gap,
      build: (n) => buildNodeCard(n, name, mergedOn),
      refresh: refreshNodeCard,
      dispose: disposeNodeCard,
    });
  }

  const sel = $("exitNodeSelect");
  // 内存/卡顿：出口下拉以前每次 renderNodes 都重建全部 option
  // （合并后近 200 个），搜索打字/切分组都白建一遍。节点集合
  // 没变就跳过重建，只恢复选中值。
  const exitOpts = nodes.filter((n) => !n.disabled && !n.info);
  const exitKey = exitOpts.map((n) => n.name).join("\u0001");
  if (!virtualReleased && exitKey !== renderNodes._exitKey) {
    renderNodes._exitKey = exitKey;
    const prev = sel.value;
    sel.textContent = "";
    exitOpts.forEach((n) => {
      const opt = document.createElement("option");
      opt.value = n.name;
      opt.textContent = n.name;
      sel.appendChild(opt);
    });
    if (prev) sel.value = prev;
  }
}

$("nodeSortMode").onchange = () => run(async () => {
  if (settings) { settings.nodeSortMode = $("nodeSortMode").value; await saveSettings(); }
  renderNodes();
});
// 节点布局图标按钮（Android 样子）：右上角圆钮点击循环单排→双排→四排，图标随之变，记住。
function layoutIcon(cols){
  const cell=(x,y,w,h)=>'<rect x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" rx="2"/>';
  let r='';
  if(cols===1){for(let i=0;i<3;i++)r+=cell(3,4+i*7,18,4);}
  else if(cols===2){for(let i=0;i<3;i++){r+=cell(3,4+i*7,8,4);r+=cell(13,4+i*7,8,4);}}
  else{for(let i=0;i<2;i++)for(let j=0;j<4;j++)r+=cell(2+j*5.5,5+i*9,4,7);}
  return '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor" aria-hidden="true">'+r+'</svg>';
}
function applyNodeLayout() {
  const cols = nodeLayoutCols();
  const page = $("page-nodes");
  page.classList.remove("nodeLayout1", "nodeLayout2", "nodeLayout4");
  page.classList.add("nodeLayout" + cols);
  const btn = $("nodeLayoutBtn");
  if (btn) { btn.innerHTML = layoutIcon(cols); btn.title = (cols===1?"单排":cols===2?"双排":"四排") + " · 点击切换布局"; }
}
$("nodeLayoutBtn").onclick = () => run(async () => {
  if (!settings) return;
  const cur = [1,2,4].includes(settings.nodeLayout) ? settings.nodeLayout : 2;
  settings.nodeLayout = cur===1 ? 2 : cur===2 ? 4 : 1;
  applyNodeLayout();
  const metrics = nodeLayoutMetrics(settings.nodeLayout);
  virtualLists.forEach((st) => {
    if (st.owner !== "nodes") return;
    st.pitch = metrics.pitch;
    st.gap = metrics.gap;
    st.measured = false;
    st.start = -1; st.end = -1; st.cols = 0;
  });
  refreshVirtualLists(true);
  await saveSettings();
});
$("nodeSearch").oninput = () => renderNodes();
$("clearDelaysBtn").onclick = () => run(async () => {
  if (hasMethod("ClearDelays")) {
    const st = await App().ClearDelays();
    nodes.forEach((n) => { n.delayMs = 0; });
    renderNodes();
    if (st && typeof st === "object" && "connected" in st) renderStatus(st);
    setMessage(t("delaysCleared"));
  } else {
    nodes.forEach((n) => { n.delayMs = 0; });
    renderNodes();
    setMessage(t("delaysClearedLocal"));
  }
});

function setProgress(done, total) {
  const pct = total > 0 ? Math.round((done / total) * 100) : 0;
  $("progressFill").style.width = pct + "%";
  $("progressText").textContent = t("testingProgress", { done: done, total: total });
}
function currentGroupId() {
  if (settings && settings.mergedSubscriptions && selectedNodeGroup === t("mergedGroup")) {
    return "__merged__"; // backend MergedGroupID: all subscription nodes
  }
  const g = groups.find((x) => x.name === selectedNodeGroup);
  return g && g.id ? g.id : "manual";
}
function currentGroupNodes() {
  const gid = currentGroupId();
  if (gid === "__merged__") {
    const subGroupIds = new Set(groups.filter((g) => g.kind === "subscription").map((g) => g.id));
    const seen = new Set();
    return nodes.filter((n) => {
      if (n.disabled || !subGroupIds.has(n.groupId) || seen.has(n.id)) return false;
      seen.add(n.id); // same fingerprint via two airports: test once
      return true;
    });
  }
  return nodes.filter((n) => !n.disabled && ((n.groupId || "manual") === gid));
}
async function cancelGroupDelayTest() {
  if (!testing) return;
  if (hasMethod("CancelDelayTest")) await App().CancelDelayTest();
  setMessage(t("testCancelled"));
}
async function testGroupDelays(groupId, total) {
  if (testing) return;
  if (!hasMethod("TestGroupDelays") && !hasMethod("TestAllDelays")) { setMessage(t("testAllUnsupported")); return; }
  testing = true;
  testingGroupId = groupId;
  $("testAllBtn").disabled = true;
  $("testProgress").hidden = false;
  setProgress(0, total);
  renderNodes();
  try {
    const results = hasMethod("TestGroupDelays")
      ? await App().TestGroupDelays(groupId)
      : await App().TestAllDelays();
    (results || []).forEach((r) => {
      nodes.forEach((n) => { if (n.id === r.id) n.delayMs = r.delayMs; });
    });
    setMessage(t("testDone"));
  } finally {
    testing = false;
    testingGroupId = "";
    $("testAllBtn").disabled = false;
    $("testProgress").hidden = true;
    renderNodes();
  }
}
// 只测当前选中分组（自建 1 个只测 1 个，良心云 48 只测 48）；
// 分组胶囊不放测速闪电（Liu 2026-12-23 取消）；测速走一键测速按钮。
$("testAllBtn").onclick = () => run(() => testGroupDelays(currentGroupId(), currentGroupNodes().length));
$("cancelTestBtn").onclick = () => run(() => cancelGroupDelayTest());
$("fastestBtn").onclick = () => run(async () => {
  if (!hasMethod("SelectFastest")) { setMessage(t("fastestUnsupported")); return; }
  const st = hasMethod("SelectFastestInGroup")
    ? await App().SelectFastestInGroup(currentGroupId())
    : await App().SelectFastest();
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
      if (typeof ev.delayMs === "number") {
        nodes.forEach((n) => { if (n.id === ev.id) n.delayMs = ev.delayMs; });
        const n = nodes.find((x) => x.id === ev.id);
        const liveEls = (delayEls.get(ev.id) || []).filter((el) => el.isConnected);
        delayEls.set(ev.id, liveEls);
        liveEls.forEach((el) => { if (n) setDelayEl(el, n); });
      }
    });
    window.runtime.EventsOn("update-download-progress", (ev) => {
      if (!ev || !ev.message) return;
      const st = document.getElementById("updatePopupStatus");
      if (st) st.textContent = String(ev.message);
      const about = $("checkUpdateResult");
      if (about && updateDownloading) about.textContent = String(ev.message);
    });
    window.runtime.EventsOn("update-check", (ev) => {
      // 启动自动检查：有新版才弹窗，无新版不打扰（安卓流程）。
      if (ev && pick(ev, "hasUpdate") === true) showUpdatePopup(ev);
    });
    // Backend tray hide/show: stop/start polling deterministically
    // instead of trusting document.hidden in WebView2.
    // Scheduler updated rule sets in the background: reload the
    // 上次更新 times instead of showing the startup snapshot.
    window.runtime.EventsOn("ruleset-updated", () => { loadRuleSets(false).catch(() => null); });
    // Disconnect watchdog: core died/wedged, backend already
    // restored the system proxy. Show the disconnected status and
    // pop the dialog (backend brings the window forward first);
    // wording states the ~9s window and that it is not a kill
    // switch, never implying traffic was blocked.
    window.runtime.EventsOn("connection-watchdog", (ev) => {
      if (ev && ev.status) renderStatus(ev.status);
      const sec = ev && typeof ev.windowSeconds === "number" ? ev.windowSeconds : 9;
      showMessageDialog(t("watchdogTitle"),
        [t("watchdogBody1", { sec }), t("watchdogBody2")], { kind: "error" });
    });
    window.runtime.EventsOn("window-visibility", (hidden) => {
      trayHidden = !!hidden;
      if (trayHidden) releaseVirtualDom();
      else { restoreVirtualDom(); pollStatus(); updateConnDuration(); }
    });
  }
} catch (e) { /* 无事件桥时靠 TestAllDelays 返回值刷新 */ }

/* ---------- 分组管理（合并进节点列表） ---------- */
function closeMenus() {
  document.querySelectorAll(".menu").forEach((m) => { m.hidden = true; });
  document.querySelectorAll(".addBtn").forEach((b) => b.setAttribute("aria-expanded", "false"));
}
document.addEventListener("click", (ev) => {
  if (!ev.target.closest(".nodeCtxMenu") && !ev.target.closest(".addMenuWrap")) closeMenus();
});

function fmtUpdatedAt(v) {
  if (!v) return "";
  // Backend timestamps are unix seconds (group UpdatedAt, ruleset
  // ModTime); some callers already converted to milliseconds.
  // Normalize: numbers below 1e11 are seconds, above are ms.
  // Without this, seconds fed to Date() render as 1970-01-22.
  let ms = v;
  if (typeof v === "number") ms = v < 1e11 ? v * 1000 : v;
  else if (typeof v === "string" && /^\d+$/.test(v.trim())) {
    const n = Number(v.trim());
    ms = n < 1e11 ? n * 1000 : n;
  }
  const d = new Date(ms);
  if (isNaN(d.getTime())) return String(v);
  const pad = (x) => String(x).padStart(2, "0");
  return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) +
    " " + pad(d.getHours()) + ":" + pad(d.getMinutes());
}

/* 订阅选项控件（编辑页内嵌，与选项弹窗/导入确认同状态） */
function buildOptionsControls(g) {
  const wrap = document.createElement("div");
  const mkSwitch = (labelKey, subKey, checked) => {
    const row = document.createElement("label");
    row.className = "switchRow";
    const text = document.createElement("span");
    text.className = "rowText";
    const main = document.createElement("span");
    main.textContent = t(labelKey);
    text.appendChild(main);
    if (subKey) {
      const sub = document.createElement("span");
      sub.className = "rowSub";
      sub.textContent = t(subKey);
      text.appendChild(sub);
    }
    const sw = document.createElement("span");
    sw.className = "switch";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = !!checked;
    const track = document.createElement("span");
    track.className = "track";
    sw.append(input, track);
    row.append(text, sw);
    wrap.appendChild(row);
    return input;
  };
  const autoUpdate = mkSwitch("autoUpdate", null, g.autoUpdate);
  const dnsPreResolve = mkSwitch("dnsPreResolve", "dnsPreResolveSub", g.dnsPreResolve !== false);
  const serverGroup = document.createElement("div");
  serverGroup.className = "dnsServerGroup";
  const serverLabel = document.createElement("div");
  serverLabel.className = "dnsServerTitle";
  serverLabel.textContent = t("dnsServer");
  serverGroup.appendChild(serverLabel);
  const radios = [];
  [["cloudflare", "Cloudflare (1.1.1.1)"], ["google", "Google (8.8.8.8)"],
   ["alidns", t("aliDns") + " (223.5.5.5)"]].forEach(([value, label]) => {
    const row = document.createElement("label");
    row.className = "radioRow";
    const input = document.createElement("input");
    input.type = "radio";
    input.name = "editDnsServer-" + g.id;
    input.value = value;
    input.checked = (g.dnsPreResolveServer || "cloudflare") === value;
    radios.push(input);
    const text = document.createElement("span");
    text.textContent = label;
    row.append(input, text);
    serverGroup.appendChild(row);
  });
  wrap.appendChild(serverGroup);
  const dnsOverride = mkSwitch("dnsOverride", "dnsOverrideSub", g.dnsOverride);
  return {
    el: wrap,
    read: () => ({
      autoUpdate: autoUpdate.checked,
      dnsPreResolve: dnsPreResolve.checked,
      server: (radios.find((r) => r.checked) || {}).value || "cloudflare",
      dnsOverride: dnsOverride.checked,
    }),
  };
}
/* 分组管理（原配置管理合并到节点列表）：胶囊「···」/右键菜单 +
   节点页内编辑面板，功能不丢失：更新/启停/编辑(名+地址+订阅选项)/
   订阅选项/改名/删除，空分组胶囊同样可达。 */
let grpEditing = null;
let grpEditOptions = null;
function openGroupEdit(g) {
  grpEditing = g;
  const isSub = g.kind === "subscription";
  $("groupEditTitle").textContent = (isSub ? t("menuEdit") : t("renameGroup")) + " · " + g.name;
  $("groupEditName").value = g.name || "";
  $("groupEditName").placeholder = t("editSubNamePh");
  $("groupEditUrl").value = g.url || "";
  $("groupEditUrl").placeholder = t("subUrlPh");
  $("groupEditUrl").hidden = !isSub;
  const box = $("groupEditOptions");
  box.textContent = "";
  grpEditOptions = isSub ? buildOptionsControls(g) : null;
  if (grpEditOptions) box.appendChild(grpEditOptions.el);
  $("groupEditPanel").hidden = false;
  $("groupEditPanel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  $("groupEditName").focus();
}
$("groupEditCancel").onclick = () => { $("groupEditPanel").hidden = true; };
$("groupEditBack").onclick = () => { $("groupEditPanel").hidden = true; goBackPage(); };
$("groupEditSave").onclick = () => run(async () => {
  const g = grpEditing;
  if (!g) return;
  if (g.kind !== "subscription") {
    if (!hasMethod("RenameGroup")) { setMessage(t("editSubUnsupported")); return; }
    renderStatus(await App().RenameGroup(g.id, $("groupEditName").value.trim()));
    await refresh();
    const fresh = groups.find((x) => x.id === g.id);
    if (fresh) { selectedNodeGroup = fresh.name; renderNodes(); }
    // Liu 2026-12-23: 保存后编辑画面消失，不再重开回显。
    $("groupEditPanel").hidden = true;
    grpEditing = null;
    return;
  }
  if (!hasMethod("EditSubscription") || !hasMethod("SetGroupOptions")) {
    setMessage(t("editSubUnsupported")); return;
  }
  // 先读勾选再保存，避免保存途中刷新重渲染把勾选冲掉；
  // 选项先落盘，再改名/地址，最后刷新；保存后画面消失（Liu 2026-12-23）。
  const o = grpEditOptions.read();
  const name = $("groupEditName").value.trim();
  const url = $("groupEditUrl").value.trim();
  renderStatus(await App().SetGroupOptions(
    g.id, o.autoUpdate, o.dnsPreResolve, o.server, o.dnsOverride));
  showResult(await App().EditSubscription(g.id, name, url));
  await refresh();
  const fresh = groups.find((x) => x.id === g.id);
  if (fresh) { selectedNodeGroup = fresh.name; renderNodes(); }
  $("groupEditPanel").hidden = true;
  grpEditing = null;
  setMessage("已保存");
});
function showGroupMenu(g, x, y) {
  const isSub = g.kind === "subscription";
  const items = [];
  if (isSub) {
    items.push({ label: t("menuUpdate"), fn: () => run(() => updateSubscriptionsUI(g)) });
    items.push({ label: g.enabled === false ? t("menuEnable") : t("menuDisable"), fn: () => run(async () => {
      if (!hasMethod("SetGroupEnabled")) { setMessage(t("groupToggleUnsupported")); return; }
      renderStatus(await App().SetGroupEnabled(g.id, g.enabled === false));
      await refresh();
    }) });
    items.push({ label: t("menuEdit"), fn: () => openGroupEdit(g) });
    items.push({ label: t("subOptions"), fn: () => openGroupOptions(g) });
  }
  items.push({ label: t("renameGroup"), fn: () => openGroupEdit(g) });
  if (g.id !== "manual") {
    items.push({ label: t("menuDelete"), danger: true, fn: () => run(async () => {
      if (!await showConfirmDialog(t("confirmDeleteGroup", { name: g.name }), "", { confirmLabel: t("delete"), danger: true })) return;
      if (!hasMethod("DeleteGroup")) { setMessage(t("deleteGroupUnsupported")); return; }
      renderStatus(await App().DeleteGroup(g.id));
      await refresh();
    }) });
  }
  showNodeContextMenu(x, y, items);
}

$("addSubBtn").onclick = () => run(async () => {
  const name = $("subName").value.trim();
  const url = $("subUrl").value.trim();
  if (!url) { setMessage(t("fillSubUrl")); return; }
  if (!hasMethod("PreviewSubscription")) { setMessage(t("addSubUnsupported")); return; }
  setMessage(t("fetchingSub"));
  const preview = await App().PreviewSubscription(name, url);
  if (!preview || !preview.token) {
    showResult({ added: 0, skipped: 0, errors: (preview && preview.errors) || [], skippedLine: (preview && preview.skippedLine) || "", message: "" });
    return;
  }
  $("addSubOverlay").hidden = true;
  openImportPreview(preview, () => { $("subName").value = ""; $("subUrl").value = ""; });
});
$("importBtn").onclick = () => run(async () => {
  const text = $("importText").value.trim();
  if (!text) { setMessage(t("fillImport")); return; }
  if (!hasMethod("PreviewImportText")) { setMessage(t("importPreviewUnsupported")); return; }
  const preview = await App().PreviewImportText(text);
  if (!preview || !preview.token) {
    showResult({ added: 0, skipped: 0, errors: (preview && preview.errors) || [], skippedLine: (preview && preview.skippedLine) || "", message: "" });
    return;
  }
  $("importOverlay").hidden = true;
  openImportPreview(preview, () => { $("importText").value = ""; });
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
    if (!v) { $(id).value = settings[key]; setMessage(t("cannotEmpty")); return; }
    settings[key] = v;
    await saveSettings();
  });
}
bindSwitch("autoConnect", "autoConnect");
bindSwitch("closeToTray", "closeToTray");
bindNumber("proxyPort", "proxyPort", 1, 65535);
bindSwitch("allowLan", "allowLan");
bindNumber("latencyConcurrency", "latencyConcurrency", 1, 100);
bindNumber("latencyTimeout", "latencyTimeout", 100);
bindSwitch("blockQuic", "blockQuic");
bindSwitch("bypassLan", "bypassLan");
bindSwitch("ruleSetAutoUpdate", "ruleSetAutoUpdate");
bindNumber("ruleSetUpdateInterval", "ruleSetUpdateInterval", 15);
bindText("localDns", "localDns");
bindText("remoteDns", "remoteDns");
bindSwitch("dnsCache", "dnsCache");
bindSwitch("autoCheckUpdate", "autoCheckUpdate");
// 开机自启不连接 implies 开机自启; turning 开机自启 off clears it.
$("autoStart").onchange = () => run(async () => {
  if (!settings) return;
  settings.autoStart = $("autoStart").checked;
  if (!settings.autoStart) { settings.autoStartNoConnect = false; $("autoStartNoConnect").checked = false; }
  await saveSettings();
});
$("autoStartNoConnect").onchange = () => run(async () => {
  if (!settings) return;
  settings.autoStartNoConnect = $("autoStartNoConnect").checked;
  if (settings.autoStartNoConnect) { settings.autoStart = true; $("autoStart").checked = true; }
  await saveSettings();
});
bindSwitch("startMinimized", "startMinimized");
$("takeoverMode").onchange = () => run(async () => { if (!settings) return; settings.takeoverMode = $("takeoverMode").value; await saveSettings(); });
$("tunMtu").onchange = () => run(async () => { if (!settings) return; settings.tunMtu = parseInt($("tunMtu").value, 10); await saveSettings(); });
bindSwitch("tunMtuAuto", "tunMtuAuto");
bindSwitch("tunStrictRoute", "tunStrictRoute");
$("tunUdpTimeoutSec").onchange = () => run(async () => { if (!settings) return; settings.tunUdpTimeoutSec = parseInt($("tunUdpTimeoutSec").value, 10); await saveSettings(); });
$("tunUdpNatMax").onchange = () => run(async () => { if (!settings) return; settings.tunUdpNatMax = parseInt($("tunUdpNatMax").value, 10); await saveSettings(); });
$("tunUdpFiltering").onchange = () => run(async () => { if (!settings) return; settings.tunUdpFiltering = $("tunUdpFiltering").value; await saveSettings(); });
$("hy2BbrProfile").onchange = () => run(async () => { if (!settings) return; settings.hy2BbrProfile = $("hy2BbrProfile").value; await saveSettings(); });
bindNumber("hy2UpMbps", "hy2UpMbps", 0, 10000);
bindNumber("hy2DownMbps", "hy2DownMbps", 0, 10000);
$("frontBandwidthBtn").onclick = () => run(async () => {
  const btn = $("frontBandwidthBtn"), out = $("frontBandwidthResult");
  btn.disabled = true; out.hidden = false; out.textContent = t("frontBandwidthRunning");
  try {
    const report = await App().MeasureFrontBandwidth();
    const lines = (report.results || []).map((r) => r.error
      ? t("frontBandwidthFail", { name: r.name, err: r.error })
      : t("frontBandwidthLine", { name: r.name, mbps: r.mbps.toFixed(1) }));
    if (report.message) lines.push(report.message);
    out.textContent = lines.join("\n");
    out.style.whiteSpace = "pre-line";
  } finally { btn.disabled = false; }
});
$("dnsTimeoutSec").onchange = () => run(async () => { if (!settings) return; settings.dnsTimeoutSec = parseInt($("dnsTimeoutSec").value, 10); await saveSettings(); });
$("saveCustomRules").onclick = () => run(async () => {
  if (!settings) return;
  const rules = [];
  for (const line of $("customRulesText").value.split(/\r?\n/)) {
    const parts = line.trim().split(":");
    if (parts.length < 3) continue;
    const outbound = parts[parts.length - 1].trim();
    const type = parts[0].trim();
    const value = parts.slice(1, -1).join(":").trim();
    if (type && value) rules.push({ type, value, outbound });
  }
  settings.customRules = rules;
  await saveSettings();
});
$("saveBlockProcesses").onclick = () => run(async () => {
  if (!settings) return;
  settings.blockProcesses = $("blockProcessesText").value.split(/\r?\n/).map((x) => x.trim().toLowerCase()).filter(Boolean);
  await saveSettings();
});
bindSwitch("icmpEcho", "icmpEcho");
bindText("delayTestUrl", "delayTestUrl");
bindSwitch("backupDnsEnabled", "backupDnsEnabled");
bindNumber("subUpdateTimeout", "subUpdateTimeoutSec", 1, 120);
function bindTextAllowEmpty(id, key) {
  $(id).onchange = () => run(async () => {
    if (!settings) return;
    settings[key] = $(id).value.trim();
    $(id).value = settings[key];
    await saveSettings();
  });
}
bindTextAllowEmpty("githubMirror", "githubMirror");
bindTextAllowEmpty("backupDns", "backupDns");
$("dnsStrategy").onchange = () => run(async () => {
  if (!settings) return;
  settings.dnsStrategy = $("dnsStrategy").value;
  await saveSettings();
});
$("languageSelect").onchange = () => run(async () => {
  const sel = $("languageSelect").value;
  const lang = sel === "auto" ? (navigator.language && navigator.language.toLowerCase().startsWith("zh") ? "zh-CN" : "en-US") : sel;
  applyLanguage(lang);
  $("languageSelect").value = sel;
  if (settings) { settings.language = sel; await saveSettings(); }
});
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
  $("nodeSortMode").value = settings.nodeSortMode || "default";
  applyNodeLayout();
  $("autoConnect").checked = settings.autoConnect;
  $("closeToTray").checked = settings.closeToTray;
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
  $("mergedSubs").checked = !!settings.mergedSubscriptions;
  $("autoCheckUpdate").checked = settings.autoCheckUpdate;
  $("icmpEcho").checked = settings.icmpEcho;
  $("delayTestUrl").value = settings.delayTestUrl;
  $("githubMirror").value = settings.githubMirror;
  $("subUpdateTimeout").value = settings.subUpdateTimeoutSec;
  $("backupDnsEnabled").checked = settings.backupDnsEnabled;
  $("backupDns").value = settings.backupDns;
  $("dnsStrategy").value = settings.dnsStrategy;
  $("takeoverMode").value = settings.takeoverMode;
  $("tunMtu").value = String(settings.tunMtu);
  $("tunMtuAuto").checked = !!settings.tunMtuAuto;
  $("tunStrictRoute").checked = !!settings.tunStrictRoute;
  $("tunUdpTimeoutSec").value = String(settings.tunUdpTimeoutSec);
  $("tunUdpNatMax").value = String(settings.tunUdpNatMax);
  $("tunUdpFiltering").value = settings.tunUdpFiltering;
  $("hy2BbrProfile").value = settings.hy2BbrProfile || "";
  $("hy2UpMbps").value = settings.hy2UpMbps;
  $("hy2DownMbps").value = settings.hy2DownMbps;
  $("autoStart").checked = settings.autoStart;
  $("autoStartNoConnect").checked = settings.autoStartNoConnect;
  $("startMinimized").checked = settings.startMinimized;
  $("dnsTimeoutSec").value = String(settings.dnsTimeoutSec);
  $("customRulesText").value = (settings.customRules || []).map((r) => r.type + ":" + r.value + ":" + r.outbound).join("\n");
  $("blockProcessesText").value = (settings.blockProcesses || []).join("\n");
  const effectiveLang = settings.language === "auto"
    ? (navigator.language && navigator.language.toLowerCase().startsWith("zh") ? "zh-CN" : "en-US")
    : settings.language;
  if (effectiveLang !== currentLang) applyLanguage(effectiveLang);
  $("languageSelect").value = settings.language;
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
  if (!settings.manualProcesses.includes(process)) settings.manualProcesses.push(process);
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
    li.textContent = t("proxyDefaultHint");
    ul.appendChild(li);
    return;
  }
  if (!rows.length) {
    const li = document.createElement("li");
    li.textContent = query || processFilter !== "all"
      ? t("noProcessRulesFiltered")
      : t("noProcessRules");
    ul.appendChild(li);
    return;
  }
  for (const r of rows) {
    const li = document.createElement("li");
    const main = document.createElement("span");
    main.className = "ruleRowMain";
    main.textContent = r.process + " → " +
      (r.kind === "direct" ? t("ruleDirectLocal") : t("rulePinnedTo", { node: r.nodeName }));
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
    exitSel.setAttribute("aria-label", t("exitNodeAria"));
    nodes.filter((n) => !n.disabled && !n.info).forEach((n) => {
      const opt = document.createElement("option");
      opt.value = n.name;
      opt.textContent = n.name;
      exitSel.appendChild(opt);
    });
    if (r.nodeName) exitSel.value = r.nodeName;
    btns.append(
      mkBtn(t("ruleDirect"), r.kind === "direct", () => setProcessRule(r.process, "direct", "")),
      mkBtn(t("ruleProxy"), false, () => setProcessRule(r.process, "proxy", "")),
      exitSel,
      mkBtn(t("setPinned"), r.kind === "pinned", async () => {
        if (!exitSel.value) { setMessage(t("selectExitFirst")); return; }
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

$("autoDomesticBtn").onclick = () => run(async () => {
  const st = await App().AutoSelectDomesticProcesses();
  settings = normalizeSettings(await App().GetSettings());
  renderProcessRules();
  if (st && st.message) setMessage(st.message);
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
  setMessage(names && names.length ? t("listedProcesses", { n: names.length }) : t("processListEmpty"));
});
$("addDirect").onclick = () => run(async () => {
  const p = $("processName").value.trim().toLowerCase();
  if (!p) { setMessage(t("fillProcessName")); return; }
  await setProcessRule(p, "direct", "");
});
$("addPinned").onclick = () => run(async () => {
  const p = $("processName").value.trim().toLowerCase();
  const nodeName = $("exitNodeSelect").value;
  if (!p || !nodeName) { setMessage(t("fillProcessAndExit")); return; }
  await setProcessRule(p, "pinned", nodeName);
});

/* ---------- 网络诊断 / 检查更新 ---------- */
$("diagConnBtn").onclick = () => run(async () => {
  const seq = diagRunSeq;
  $("diagConnResult").textContent = t("querying");
  const ip = await refreshExitIp();
  if (seq !== diagRunSeq) return; // 已返回恢复原样，迟到结果不回写
  $("diagConnResult").textContent = ip
    ? t("diagConnOk", { ip: (settings && settings.hideExitIp) ? t("exitIpHidden") : ip })
    : t("diagConnFail");
  if (status) renderStatus(status);
});
function actionText(action) {
  const a = String(action || "").toLowerCase();
  if (a === "direct") return t("ruleDirect");
  if (a === "proxy") return t("ruleProxy");
  if (a === "block" || a === "reject") return t("ruleBlock");
  return String(action || "—");
}
$("diagRouteBtn").onclick = () => run(async () => {
  const target = $("routeTestTarget").value.trim();
  const process = $("routeTestProcess").value.trim();
  if (!target) { setMessage(t("routeTestNeedTarget")); $("routeTestTarget").focus(); return; }
  if (!hasMethod("RouteTest")) { $("diagRouteResult").textContent = t("routeTestUnsupported"); return; }
  const seq = diagRunSeq;
  $("diagRouteResult").textContent = t("routeTesting");
  const res = await App().RouteTest(target, process);
  if (seq !== diagRunSeq) return;
  const lines = [];
  const rTarget = pick(res, "target");
  const action = pick(res, "action");
  const outbound = pick(res, "outbound", "outboundTag", "exit", "nodeName");
  const rule = pick(res, "rule", "matchedRule", "ruleName");
  const detail = pick(res, "detail", "message", "reason");
  if (rTarget !== undefined) lines.push(t("lblTarget") + "：" + rTarget);
  if (action !== undefined) lines.push(t("lblAction") + "：" + actionText(action));
  if (outbound !== undefined) lines.push(t("lblOutbound") + "：" + outbound);
  if (rule !== undefined) lines.push(t("lblRule") + "：" + rule);
  if (detail !== undefined) lines.push(t("lblDetail") + "：" + detail);
  $("diagRouteResult").textContent = lines.length ? lines.join("\n") : JSON.stringify(res || {});
});
/* ---------- DNS / IPv6 泄漏双卡 ---------- */
// 判定文案由结构化 level + 参数在前端按当前语言渲染；后端
// verdict 中文句只作旧构建兜底。hideExitIp 时出口/解析器/原生
// 与代理 IPv6 全部遮蔽，徽章与等级照常显示。
function maskLeakIp(ip) {
  if (!ip) return "—";
  return (settings && settings.hideExitIp) ? t("exitIpHidden") : String(ip);
}
function maskLeakIps(ips) {
  if (!Array.isArray(ips) || !ips.length) return "—";
  if (settings && settings.hideExitIp) return t("exitIpHidden");
  return ips.join(", ");
}
function leakBadge(el, level) {
  const map = {
    "no-leak": ["leakBadgeNoLeak", "ok"], "no-surface": ["leakBadgeNoSurface", "ok"],
    "evidence-no-leak": ["leakBadgeEvidence", "warn"],
    "leak-risk": ["leakBadgeLeakRisk", "bad"], "broken-v6": ["leakBadgeBrokenV6", "warn"],
    "inconclusive": ["leakBadgeInconclusive", "warn"],
    "disconnected": ["leakBadgeDisconnected", ""],
  };
  const entry = map[level];
  if (!entry) { el.hidden = true; return; }
  el.hidden = false;
  el.textContent = t(entry[0]);
  el.className = "leakBadge" + (entry[1] ? " " + entry[1] : "");
}
function leakRow(parent, label, value) {
  const row = document.createElement("div"); row.className = "leakRow";
  const l = document.createElement("span"); l.className = "leakRowLabel"; l.textContent = label;
  const v = document.createElement("span"); v.className = "leakRowValue"; v.textContent = value;
  row.append(l, v); parent.appendChild(row);
}
function leakErrorText(check) {
  const codes = {
    "timeout": "leakErrTimeout", "no-ip": "leakErrNoIp", "not-run": "leakErrNotRun",
    "dns": "leakErrDns", "connect": "leakErrConnect", "http": "leakErrHttp",
    "not-v6": "leakErrNotV6", "not-connected": "leakErrNotConnected",
  };
  const code = pick(check, "errorCode");
  if (code && codes[code]) return t(codes[code]);
  return pick(check, "error") || "";
}
function renderDnsLeak(res) {
  const level = pick(res, "verdictLevel", "level") || "";
  leakBadge($("dnsLeakBadge"), level);
  const ips = maskLeakIps(pick(res, "resolverIps"));
  const exit = maskLeakIp(pick(res, "exitIp", "exitIP"));
  const n = pick(res, "failedCount") || 0;
  const verdicts = {
    "no-leak": () => t("dnsVerdictNoLeak", { ips, exit }),
    "leak-risk": () => t("dnsVerdictLeakRisk", { ips, exit }),
    "evidence-no-leak": () => t("dnsVerdictEvidence", { n }),
    "inconclusive": () => t("dnsVerdictInconclusive", { n }),
    "disconnected": () => t("dnsVerdictDisconnected"),
  };
  $("dnsLeakVerdict").textContent =
    verdicts[level] ? verdicts[level]() : (pick(res, "verdict") || "");
  const detail = $("dnsLeakDetail");
  detail.textContent = "";
  if (pick(res, "exitIp", "exitIP")) leakRow(detail, t("lblExitIp"), exit);
  const kindLabels = {
    system: () => t("lblSystemResolver"), remote: () => t("lblRemoteDns"),
    local: () => t("lblLocalDns"), backup: () => t("lblBackupDns"),
  };
  (pick(res, "checks") || []).forEach((check) => {
    const kind = pick(check, "kind") || "";
    const label = kindLabels[kind] ? kindLabels[kind]() : (pick(check, "name") || kind);
    const answers = pick(check, "answers") || [];
    const err = leakErrorText(check);
    let value = kind === "system" ? maskLeakIps(answers)
      : (answers.length ? answers.join(", ") : "—");
    const server = pick(check, "server");
    if (kind !== "system" && server) value = server + " → " + value;
    const latency = pick(check, "latencyMs");
    if (latency) value += " · " + latency + " ms";
    if (err) value += (value === "—" ? "" : " · ") + t("lblError") + "：" + err;
    leakRow(detail, label, value);
  });
  (pick(res, "whoami") || []).forEach((check) => {
    const via = pick(check, "direct") ? t("lblViaDirect") : t("lblViaSystem");
    const label = (pick(check, "name") || "whoami") + "（" + via + "）";
    const answers = pick(check, "answers") || [];
    const err = leakErrorText(check);
    let value = answers.length ? maskLeakIps(answers) : "—";
    const latency = pick(check, "latencyMs");
    if (latency) value += " · " + latency + " ms";
    if (err) value += (value === "—" ? "" : " · ") + t("lblError") + "：" + err;
    leakRow(detail, label, value);
  });
}
function renderIpv6Leak(res) {
  const level = pick(res, "level", "verdictLevel") || "";
  leakBadge($("ipv6LeakBadge"), level);
  const native = pick(res, "native") || {};
  const proxy = pick(res, "proxy") || {};
  const nativeAddr = pick(native, "address") || "";
  const proxyAddr = pick(proxy, "address") || "";
  let verdict = "";
  if (level === "no-surface") verdict = t("ipv6VerdictNoSurface");
  else if (level === "disconnected") {
    verdict = t("ipv6VerdictDisconnected", { native: maskLeakIp(nativeAddr) });
  } else if (level === "leak-risk" && proxyAddr && proxyAddr === nativeAddr) {
    verdict = t("ipv6VerdictLeakRiskSame", { addr: maskLeakIp(proxyAddr) });
  } else if (level === "leak-risk") {
    verdict = t("ipv6VerdictLeakRiskNative", { native: maskLeakIp(nativeAddr) });
  } else if (level === "no-leak") {
    verdict = t("ipv6VerdictNoLeak", { proxy: maskLeakIp(proxyAddr) });
  } else if (level === "evidence-no-leak") verdict = t("ipv6VerdictEvidence");
  else if (level === "broken-v6") verdict = t("ipv6VerdictBroken");
  else if (level === "inconclusive") verdict = t("ipv6VerdictInconclusive");
  else verdict = pick(res, "verdict") || "";
  $("ipv6LeakVerdict").textContent = verdict;
  const detail = $("ipv6LeakDetail");
  detail.textContent = "";
  const globals = pick(res, "globalAddresses") || [];
  leakRow(detail, t("lblGlobalV6"),
    globals.length ? maskLeakIps(globals) : t("lblNone"));
  const probeValue = (check, addr) => {
    const err = leakErrorText(check);
    let value = addr ? maskLeakIp(addr) : "—";
    const latency = pick(check, "latencyMs");
    if (latency) value += " · " + latency + " ms";
    if (err) value += (value === "—" ? "" : " · ") + t("lblError") + "：" + err;
    return value;
  };
  leakRow(detail, t("lblNativeV6"), probeValue(native, nativeAddr));
  leakRow(detail, t("lblProxyV6"), probeValue(proxy, proxyAddr));
  const takeover = pick(res, "takeoverMode") || "";
  const takeoverLabels = { tun: "lblTakeoverTun", proxy: "lblTakeoverProxy", system: "lblTakeoverSystem" };
  leakRow(detail, t("lblTakeoverMode"),
    takeoverLabels[takeover] ? t(takeoverLabels[takeover]) : (takeover || "—"));
  const strategy = pick(res, "effectiveStrategy") || "";
  const strategyLabels = {
    ipv4_only: "strategyIpv4Only", ipv6_only: "strategyIpv6Only",
    prefer_ipv4: "lblStrategyPreferIpv4", auto: "strategyAuto",
  };
  leakRow(detail, t("lblDnsStrategy"),
    strategyLabels[strategy] ? t(strategyLabels[strategy]) : (strategy || "—"));
  leakRow(detail, t("lblStrictRoute"),
    pick(res, "strictRoute") ? t("lblOn") : t("lblOff"));
}
$("dnsLeakBtn").onclick = () => run(async () => {
  if (!hasMethod("DNSLeakTest")) { $("dnsLeakVerdict").textContent = t("dnsLeakUnsupported"); return; }
  const seq = diagRunSeq;
  $("dnsLeakBtn").disabled = true;
  $("dnsLeakVerdict").textContent = t("dnsLeakChecking");
  try {
    const res = await App().DNSLeakTest();
    if (seq !== diagRunSeq) return;
    lastDnsLeak = res;
    renderDnsLeak(res);
  } finally {
    $("dnsLeakBtn").disabled = false;
  }
});
$("ipv6LeakBtn").onclick = () => run(async () => {
  if (!hasMethod("IPv6LeakTest")) { $("ipv6LeakVerdict").textContent = t("ipv6LeakUnsupported"); return; }
  const seq = diagRunSeq;
  $("ipv6LeakBtn").disabled = true;
  $("ipv6LeakVerdict").textContent = t("ipv6LeakChecking");
  try {
    const res = await App().IPv6LeakTest();
    if (seq !== diagRunSeq) return;
    lastIpv6Leak = res;
    renderIpv6Leak(res);
  } finally {
    $("ipv6LeakBtn").disabled = false;
  }
});
let updateDownloading = false;
// 内置下载安装（经代理路线），弹窗与关于页共用；不再开浏览器
// 直达 downloadUrl（直连 GitHub 被重置时浏览器同样下不了）。
async function startUpdateDownload(setStatus) {
  if (updateDownloading) return null;
  if (!hasMethod("DownloadAndInstallUpdate")) { setStatus(t("updateUnsupported")); return null; }
  updateDownloading = true;
  setStatus("正在下载更新…");
  try {
    const res = await App().DownloadAndInstallUpdate();
    if (res && res.ready) {
      // Stage two needs explicit consent: installing disconnects
      // the proxy and quits MuBox (incl. tray) so the installer
      // never fights a resident process for locked files.
      const go = await showConfirmDialog("安装包已就绪",
        "新版本 v" + (res.version || "") + " 安装包已下载并校验完成。点确定将断开代理并退出 MuBox，然后启动安装程序；取消则继续使用当前版本，代理不断开。",
        { confirmLabel: "断开并安装" });
      if (!go) {
        if (hasMethod("CancelUpdateInstall")) {
          const c = await App().CancelUpdateInstall();
          setStatus((c && c.message) || "已取消安装，代理未断开");
        } else setStatus("已取消安装，代理未断开");
        return res;
      }
      if (!hasMethod("ConfirmUpdateInstall")) { setStatus("当前版本不支持确认安装，请手动运行安装包"); return res; }
      setStatus("正在断开代理并启动安装程序…");
      const done = await App().ConfirmUpdateInstall();
      setStatus((done && done.message) || "");
      return done;
    }
    setStatus((res && res.message) || "");
    return res;
  } finally { updateDownloading = false; }
}
function showUpdatePopup(res) {
  const latest = pick(res, "latestVersion", "latest");
  const current = pick(res, "currentVersion", "current");
  const notes = pick(res, "notes", "body");
  const old = document.getElementById("updatePopupOverlay");
  if (old) old.remove();
  const overlay = document.createElement("div");
  overlay.id = "updatePopupOverlay";
  overlay.className = "updatePopupOverlay";
  const card = document.createElement("div");
  card.className = "updatePopupCard";
  const title = document.createElement("div");
  title.className = "updatePopupTitle";
  title.textContent = t("updateTitle") + " v" + String(latest || "");
  const sub = document.createElement("div");
  sub.className = "updatePopupSub";
  sub.textContent = t("updateAvailable", { latest: "v" + String(latest || ""), current: "v" + String(current || "—") });
  card.appendChild(title); card.appendChild(sub);
  if (notes) {
    const body = document.createElement("div");
    body.className = "updatePopupNotes";
    body.textContent = String(notes);
    card.appendChild(body);
  }
  const row = document.createElement("div");
  row.className = "updatePopupBtns";
  const later = document.createElement("button");
  later.type = "button"; later.className = "smallBtn"; later.textContent = t("updateLater");
  later.onclick = () => overlay.remove();
  const dl = document.createElement("button");
  dl.type = "button"; dl.className = "smallBtn primaryBtn"; dl.textContent = t("updateDownload");
  const status = document.createElement("div");
  status.id = "updatePopupStatus";
  status.className = "updatePopupSub";
  dl.onclick = () => run(async () => {
    dl.disabled = true; later.disabled = true;
    const res = await startUpdateDownload((msg) => { status.textContent = msg; });
    if (res && res.started) { /* 安装程序已启动，MuBox 已断开并退出 */ }
    else { dl.disabled = false; later.disabled = false; }
  });
  row.appendChild(later); row.appendChild(dl);
  card.appendChild(row);
  card.appendChild(status);
  overlay.appendChild(card);
  document.body.appendChild(overlay);
}
function showUpdateResult(res) {
  const current = pick(res, "currentVersion", "current", "version");
  const latest = pick(res, "latestVersion", "latest", "newVersion");
  const hasUpdate = pick(res, "hasUpdate", "updateAvailable", "available");
  const message = pick(res, "message", "detail");
  const releaseUrl = pick(res, "releaseUrl", "releaseURL", "url", "htmlUrl");
  // One verdict line only: the backend Message already states the
  // current-vs-latest relationship (newer / equal / preview ahead
  // of the latest formal). Appending current/latest/message/
  // release-page rows here produced the contradictory duplicate
  // text Liu screenshot. Release page shows only with an update.
  const lines = [];
  if (message !== undefined && String(message) !== "") {
    lines.push(String(message));
  } else if (hasUpdate === true && latest !== undefined) {
    lines.push(t("updateAvailable", { latest: latest, current: current !== undefined ? current : "—" }));
  } else if (hasUpdate === false && current !== undefined) {
    lines.push(t("updateLatest", { current: current }));
  }
  if (hasUpdate === true && releaseUrl !== undefined) lines.push(t("updateReleasePage") + "：" + releaseUrl);
  const dlBtn = $("downloadUpdateBtn");
  if (dlBtn) dlBtn.hidden = hasUpdate !== true;
  const text = lines.length ? lines.join("\n") : JSON.stringify(res || {});
  $("checkUpdateResult").textContent = text;
  setMessage(lines.length ? lines[0] : text);
}
$("checkUpdateBtn").onclick = () => run(async () => {
  if (!hasMethod("CheckUpdate")) { $("checkUpdateResult").textContent = t("updateUnsupported"); return; }
  $("checkUpdateBtn").disabled = true;
  $("checkUpdateBtn").textContent = t("checkingUpdate");
  try {
    const res = await App().CheckUpdate();
    showUpdateResult(res);
    if (res && pick(res, "hasUpdate") === true) showUpdatePopup(res);
  } finally {
    $("checkUpdateBtn").disabled = false;
    $("checkUpdateBtn").textContent = t("checkUpdate");
  }
});

/* ---------- 运行日志 ---------- */
bindSwitch("runningLog", "runningLog");
function renderLog() {
  const query = $("logSearch").value.trim().toLowerCase();
  if (!fullLog) {
    $("logView").textContent = t("logEmpty");
    return;
  }
  const lines = fullLog.split("\n");
  const shown = query ? lines.filter((l) => l.toLowerCase().includes(query)) : lines;
  $("logView").textContent = shown.length ? shown.join("\n") : t("logNoMatch");
}
function loadLog() {
  run(async () => {
    fullLog = (await App().GetRunningLog()) || "";
    renderLog();
    const view = $("logView");
    view.scrollTop = view.scrollHeight; // 最新日志在底部
  });
}
$("showLog").onclick = () => loadLog();
$("logSearch").oninput = () => { if (fullLog) renderLog(); };
$("clearLog").onclick = () => run(async () => {
  if (hasMethod("ClearRunningLog")) {
    const res = await App().ClearRunningLog();
    if (res && typeof res === "object" && "connected" in res) renderStatus(res);
    fullLog = typeof res === "string" ? res : "";
    renderLog();
    setMessage(t("logCleared"));
  } else {
    fullLog = "";
    $("logView").textContent = "";
    setMessage(t("logClearedLocal"));
  }
});

/* ---------- 备份与恢复 ---------- */
// Native save dialog (WebView2 Blob downloads / hidden file inputs
// do not reliably open; Liu: 导入备份无法开启).

/* ---------- 自建节点编辑面板（节点页内嵌） ---------- */
let editingNodeId = "";
let creatingNode = false;
let editingCandidates = [];
let editingGroup = "";
let editingMissingFronts = []; // 本出口失效引用（Beta7 红标行）
let editingOtherMissingExits = [];
let manualEditTab = "server";
let manualEditSavedScroll = 0;
function showManualEditPanel() {
  // 编辑时隐藏左侧栏整窗显示（Liu 确认双排预览图）；先记下节点页
  // 滚动位置，关闭恢复侧栏时原样还原，选中/分组状态本就不动。
  const content = document.querySelector(".content");
  if (!document.body.classList.contains("manual-editing") && content) {
    manualEditSavedScroll = content.scrollTop;
  }
  document.body.classList.add("manual-editing");
  $("manualEditPanel").hidden = false;
}
function hideManualEditPanel() {
  const wasEditing = document.body.classList.contains("manual-editing");
  $("manualEditPanel").hidden = true;
  document.body.classList.remove("manual-editing");
  if (wasEditing) {
    const content = document.querySelector(".content");
    if (content) content.scrollTop = manualEditSavedScroll;
  }
}
function setManualEditTab(tab) {
  // 页签只切显示：字段 DOM 与候选 DOM 都不销毁，未保存输入和
  // 勾选状态原样保留；切走前先把当前渲染行的勾选同步回数据。
  captureCandidateChecks();
  manualEditTab = tab === "chain" ? "chain" : "server";
  const onChain = manualEditTab === "chain";
  $("manualEditTabServer").hidden = onChain;
  $("manualEditTabChain").hidden = !onChain;
  const btnServer = $("manualEditTabBtnServer");
  const btnChain = $("manualEditTabBtnChain");
  btnServer.classList.toggle("active", !onChain);
  btnChain.classList.toggle("active", onChain);
  btnServer.setAttribute("aria-selected", String(!onChain));
  btnChain.setAttribute("aria-selected", String(onChain));
  $("manualEditPanel").scrollTop = 0;
  if (onChain) refreshVirtualLists(true);
}
function missingRefShort(ref) {
  const s = String(ref || "");
  return s.length > 8 ? s.slice(0, 8) + "…" : s;
}
/* Beta7 失效引用区：链式 tab 顶部红标占位行（节点已不存在，
   候选列表里没有对应行）。逐条清除 + 一键清全部，确认框列明
   出口 → 指纹短码；后端白名单复核，正常勾选永不动。 */
function renderMissingFronts() {
  const wrap = $("manualEditMissing");
  if (!wrap) return;
  wrap.textContent = "";
  const has = editingMissingFronts.length > 0 || editingOtherMissingExits.length > 0;
  wrap.hidden = !has;
  if (!has) return;
  if (editingMissingFronts.length) {
    const head = document.createElement("div");
    head.className = "missingFrontHead";
    const title = document.createElement("span");
    title.className = "missingFrontTitle";
    title.textContent = t("missingFrontTitle", { n: editingMissingFronts.length });
    const clearAll = document.createElement("button");
    clearAll.type = "button";
    clearAll.className = "smallBtn missingFrontClearAll";
    clearAll.textContent = t("missingFrontClearAll");
    clearAll.onclick = () => run(() => clearMissingFronts(editingMissingFronts.slice()));
    head.append(title, clearAll);
    const desc = document.createElement("p");
    desc.className = "missingFrontDesc";
    desc.textContent = t("missingFrontDesc");
    wrap.append(head, desc);
    editingMissingFronts.forEach((m) => {
      const row = document.createElement("div");
      row.className = "missingFrontRow";
      const badge = document.createElement("span");
      badge.className = "missingFrontBadge";
      badge.textContent = t("missingFrontBadge");
      const ref = document.createElement("span");
      ref.className = "missingFrontRef";
      ref.textContent = (m.exit || "") + " → " + missingRefShort(m.ref) +
        (m.combo ? "（" + t("missingFrontCombo", { name: m.combo }) + "）" : "");
      ref.title = m.ref || "";
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "smallBtn missingFrontClearBtn";
      btn.textContent = t("missingFrontClear");
      btn.onclick = () => run(() => clearMissingFronts([m]));
      row.append(badge, ref, btn);
      wrap.appendChild(row);
    });
  }
  if (editingOtherMissingExits.length) {
    const other = document.createElement("div");
    other.className = "missingFrontOther";
    const label = document.createElement("span");
    label.textContent = t("missingFrontOtherExits");
    other.appendChild(label);
    editingOtherMissingExits.forEach((exitName) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "smallBtn missingFrontExitBtn";
      btn.textContent = exitName;
      btn.onclick = () => run(async () => {
        const target = nodes.find((n) => n.name === exitName);
        if (target) await openManualEdit(target, "chain");
      });
      other.appendChild(btn);
    });
    wrap.appendChild(other);
  }
}
async function clearMissingFronts(targets) {
  if (!targets || !targets.length) return;
  const list = targets.map((m) => (m.exit || "") + " → " + missingRefShort(m.ref) +
    (m.combo ? "（" + t("missingFrontCombo", { name: m.combo }) + "）" : "")).join("\n");
  if (!await showConfirmDialog(t("missingFrontConfirmTitle"),
    t("missingFrontConfirm", { list: list }),
    { confirmLabel: t("missingFrontClear"), danger: true })) return;
  if (!hasMethod("ClearMissingChainFrontRefs")) {
    showMessageDialog(t("missingFrontConfirmTitle"), [t("missingFrontUnsupported")], { kind: "error" });
    return;
  }
  const res = await App().ClearMissingChainFrontRefs(targets.map((m) => ({
    exit: m.exit || "", combo: m.combo || "", ref: m.ref || "",
  })));
  if (!res || !res.ok) {
    showMessageDialog(t("missingFrontConfirmTitle"),
      [(res && res.message) || "清除失败"], { kind: "error" });
    return;
  }
  const gone = new Set(targets.map((m) => (m.exit || "") + "\x00" + (m.combo || "") + "\x00" + (m.ref || "")));
  editingMissingFronts = editingMissingFronts.filter((m) =>
    !gone.has((m.exit || "") + "\x00" + (m.combo || "") + "\x00" + (m.ref || "")));
  renderMissingFronts();
  showToast(t("missingFrontCleared", { n: res.cleared || targets.length }), "success");
}
function captureCandidateChecks() {
  // 只同步当前渲染出的行，隐藏分组的已选状态保留在 editingCandidates 里
  const boxes = $("manualEditCandidates").querySelectorAll("input[type='checkbox']");
  boxes.forEach((b) => {
    const c = editingCandidates[Number(b.dataset.index)];
    if (c) c.checked = b.checked;
  });
}
function candidateGroups() {
  const groups = [];
  const byName = new Map();
  // 合并订阅开：候选最前面多「合并机场」，所有机场节点放一起
  // 跨机场勾；原分组保留。同一候选对象共享，勾选状态一致，
  // 保存按指纹 ID 去重。关开关则只有原分组，勾选仍有效。
  if (settings && settings.mergedSubscriptions) {
    const pooled = editingCandidates.filter((c) => c.subscription);
    if (pooled.length) {
      byName.set(t("mergedGroup"), pooled);
      groups.push(t("mergedGroup"));
    }
  }
  editingCandidates.forEach((c) => {
    const name = c.groupName || t("selfBuilt");
    if (!byName.has(name)) { byName.set(name, []); groups.push(name); }
    byName.get(name).push(c);
  });
  return { groups: groups, byName: byName };
}
function updateManualCount() {
  const n = new Set(editingCandidates.filter((c) => c.checked).map((c) => c.id || c.name)).size;
  $("manualEditCount").textContent = t("selectedFrontsCount", { n: n });
  $("manualEditTabBtnChain").textContent = t("chainFrontsTab", { n: n });
}
function buildCandidateRow(c) {
  const index = editingCandidates.indexOf(c);
  const row = document.createElement("label");
  row.className = "candidateRow" + (c.disabled ? " disabled" : "") + (c.checked ? " checked" : "");
  const box = document.createElement("input");
  box.type = "checkbox";
  box.dataset.index = String(index);
  box.checked = !!c.checked;
  box.disabled = !!c.disabled;
  const circle = document.createElement("span");
  circle.className = "circleCheck";
  circle.textContent = c.checked ? "✓" : "";
  box.onchange = () => {
    c.checked = box.checked;
    row.classList.toggle("checked", box.checked);
    circle.textContent = box.checked ? "✓" : "";
    updateManualCount();
    renderManualGroupDots();
  };
  const nameEl = document.createElement("span");
  nameEl.className = "cName";
  nameEl.textContent = displayNodeName(c.name, c.country);
  const delayEl = document.createElement("span");
  delayEl.className = "cDelay " + delayClass(c.delayMs || 0);
  delayEl.textContent = delayText(c.delayMs || 0);
  const subEl = document.createElement("span");
  subEl.className = "cSub";
  const proto = protocolText(c.protocol);
  const srcLabel = editingGroup === t("mergedGroup") ? (c.groupName || "") : "";
  const subText = [srcLabel, proto].filter(Boolean).join(" · ");
  if (subText) {
    const protoEl = document.createElement("span");
    protoEl.className = "cProtocol";
    protoEl.textContent = subText;
    subEl.append(protoEl, document.createTextNode(" "));
  }
  subEl.appendChild(delayEl);
  const textEl = document.createElement("span");
  textEl.className = "cText";
  textEl.append(nameEl, subEl);
  row._box = box; row._circle = circle; row._delayEl = delayEl;
  row.append(box, circle);
  const flag = createFlagIcon(c.country);
  if (flag) row.appendChild(flag);
  row.appendChild(textEl);
  return row;
}
/* 虚拟窗口复用候选行时同步勾选/延迟（勾选在数据层，行复用不丢） */
function refreshCandidateRow(row, c) {
  row.classList.toggle("checked", !!c.checked);
  row.classList.toggle("disabled", !!c.disabled);
  if (row._box) { row._box.checked = !!c.checked; row._box.disabled = !!c.disabled; }
  if (row._circle) row._circle.textContent = c.checked ? "✓" : "";
  if (row._delayEl) {
    row._delayEl.className = "cDelay " + delayClass(c.delayMs || 0);
    row._delayEl.textContent = delayText(c.delayMs || 0);
  }
}
function renderManualCandidates() {
  clearVirtualLists("candidates");
  const groupWrap = $("manualEditGroups");
  const wrap = $("manualEditCandidates");
  groupWrap.textContent = "";
  wrap.textContent = "";
  if (!editingCandidates.length) {
    const d = document.createElement("div");
    d.className = "candidateEmpty";
    d.textContent = t("noCandidates");
    wrap.appendChild(d);
    updateManualCount();
    return;
  }
  const grouped = candidateGroups();
  if (!grouped.byName.has(editingGroup)) editingGroup = grouped.groups[0];
  for (const name of grouped.groups) {
    const items = grouped.byName.get(name);
    const capsule = document.createElement("button");
    capsule.type = "button";
    capsule.className = "candidateGroupCapsule" + (name === editingGroup ? " active" : "");
    const dot = document.createElement("span");
    dot.className = "groupDot" +
      ((name === editingGroup || items.some((c) => c.checked)) ? " on" : "");
    const label = document.createElement("span");
    label.textContent = name + " · " + items.length;
    capsule.append(dot, label);
    capsule.onclick = () => {
      captureCandidateChecks();
      editingGroup = name;
      renderManualCandidates();
    };
    groupWrap.appendChild(capsule);
  }
  const candRank = (ms) => (ms > 0 ? 0 : (ms === 0 ? 1 : 2));
  const candSorted = [...grouped.byName.get(editingGroup)].sort((a, b) =>
    ((b.checked ? 1 : 0) - (a.checked ? 1 : 0)) ||
    (candRank(a.delayMs || 0) - candRank(b.delayMs || 0)) ||
    ((a.delayMs || 0) - (b.delayMs || 0)));
  // 候选同样虚拟化：合并机场 186 行只渲染可视+缓冲约 24 行，
  // 勾选状态在 editingCandidates 数据层（onchange 即时写回），
  // 滚出窗口的行销毁也不丢勾选，保存按数据层收集。
  if (editingGroup !== renderManualCandidates._group) {
    renderManualCandidates._group = editingGroup;
    wrap.scrollTop = 0;
  }
  const spacer = document.createElement("div");
  spacer.className = "virtSpacer";
  const win = document.createElement("div");
  win.className = "candidateListWindow";
  spacer.appendChild(win);
  wrap.appendChild(spacer);
  createVirtualList({
    owner: "candidates",
    scroller: wrap, spacer: spacer, windowEl: win,
    items: candSorted,
    defaultPitch: 57, gap: 7,
    build: buildCandidateRow,
    refresh: refreshCandidateRow,
  });
  updateManualCount();
}
function renderManualGroupDots() {
  // 勾选变化后只刷新分组胶囊的绿点，不重建列表（避免滚动位置丢失）
  const grouped = candidateGroups();
  const capsules = $("manualEditGroups").querySelectorAll(".candidateGroupCapsule");
  capsules.forEach((capsule, i) => {
    const name = grouped.groups[i];
    const dot = capsule.querySelector(".groupDot");
    if (!dot || !name) return;
    const on = name === editingGroup || grouped.byName.get(name).some((c) => c.checked);
    dot.classList.toggle("on", on);
  });
}
let editingFields = null;
function editFieldRow(labelKey, input) {
  const row = document.createElement("div");
  row.className = "fieldRow";
  const label = document.createElement("label");
  label.textContent = t(labelKey);
  row.append(label, input);
  return row;
}
function textInput(id, value, secret) {
  const wrap = document.createElement("span");
  wrap.className = "secretWrap";
  const input = document.createElement("input");
  input.id = id;
  input.type = secret ? "password" : "text";
  input.value = value || "";
  input.autocomplete = "off";
  wrap.appendChild(input);
  if (secret) {
    const eye = document.createElement("button");
    eye.type = "button";
    eye.className = "smallBtn eyeBtn";
    eye.textContent = "👁";
    eye.title = t("showSecret");
    eye.onclick = () => { input.type = input.type === "password" ? "text" : "password"; };
    wrap.appendChild(eye);
  }
  return wrap;
}
function selectInput(id, value, options) {
  const sel = document.createElement("select");
  sel.id = id;
  options.forEach(([v, label]) => {
    const opt = document.createElement("option");
    opt.value = v;
    opt.textContent = label;
    sel.appendChild(opt);
  });
  sel.value = value || "";
  if (sel.value !== (value || "")) sel.value = options[0][0];
  return sel;
}
function sectionTitle(key) {
  const h = document.createElement("h3");
  h.className = "editSectionTitle";
  h.textContent = t(key);
  return h;
}
// 服务器配置字段按六协议适配：无关字段不显示
function renderEditFields(f) {
  editingFields = f;
  const wrap = $("manualEditFields");
  wrap.textContent = "";
  const proto = f.protocol || "";
  wrap.appendChild(editFieldRow("fConfigName", textInput("efName", f.name)));
  wrap.appendChild(sectionTitle("secServer"));
  wrap.appendChild(editFieldRow("fServer", textInput("efServer", f.server)));
  const port = document.createElement("input");
  port.id = "efPort"; port.type = "number"; port.min = "1"; port.max = "65535";
  port.value = f.port || "";
  wrap.appendChild(editFieldRow("fPort", port));
  if (proto === "vless") {
    wrap.appendChild(editFieldRow("fUuid", textInput("efUuid", f.uuid, true)));
    wrap.appendChild(editFieldRow("fFlow", selectInput("efFlow", f.flow || "",
      [["", t("secNone")], ["xtls-rprx-vision", "xtls-rprx-vision"]])));
    wrap.appendChild(editFieldRow("fPacketEncoding", selectInput("efPacketEncoding", f.packetEncoding || "",
      [["", t("secNone")], ["xudp", "xudp"], ["packet", "packet"], ["packetaddr", "packetaddr"]])));
  }
  if (proto === "trojan" || proto === "hysteria2" || proto === "anytls") {
    wrap.appendChild(editFieldRow("fPassword", textInput("efPassword", f.password, true)));
  }
  if (proto === "socks" || proto === "http") {
    wrap.appendChild(editFieldRow("fUsername", textInput("efUsername", f.username)));
    wrap.appendChild(editFieldRow("fPassword", textInput("efPassword", f.password, true)));
  }
  if (proto === "hysteria2") {
    wrap.appendChild(editFieldRow("fObfs", textInput("efObfs", f.obfs)));
    wrap.appendChild(editFieldRow("fObfsPassword", textInput("efObfsPassword", f.obfsPassword, true)));
    const up = document.createElement("input");
    up.id = "efUpMbps"; up.type = "number"; up.min = "0"; up.value = f.upMbps || "";
    wrap.appendChild(editFieldRow("fUpMbps", up));
    const down = document.createElement("input");
    down.id = "efDownMbps"; down.type = "number"; down.min = "0"; down.value = f.downMbps || "";
    wrap.appendChild(editFieldRow("fDownMbps", down));
  }
  if (proto === "vless" || proto === "trojan" || proto === "anytls") {
    wrap.appendChild(sectionTitle("secTransport"));
    const transport = selectInput("efTransport", f.transport || "tcp",
      [["tcp", "tcp"], ["ws", "ws"], ["grpc", "grpc"], ["http", "http"], ["h2", "h2"], ["httpupgrade", "httpupgrade"], ["quic", "quic"]]);
    wrap.appendChild(editFieldRow("fTransport", transport));
    const hostRow = editFieldRow("fHost", textInput("efHost", f.host));
    const pathRow = editFieldRow("fPath", textInput("efPath", f.path));
    const svcRow = editFieldRow("fServiceName", textInput("efServiceName", f.serviceName));
    wrap.append(hostRow, pathRow, svcRow);
    const syncTransport = () => {
      const v = transport.value;
      hostRow.hidden = !(v === "ws" || v === "http" || v === "httpupgrade");
      pathRow.hidden = !(v === "ws" || v === "http" || v === "httpupgrade");
      svcRow.hidden = v !== "grpc";
    };
    transport.onchange = syncTransport;
    syncTransport();
  }
  if (proto !== "socks") {
    wrap.appendChild(sectionTitle("secTls"));
    let security;
    if (proto === "vless") {
      security = selectInput("efSecurity", f.security || "none",
        [["reality", "reality"], ["tls", "tls"], ["none", t("secNone")]]);
    } else if (proto === "http") {
      security = selectInput("efSecurity", f.security || "none",
        [["tls", "tls"], ["none", t("secNone")]]);
    } else {
      security = selectInput("efSecurity", "tls", [["tls", "tls"]]);
      security.disabled = true;
    }
    wrap.appendChild(editFieldRow("fSecurity", security));
    const sniRow = editFieldRow("fSni", textInput("efSni", f.sni));
    const alpnRow = editFieldRow("fAlpn", textInput("efAlpn", f.alpn));
    const fpRow = editFieldRow("fFp", selectInput("efFp", f.fp || "",
      [["", t("secNone")], ["chrome", "chrome"], ["firefox", "firefox"], ["safari", "safari"],
       ["edge", "edge"], ["ios", "ios"], ["android", "android"], ["360", "360"], ["qq", "qq"], ["random", "random"], ["randomized", "randomized"]]));
    const pbkRow = editFieldRow("fPublicKey", textInput("efPublicKey", f.publicKey, true));
    const sidRow = editFieldRow("fShortId", textInput("efShortId", f.shortId));
    const insecureWrap = document.createElement("label");
    insecureWrap.className = "sortToggle";
    const insecure = document.createElement("input");
    insecure.id = "efInsecure"; insecure.type = "checkbox"; insecure.checked = !!f.insecure;
    insecureWrap.append(insecure, document.createTextNode(" " + t("fInsecure")));
    const insecureRow = editFieldRow("fInsecure", insecureWrap);
    insecureRow.querySelector("label").hidden = true;
    wrap.append(sniRow, alpnRow, fpRow, pbkRow, sidRow, insecureRow);
    const syncTls = () => {
      const v = security.value;
      const tlsOn = v === "tls" || v === "reality";
      sniRow.hidden = !tlsOn;
      alpnRow.hidden = !tlsOn;
      fpRow.hidden = !tlsOn;
      insecureRow.hidden = !tlsOn;
      pbkRow.hidden = v !== "reality";
      sidRow.hidden = v !== "reality";
    };
    security.onchange = syncTls;
    syncTls();
  }
}
function collectEditFields() {
  const val = (id) => { const el = $(id); return el ? el.value.trim() : ""; };
  const num = (id) => { const el = $(id); return el ? (parseInt(el.value, 10) || 0) : 0; };
  const base = editingFields || {};
  return {
    name: val("efName"), protocol: base.protocol || "",
    server: val("efServer"), port: num("efPort"),
    uuid: val("efUuid"), password: ($("efPassword") ? $("efPassword").value : ""),
    username: val("efUsername"), flow: val("efFlow"), packetEncoding: val("efPacketEncoding"),
    transport: val("efTransport") || "tcp", host: val("efHost"), path: val("efPath"),
    serviceName: val("efServiceName"), security: val("efSecurity") || "none",
    sni: val("efSni"), alpn: val("efAlpn"), fp: val("efFp"),
    publicKey: val("efPublicKey"), shortId: val("efShortId"),
    insecure: !!($("efInsecure") && $("efInsecure").checked),
    obfs: val("efObfs"), obfsPassword: ($("efObfsPassword") ? $("efObfsPassword").value : ""),
    upMbps: num("efUpMbps"), downMbps: num("efDownMbps"),
  };
}
async function openNodeDetail(n) {
  if (!hasMethod("GetNodeDetailByID")) { setMessage(t("editUnsupported")); return; }
  try {
    const d = await App().GetNodeDetailByID(n.id);
    const body = $("nodeDetailBody");
    body.textContent = "";
    const rows = [
      ["fConfigName", d.name], ["fFingerprintSha256", d.fingerprintSha256],
      ["fServer", d.server], ["fPort", d.port],
      ["fUuid", d.account], ["fFlow", d.flow], ["fPacketEncoding", d.packetEncoding],
      ["fTransport", d.transport], ["fHost", d.host], ["fPath", d.path],
      ["fServiceName", d.serviceName], ["fSecurity", d.security], ["fSni", d.sni],
      ["fAlpn", d.alpn], ["fFp", d.fp], ["fPublicKey", d.publicKey], ["fShortId", d.shortId],
      ["fObfs", d.obfs],
    ];
    rows.forEach(([key, value]) => {
      if (value === undefined || value === null || value === "" || value === 0) return;
      const row = document.createElement("div");
      row.className = "infoRow";
      const k = document.createElement("span");
      k.textContent = t(key);
      const v = document.createElement("span");
      v.className = "muted";
      v.textContent = String(value);
      row.append(k, v);
      body.appendChild(row);
    });
    const panel = $("nodeDetailPanel");
    panel.hidden = false;
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (e) {
    setMessage(t("opFailed", { err: errText(e) }));
  }
}
$("nodeDetailClose").onclick = () => { $("nodeDetailPanel").hidden = true; };

function openCreateNode() {
  creatingNode = true;
  editingNodeId = "";
  editingCandidates = [];
  editingGroup = "";
  editingMissingFronts = [];
  editingOtherMissingExits = [];
  renderMissingFronts();
  const protoRow = document.createElement("div");
  protoRow.className = "fieldRow";
  const label = document.createElement("label");
  label.textContent = "协议";
  const sel = document.createElement("select");
  sel.id = "createProtocol";
  ["vless", "trojan", "hysteria2", "anytls", "socks", "http"].forEach((p) => {
    const o = document.createElement("option");
    o.value = p; o.textContent = p.toUpperCase();
    sel.appendChild(o);
  });
  sel.onchange = () => {
    const keep = collectEditFields();
    keep.protocol = sel.value;
    renderEditFields(keep);
    $("manualEditFields").prepend(protoRow);
  };
  protoRow.append(label, sel);
  renderEditFields({ protocol: "vless", name: "", server: "", port: 443, security: "tls", transport: "tcp" });
  $("manualEditFields").prepend(protoRow);
  $("manualEditError").textContent = "";
  renderManualCandidates();
  setManualEditTab("server");
  showManualEditPanel();
}

async function openManualEdit(n, tab) {
  creatingNode = false;
  if (!hasMethod("GetManualNodeEdit")) { setMessage(t("editUnsupported")); return; }
  try {
    const data = await App().GetManualNodeEdit(n.id);
    editingNodeId = (data && data.id) || n.id;
    editingMissingFronts = ((data && data.missingFronts) || []).map((m) => ({
      exit: m.exit || "", combo: m.combo || "", ref: m.ref || "",
    }));
    editingOtherMissingExits = (data && data.otherMissingExits) || [];
    renderEditFields((data && data.fields) || { name: n.name || "", protocol: n.protocol || "" });
    editingCandidates = ((data && data.candidates) || []).map((c) => ({
      id: c.id || "",
      name: c.name || "",
      groupName: c.groupName || "",
      delayMs: c.delayMs || 0,
      disabled: !!c.disabled,
      checked: !!c.checked,
      country: c.country || "",
      protocol: c.protocol || "",
      subscription: !!c.subscription,
    }));
    const checkedCandidate = editingCandidates.find((c) => c.checked);
    editingGroup = (settings && settings.mergedSubscriptions)
      ? t("mergedGroup")
      : (checkedCandidate ? (checkedCandidate.groupName || t("selfBuilt")) : "");
    $("manualEditError").textContent = "";
    renderManualCandidates();
    renderMissingFronts();
    setManualEditTab(tab === "chain" ? "chain" : "server");
    showManualEditPanel();
    if (tab !== "chain") {
      const nameInput = $("efName");
      if (nameInput) nameInput.focus();
    }
  } catch (e) {
    setMessage(t("opFailed", { err: errText(e) }));
  }
}
$("manualEditTabBtnServer").onclick = () => setManualEditTab("server");
$("manualEditTabBtnChain").onclick = () => setManualEditTab("chain");
$("manualEditCancel").onclick = () => {
  hideManualEditPanel();
  $("manualEditError").textContent = "";
  editingNodeId = "";
  creatingNode = false;
};
$("manualEditSave").onclick = async () => {
  const fields = collectEditFields();
  const name = fields.name;
  if (!name) {
    $("manualEditError").textContent = t("fillNodeName");
    setMessage(t("fillNodeName"));
    setManualEditTab("server");
    const nameInput = $("efName");
    if (nameInput) nameInput.focus();
    return;
  }
  if (creatingNode && !hasMethod("CreateManualNode")) {
    $("manualEditError").textContent = "当前版本不支持手动添加节点";
    return;
  }
  if (!creatingNode && !hasMethod("EditManualNodeFull") && !hasMethod("EditManualNode")) {
    $("manualEditError").textContent = t("editUnsupported");
    setMessage(t("editUnsupported"));
    return;
  }
  captureCandidateChecks();
  const frontNames = Array.from(new Set(editingCandidates.filter((c) => c.checked).map((c) => c.id || c.name)));
  const saveBtn = $("manualEditSave");
  saveBtn.disabled = true;
  saveBtn.textContent = t("saving");
  try {
    let st;
    if (creatingNode) {
      const sum = await App().CreateManualNode(fields, frontNames);
      if (sum && sum.errors && sum.errors.length) {
        $("manualEditError").textContent = sum.errors.join("；");
        setMessage(sum.errors.join("；"));
        return;
      }
      st = { message: (sum && sum.message) || "已添加节点" };
      creatingNode = false;
    } else {
      st = hasMethod("EditManualNodeFull")
        ? await App().EditManualNodeFull(editingNodeId, fields, frontNames)
        : await App().EditManualNode(editingNodeId, name, frontNames);
    }
    if (st && st.message && /不能为空|无效|缺少|必须|不能|不支持|已被占用|不存在|只有自建/.test(st.message)) {
      $("manualEditError").textContent = st.message;
      setMessage(st.message);
      return;
    }
    hideManualEditPanel();
    $("manualEditError").textContent = "";
    editingNodeId = "";
    await refresh();
    const contentAfterSave = document.querySelector(".content");
    if (contentAfterSave) contentAfterSave.scrollTop = manualEditSavedScroll;
    setMessage((st && st.message) || t("editSaved"));
  } catch (e) {
    const msg = t("opFailed", { err: errText(e) });
    $("manualEditError").textContent = msg;
    setMessage(msg);
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = t("save");
  }
};

/* ---------- ＋添加菜单 / 手动 SOCKS / 剪贴板导入 ---------- */
function closeSocksDialog(clearAll) {
  $("socksOverlay").hidden = true;
  $("socksPassword").value = "";
  $("socksError").textContent = "";
  if (clearAll) {
    $("socksName").value = "";
    $("socksServer").value = "";
    $("socksPort").value = "";
    $("socksUsername").value = "";
  }
}
function openSocksDialog() {
  $("socksError").textContent = "";
  $("socksOverlay").hidden = false;
  $("socksName").focus();
}
$("socksCancelBtn").onclick = () => closeSocksDialog(false);
$("socksOverlay").addEventListener("click", (ev) => {
  if (ev.target === $("socksOverlay")) closeSocksDialog(false);
});
document.addEventListener("keydown", (ev) => {
  if (ev.key !== "Escape") return;
  if (!$("importPreviewOverlay").hidden) closeImportPreview(true);
  else if (!$("socksOverlay").hidden) closeSocksDialog(false);
  else closeMenus();
});
$("socksSaveBtn").onclick = async () => {
  const name = $("socksName").value.trim();
  const server = $("socksServer").value.trim();
  const portText = $("socksPort").value.trim();
  const fail = (msg, focusId) => {
    $("socksError").textContent = msg;
    setMessage(msg);
    if (focusId) $(focusId).focus();
  };
  if (!name || !server || !portText) {
    fail(t("socksFillRequired"), !name ? "socksName" : (!server ? "socksServer" : "socksPort"));
    return;
  }
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    fail(t("socksPortInvalid"), "socksPort");
    return;
  }
  if (!hasMethod("AddSocksNode")) { fail(t("socksUnsupported")); return; }
  const saveBtn = $("socksSaveBtn");
  saveBtn.disabled = true;
  saveBtn.textContent = t("saving");
  try {
    const res = await App().AddSocksNode(
      name, server, port, $("socksUsername").value.trim(), $("socksPassword").value);
    const added = res && typeof res.added === "number" ? res.added : null;
    if (added !== null && added <= 0) {
      const parts = [];
      if (res.message) parts.push(res.message);
      if (res.errors && res.errors.length) parts.push(t("errorsPrefix", { errors: res.errors.join("；") }));
      fail(parts.join(" ") || t("socksAddFailed"));
      return;
    }
    closeSocksDialog(true);
    await refresh();
    if (res) showResult(res);
    else setMessage(t("socksAdded"));
  } catch (e) {
    fail(t("opFailed", { err: errText(e) }));
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = t("save");
  }
};
/* 订阅选项弹窗（安卓对齐）：导入保存前确认与分组选项共用，
   自动更新 / DNS 预解析+服务器三选一 / DNS 覆写，状态同源 */
let importPreviewToken = "";
let importPreviewDone = null;
let groupOptionsId = "";
function setOptionsDialog(autoUpdate, dnsPreResolve, server, dnsOverride) {
  $("optAutoUpdate").checked = !!autoUpdate;
  $("importPreviewDns").checked = dnsPreResolve !== false;
  $("optDnsOverride").checked = !!dnsOverride;
  document.querySelectorAll('input[name="optDnsServer"]').forEach((r) => {
    r.checked = r.value === (server || "cloudflare");
  });
}
function readOptionsDialog() {
  const radio = document.querySelector('input[name="optDnsServer"]:checked');
  return {
    autoUpdate: $("optAutoUpdate").checked,
    dnsPreResolve: $("importPreviewDns").checked,
    server: radio ? radio.value : "cloudflare",
    dnsOverride: $("optDnsOverride").checked,
  };
}
function fillImportTargetGroups(preview) {
  const sel = $("importTargetGroup");
  sel.textContent = "";
  for (const g of groups) {
    const opt = document.createElement("option");
    opt.value = g.id;
    opt.textContent = g.name;
    sel.appendChild(opt);
  }
  const opt = document.createElement("option");
  opt.value = "__new__";
  opt.textContent = t("newGroup");
  sel.appendChild(opt);
  // 默认落组：订阅已存在选原分组，新订阅默认新建同名分组（保持原行为），
  // 文本节点链接默认自建节点。用户改选已有分组则节点进所选分组。
  if (preview && preview.kind === "subscription") {
    sel.value = preview.existingGroupId && groups.some((g) => g.id === preview.existingGroupId)
      ? preview.existingGroupId : "__new__";
    $("importNewGroupName").value = preview.name || "";
  } else {
    sel.value = groups.some((g) => g.id === "manual") ? "manual" : (groups[0] ? groups[0].id : "__new__");
    $("importNewGroupName").value = "";
  }
  $("importNewGroupName").hidden = sel.value !== "__new__";
}
$("importTargetGroup").onchange = () => {
  $("importNewGroupName").hidden = $("importTargetGroup").value !== "__new__";
  if (!$("importNewGroupName").hidden) $("importNewGroupName").focus();
};
function openImportPreview(preview, onSaved) {
  groupOptionsId = "";
  importPreviewToken = preview.token || "";
  importPreviewDone = onSaved || null;
  $("importPreviewTitle").textContent = t("confirmSaveImport");
  $("optAutoUpdateRow").hidden = preview.kind === "text";
  $("importTargetRow").hidden = false;
  fillImportTargetGroups(preview);
  $("importPreviewInfo").textContent = t(
    preview.existing ? "importPreviewExisting" : "importPreviewInfo",
    { name: preview.name || "", n: preview.nodeCount || 0 });
  setOptionsDialog(preview.autoUpdate, preview.dnsPreResolve,
    preview.dnsPreResolveServer, preview.dnsOverride);
  $("importPreviewError").textContent =
    [...((preview.errors && preview.errors.length) ? preview.errors : []),
     ...(preview.skippedLine ? [preview.skippedLine] : [])].join("；");
  $("importPreviewOverlay").hidden = false;
  $("importPreviewSaveBtn").focus();
}
function openGroupOptions(g) {
  importPreviewToken = "";
  importPreviewDone = null;
  groupOptionsId = g.id;
  $("importPreviewTitle").textContent = t("subOptions");
  $("optAutoUpdateRow").hidden = false;
  $("importTargetRow").hidden = true;
  $("importPreviewInfo").textContent = g.name || "";
  setOptionsDialog(g.autoUpdate, g.dnsPreResolve, g.dnsPreResolveServer, g.dnsOverride);
  $("importPreviewError").textContent = "";
  $("importPreviewOverlay").hidden = false;
  $("importPreviewSaveBtn").focus();
}
function closeImportPreview(cancelBackend) {
  const token = importPreviewToken;
  importPreviewToken = "";
  importPreviewDone = null;
  groupOptionsId = "";
  $("importPreviewOverlay").hidden = true;
  if (cancelBackend && token && hasMethod("CancelImportPreview")) {
    App().CancelImportPreview(token);
  }
}
$("importPreviewCancelBtn").onclick = () => closeImportPreview(true);
$("importPreviewBackBtn").onclick = () => { closeImportPreview(true); goBackPage(); };
$("addSubBackBtn").onclick = () => { $("addSubOverlay").hidden = true; goBackPage(); };
$("importBackBtn").onclick = () => { $("importOverlay").hidden = true; goBackPage(); };
$("nodeDetailBack").onclick = () => { $("nodeDetailPanel").hidden = true; goBackPage(); };
$("socksBackBtn").onclick = () => { $("socksOverlay").hidden = true; goBackPage(); };
$("importPreviewOverlay").addEventListener("click", (ev) => {
  if (ev.target === $("importPreviewOverlay")) closeImportPreview(true);
});
$("importPreviewSaveBtn").onclick = () => run(async () => {
  const opts = readOptionsDialog();
  if (groupOptionsId) {
    if (!hasMethod("SetGroupOptions")) { setMessage(t("importPreviewUnsupported")); return; }
    const id = groupOptionsId;
    closeImportPreview(false);
    renderStatus(await App().SetGroupOptions(
      id, opts.autoUpdate, opts.dnsPreResolve, opts.server, opts.dnsOverride));
    await refresh();
    return;
  }
  if (!importPreviewToken || !hasMethod("ConfirmImportPreview")) {
    setMessage(t("importPreviewUnsupported"));
    return;
  }
  const token = importPreviewToken;
  const done = importPreviewDone;
  closeImportPreview(false);
  const targetSel = $("importTargetGroup").value;
  const newName = targetSel === "__new__" ? $("importNewGroupName").value.trim() : "";
  const res = await App().ConfirmImportPreview(
    token, opts.autoUpdate, opts.dnsPreResolve, opts.server, opts.dnsOverride,
    targetSel === "__new__" ? "" : targetSel, newName);
  if (done) done();
  await refresh();
  if (res) showResult(res);
});
async function importFromClipboard() {
  if (!hasMethod("PreviewClipboardImport")) { setMessage(t("clipboardUnsupported")); return; }
  setMessage(t("clipboardImporting"));
  const preview = await App().PreviewClipboardImport();
  if (!preview || !preview.token) {
    const errors = (preview && preview.errors) || [];
    if (errors.length || (preview && preview.skippedLine)) showResult({ added: 0, skipped: 0, errors, skippedLine: (preview && preview.skippedLine) || "", message: "" });
    else setMessage(t("clipboardNoResult"));
    return;
  }
  openImportPreview(preview, null);
}
function handleAddAction(action) {
  if (action === "sub") {
    $("addSubOverlay").hidden = false;
    $("subUrl").focus();
  } else if (action === "import") {
    $("importOverlay").hidden = false;
    $("importText").focus();
  } else if (action === "create") {
    gotoPage("nodes");
    openCreateNode();
  } else if (action === "clipboard") {
    run(importFromClipboard);
  }
}
[["nodesAddBtn", "nodesAddMenu"]].forEach(([btnId, menuId]) => {
  $(btnId).onclick = (ev) => {
    ev.stopPropagation();
    const menu = $(menuId);
    const willShow = menu.hidden;
    closeMenus();
    menu.hidden = !willShow;
    $(btnId).setAttribute("aria-expanded", willShow ? "true" : "false");
  };
});
document.querySelectorAll("[data-add-action]").forEach((item) => {
  item.onclick = () => {
    const action = item.dataset.addAction;
    closeMenus();
    handleAddAction(action);
  };
});

/* ---------- 管理规则集：更新时间 / 单个更新 / 更新全部 ---------- */
const ruleSetsByKey = new Map();
let ruleSetsLoaded = false;
let ruleSetBusy = false;
function canonicalRuleSetKey(info) {
  const table = {
    "geosite-cn": "geosite-cn", "geoip-cn": "geoip-cn",
    "geosite-geolocation-!cn": "geolocation-!cn", "geolocation-!cn": "geolocation-!cn",
    "geosite-category-ads-all": "ads", "category-ads-all": "ads", "ads-all": "ads", "ads": "ads",
    "geosite-private": "private", "private": "private",
  };
  const raw = [info && info.key, info && info.tag];
  for (const r of raw) {
    if (typeof r === "string" && table[r.trim().toLowerCase()]) return table[r.trim().toLowerCase()];
  }
  return (info && (info.key || info.tag)) || "";
}
function ruleSetUpdatedText(info) {
  if (!ruleSetsLoaded) return "—";
  const v = info ? info.updatedAt : 0;
  if (!v) return t("ruleSetNeverUpdated");
  let ms = 0;
  if (typeof v === "number") ms = v < 1e11 ? v * 1000 : v;
  else ms = Date.parse(v);
  if (!ms || isNaN(ms)) return t("ruleSetNeverUpdated");
  return t("ruleSetUpdatedAt", { time: fmtUpdatedAt(ms) });
}
function renderRuleSetTimes() {
  document.querySelectorAll(".rsUpdateBtn").forEach((btn) => {
    const row = btn.closest(".switchRow");
    const el = row ? row.querySelector(".rsUpdated") : null;
    if (el) el.textContent = ruleSetUpdatedText(ruleSetsByKey.get(btn.dataset.rsKey));
  });
}
async function loadRuleSets(reportError) {
  if (!hasMethod("ListRuleSets")) { ruleSetsLoaded = false; renderRuleSetTimes(); return; }
  try {
    const list = (await App().ListRuleSets()) || [];
    ruleSetsByKey.clear();
    list.forEach((info) => {
      const key = canonicalRuleSetKey(info);
      if (key) ruleSetsByKey.set(key, info);
    });
    ruleSetsLoaded = true;
  } catch (e) {
    if (reportError) setMessage(t("opFailed", { err: errText(e) }));
  }
  renderRuleSetTimes();
}
function setRuleSetBusy(busy, activeBtn) {
  ruleSetBusy = busy;
  document.querySelectorAll(".rsUpdateBtn").forEach((b) => {
    b.disabled = busy;
    b.textContent = busy && b === activeBtn ? t("ruleSetUpdating") : t("menuUpdate");
  });
  const allBtn = $("updateAllRuleSetsBtn");
  allBtn.disabled = busy;
  allBtn.textContent = busy && allBtn === activeBtn ? t("ruleSetUpdating") : t("ruleSetUpdateAll");
}
async function updateRuleSets(method, invoke, btn, doneKey) {
  if (ruleSetBusy) return;
  if (!hasMethod(method)) { setMessage(t("ruleSetUpdateUnsupported")); return; }
  setRuleSetBusy(true, btn);
  try {
    const st = await invoke();
    await loadRuleSets(true);
    setMessage((st && st.message) || t(doneKey));
  } catch (e) {
    setMessage(t("opFailed", { err: errText(e) }));
  } finally {
    setRuleSetBusy(false, null);
  }
}
document.querySelectorAll(".rsUpdateBtn").forEach((btn) => {
  btn.onclick = () => {
    const info = ruleSetsByKey.get(btn.dataset.rsKey);
    const backendKey = (info && info.key) || btn.dataset.rsKey;
    updateRuleSets("UpdateRuleSet", () => App().UpdateRuleSet(backendKey), btn, "ruleSetUpdated");
  };
});
$("updateAllRuleSetsBtn").onclick = (ev) =>
  updateRuleSets("UpdateAllRuleSets", () => App().UpdateAllRuleSets(), ev.currentTarget, "ruleSetsUpdatedAll");

/* ---------- 刷新 / 轮询 ---------- */
async function loadAppInfo() {
  if (!hasMethod("GetAppInfo")) return;
  const info = await App().GetAppInfo();
  if (!info) return;
  const set = (id, v) => { const el = $(id); if (el && v) el.textContent = v; };
  set("aboutProduct", pick(info, "productName", "ProductName"));
  const v = pick(info, "version", "Version");
  set("aboutVersion", v ? "v" + v : "");
  set("aboutCompany", pick(info, "companyName", "CompanyName"));
  set("aboutLicense", pick(info, "license", "License"));
  set("aboutKernel", pick(info, "kernelVersion", "KernelVersion"));
  loadRollbackInfo().catch(() => null);
}
async function refresh() {
  // Parallel first paint (Liu: 启动慢): the old serial chain —
  // app info, nodes, groups, settings, installed-software scan,
  // rule sets, status — blocked the UI on every bridge round-trip
  // in turn. Core data renders as soon as it lands; app info,
  // rule-set times and the one-time domestic scan finish behind it.
  loadAppInfo().catch(() => null);
  const [nodeList, groupList, rawSettings, st] = await Promise.all([
    App().ListNodes().catch(() => []),
    hasMethod("ListGroups") ? App().ListGroups().catch(() => []) : Promise.resolve([]),
    App().GetSettings(),
    App().GetStatus().catch(() => status || {}),
  ]);
  nodes = nodeList || [];
  groups = groupList || [];
  settings = normalizeSettings(rawSettings);
  syncSettingsUI();
  renderStatus(st);
  renderNodes();
  renderProcessRules();
  loadRuleSets(false).catch(() => null);
  if ((settings.autoDirectVersion || 0) < 2 && hasMethod("AutoSelectDomesticProcesses")) {
    App().AutoSelectDomesticProcesses()
      .then(async () => {
        settings = normalizeSettings(await App().GetSettings());
        syncSettingsUI();
        renderProcessRules();
      })
      .catch(() => null);
  }
  if (typeof renderRemaining === "function") renderRemaining().catch(() => null);
}

/* ---------- 对齐轮：诊断/日志导出/备份文件/定位当前 ---------- */
function downloadText(filename, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
$("dnsQueryBtn").onclick = () => run(async () => {
  const seq = diagRunSeq;
  $("dnsQueryResult").textContent = "查询中…";
  const text = hasMethod("DNSQueryDiag")
    ? await App().DNSQueryDiag($("dnsQueryHost").value.trim()) : "当前版本不支持";
  if (seq !== diagRunSeq) return;
  $("dnsQueryResult").textContent = text;
});
function showCollapsible(resultId, toggleId) {
  const el = $(resultId), btn = $(toggleId);
  el.hidden = false;
  if (btn) { btn.hidden = false; btn.textContent = "折叠"; btn.setAttribute("aria-expanded", "true"); }
}
function wireCollapseToggle(resultId, toggleId) {
  const btn = $(toggleId);
  if (!btn) return;
  btn.onclick = () => {
    const el = $(resultId);
    el.hidden = !el.hidden;
    btn.textContent = el.hidden ? "展开" : "折叠";
    btn.setAttribute("aria-expanded", String(!el.hidden));
  };
}
wireCollapseToggle("trafficRankResult", "trafficRankToggleBtn");
wireCollapseToggle("exportConfigResult", "exportConfigToggleBtn");
$("exportConfigBtn").onclick = () => run(async () => {
  const seq = diagRunSeq;
  const el = $("exportConfigResult");
  showCollapsible("exportConfigResult", "exportConfigToggleBtn");
  const text = hasMethod("ExportRunningConfig") ? await App().ExportRunningConfig() : "当前版本不支持";
  if (seq !== diagRunSeq) return;
  el.textContent = text;
});
$("exportLog").onclick = () => run(async () => {
  const text = hasMethod("GetRunningLog") ? await App().GetRunningLog() : "";
  if (hasMethod("SaveTextToFile")) setMessage(await App().SaveTextToFile("mubox-running.log", text || ""));
  else downloadText("mubox-running.log", text || "");
});
$("exportBackupFile").onclick = () => run(async () => {
  setMessage(hasMethod("ExportBackupToFile") ? await App().ExportBackupToFile() : "当前版本不支持文件导出");
});
$("importBackupFileBtn").onclick = () => run(async () => {
  if (!await showConfirmDialog("从文件导入备份将覆盖当前节点与订阅，继续？", "", { danger: true })) return;
  if (!hasMethod("ImportBackupFromFile")) { setMessage("当前版本不支持文件导入"); return; }
  showResult(await App().ImportBackupFromFile());
  await refresh();
});
$("importNodesFileBtn").onclick = () => run(async () => {
  if (!hasMethod("ImportNodesFromFile")) { setMessage("当前版本不支持文件导入"); return; }
  showResult(await App().ImportNodesFromFile());
  await refresh();
});
$("locateCurrentBtn").onclick = () => {
  const selNode = nodes.find((n) => n.selected);
  if (!selNode) { setMessage("未找到当前节点（可能被搜索过滤）"); return; }
  selectedNodeGroup = selNode.groupName || selNode.source || t("selfBuilt");
  $("nodeSearch").value = "";
  renderNodes();
  // 右列独立滚动+虚拟列表：当前卡可能不在可视窗口 DOM 里，先按
  // 虚拟列表行高把右列滚到该行，再居中对齐。
  const pane = document.querySelector(".nodeGroupPane");
  virtualLists.forEach((st) => {
    if (st.owner !== "nodes" || !pane) return;
    const idx = st.items.findIndex((n) => n.id === selNode.id);
    if (idx < 0) return;
    const cols = st.colsOf();
    const row = Math.floor(idx / cols);
    const spacerTop = st.spacer.getBoundingClientRect().top
      - pane.getBoundingClientRect().top + pane.scrollTop;
    // pitch 已含 gap；再加一次会让靠后的当前节点定位逐行漂移。
    const cardH = Math.max(0, st.pitch - st.gap);
    pane.scrollTop = Math.max(0,
      spacerTop + row * st.pitch + cardH / 2 - pane.clientHeight / 2);
  });
  scheduleVirtualUpdate();
  requestAnimationFrame(() => {
    const cur = document.querySelector(".nodeRow.current, .nodeRow.selected");
    if (cur) cur.scrollIntoView({ behavior: "smooth", block: "center" });
  });
};

try {
  const savedLang = window.localStorage.getItem("mubox-language");
  if (savedLang === "en-US" || savedLang === "zh-CN") applyLanguage(savedLang);
} catch (e) { /* 本地存储不可用时默认中文，settings 到达后恢复 */ }
run(refresh);
let polling = false;
let lastPollSig = "";
function pollStatus() {
  // Hidden to tray: do not wake the renderer/bridge every 1s; nobody
  // sees the status and the wakeups block Chromium memory trimming.
  // visibilitychange below refreshes immediately on restore, so the
  // first frame back is never stale.
  if (polling || connecting || document.hidden || trayHidden) return;
  polling = true;
  App().GetStatus()
    .then((st) => {
      // 内存/唤醒：状态和上次一模一样（未连接/无流量变化）就不
      // 重绘整页状态 DOM，省渲染进程反复布局。流量/速度/链式
      // 前置一变签名就变，照常刷新，不影响显示和自动切换。
      const sig = JSON.stringify(st);
      if (sig === lastPollSig) return;
      lastPollSig = sig;
      renderStatus(st);
    })
    .catch(() => { /* 轮询失败静默，下轮再试 */ })
    .finally(() => { polling = false; });
}
setInterval(pollStatus, 1000); // 与后端1秒采集对齐，实时速度每秒真实刷新（隐藏托盘时 pollStatus 内跳过）
document.addEventListener("visibilitychange", () => {
  if (document.hidden) releaseVirtualDom();
  else { restoreVirtualDom(); pollStatus(); updateConnDuration(); }
});
// A second launch surfaces this window directly (single-instance),
// bypassing the backend show path: focus means visible again.
window.addEventListener("focus", () => {
  if (trayHidden) {
    trayHidden = false;
    restoreVirtualDom(); pollStatus(); updateConnDuration();
  }
});
// Started minimized/autostart-hidden: learn it before first poll.
if (hasMethod("WindowHidden")) {
  App().WindowHidden().then((h) => {
    trayHidden = !!h;
    if (trayHidden) releaseVirtualDom();
  }).catch(() => {});
}

/* 固定标准大小：不再监听 resize 保存尺寸；位置由后端 window.json 恢复 */

/* ---------- remaining projects ---------- */
async function toggleGroupCollapse(id) {
  if (!settings) return;
  const list = new Set(settings.collapsedGroups || []);
  if (list.has(id)) list.delete(id); else list.add(id);
  settings.collapsedGroups = Array.from(list);
  if (hasMethod("SetCollapsedGroups")) await App().SetCollapsedGroups(settings.collapsedGroups);
  else await saveSettings();
  renderNodes();
}
function fmtBytes(n) {
  if (n >= 1073741824) return (n / 1073741824).toFixed(2) + " GB";
  if (n >= 1048576) return (n / 1048576).toFixed(1) + " MB";
  if (n >= 1024) return (n / 1024).toFixed(1) + " KB";
  return n + " B";
}
async function renderRemaining() {
  const crsWrap = $("customRuleSetList");
  if (crsWrap && hasMethod("ListCustomRuleSets")) {
    const list = await App().ListCustomRuleSets();
    crsWrap.textContent = "";
    (list || []).forEach((r) => {
      const row = document.createElement("div"); row.className = "switchRow";
      const label = document.createElement("span"); label.className = "rowText";
      label.textContent = r.name + " · " + r.action + (r.enabled ? "" : " · 已禁用") +
        (r.updatedAt ? " · 更新 " + fmtUpdatedAt(r.updatedAt) : " · 未下载");
      const upd = document.createElement("button"); upd.type = "button"; upd.className = "smallBtn"; upd.textContent = "更新";
      upd.onclick = () => run(async () => { renderStatus(await App().UpdateCustomRuleSet(r.name)); await refresh(); renderRemaining(); });
      const tog = document.createElement("button"); tog.type = "button"; tog.className = "smallBtn";
      tog.textContent = r.enabled ? "禁用" : "启用";
      tog.onclick = () => run(async () => { renderStatus(await App().SaveCustomRuleSet(r.name, r.url, r.action, !r.enabled)); await refresh(); renderRemaining(); });
      const del = document.createElement("button"); del.type = "button"; del.className = "smallBtn"; del.textContent = "删除";
      del.onclick = () => run(async () => { renderStatus(await App().DeleteCustomRuleSet(r.name)); await refresh(); renderRemaining(); });
      row.append(label, upd, tog, del); crsWrap.appendChild(row);
    });
  }
  const comboWrap = $("comboList");
  if (comboWrap && settings) {
    comboWrap.textContent = "";
    (settings.combos || []).forEach((c) => {
      const row = document.createElement("div"); row.className = "switchRow";
      const label = document.createElement("span"); label.className = "rowText";
      label.textContent = c.name + "：" + (c.fronts && c.fronts.length ? c.fronts.join("/") + " → " : "") +
        c.exitNode + " · " + (c.mode === "global" ? "全局" : "智能") +
        (settings.activeCombo === c.name ? " · 当前" : "");
      const apply = document.createElement("button"); apply.type = "button"; apply.className = "smallBtn"; apply.textContent = "应用";
      apply.onclick = () => run(async () => { renderStatus(await App().ApplyCombo(c.name)); await refresh(); renderRemaining(); });
      const del = document.createElement("button"); del.type = "button"; del.className = "smallBtn"; del.textContent = "删除";
      del.onclick = () => run(async () => { renderStatus(await App().DeleteCombo(c.name)); await refresh(); renderRemaining(); });
      row.append(label, apply, del); comboWrap.appendChild(row);
    });
    const exitSel = $("comboExit");
    if (exitSel) {
      const prev = exitSel.value; exitSel.textContent = "";
      nodes.filter((n) => !n.disabled && !n.info).forEach((n) => {
        const o = document.createElement("option"); o.value = n.name; o.textContent = n.name; exitSel.appendChild(o);
      });
      if (prev) exitSel.value = prev;
    }
    if ($("failoverEnabled")) $("failoverEnabled").checked = !!settings.failoverEnabled;
    if ($("failoverCandidates")) $("failoverCandidates").value = (settings.failoverCandidates || []).join(",");
    if ($("healthInterval")) $("healthInterval").value = settings.healthIntervalSec || 60;
  }
}
if ($("crsAdd")) $("crsAdd").onclick = () => run(async () => {
  renderStatus(await App().SaveCustomRuleSet($("crsName").value.trim(), $("crsUrl").value.trim(), $("crsAction").value, true));
  await refresh(); renderRemaining();
});
if ($("comboSave")) $("comboSave").onclick = () => run(async () => {
  const fronts = $("comboFronts").value.split(/[,，]/).map((x) => x.trim()).filter(Boolean);
  renderStatus(await App().SaveCombo($("comboName").value.trim(), $("comboExit").value, fronts, $("comboMode").value));
  await refresh(); renderRemaining();
});
if ($("failoverSave")) $("failoverSave").onclick = () => run(async () => {
  if (!settings) return;
  settings.failoverEnabled = $("failoverEnabled").checked;
  settings.failoverCandidates = $("failoverCandidates").value.split(/[,，]/).map((x) => x.trim()).filter(Boolean);
  settings.healthIntervalSec = parseInt($("healthInterval").value, 10) || 60;
  await saveSettings(); setMessage("健康监测已保存");
});
if ($("trafficRankBtn")) $("trafficRankBtn").onclick = () => run(async () => {
  const seq = diagRunSeq;
  showCollapsible("trafficRankResult", "trafficRankToggleBtn");
  if (!hasMethod("TrafficRanking")) { $("trafficRankResult").textContent = "不支持"; return; }
  const list = await App().TrafficRanking();
  if (seq !== diagRunSeq) return;
  $("trafficRankResult").textContent = (list && list.length)
    ? list.map((r, i) => (i + 1) + ". " + r.key + "  ↓" + fmtBytes(r.download) + " ↑" + fmtBytes(r.upload)).join("\n")
    : "今日暂无流量明细（连接后产生流量再看）";
});
if ($("downloadUpdateBtn")) $("downloadUpdateBtn").onclick = () => run(async () => {
  $("downloadUpdateBtn").disabled = true;
  try {
    await startUpdateDownload((msg) => { $("checkUpdateResult").textContent = msg; });
  } finally { $("downloadUpdateBtn").disabled = false; }
});
/* ---------- 更新回滚（批次 C）：关于页退回上一版本 ----------
   备份由安装器覆盖前 / 应用内更新确认时自动写入安装目录
   rollback/（exe+launcher+wintun+哈希清单）；这里只读
   GetRollbackInfo 展示，按钮仅在备份校验通过且版本不同于
   当前时出现。StartRollback 后端先验哈希、启动退回 helper，
   成功才断开退出，失败代理不断开。 */
function renderRollbackInfo(info) {
  lastRollbackInfo = info;
  const infoEl = $("rollbackInfo");
  const btn = $("rollbackBtn");
  if (!infoEl || !btn) return;
  const version = info && info.version ? String(info.version) : "";
  if (!info || !info.available) {
    infoEl.textContent = t("rollbackNone");
    btn.hidden = true;
    return;
  }
  if (!info.verified) {
    infoEl.textContent = t("rollbackInvalid");
    btn.hidden = true;
    return;
  }
  if (info.sameVersion) {
    infoEl.textContent = t("rollbackSame", { version: version });
    btn.hidden = true;
    return;
  }
  const when = info.createdAt ? String(info.createdAt).replace("T", " ").slice(0, 16) : "";
  infoEl.textContent = t("rollbackAvailable", { version: version, time: when });
  btn.textContent = t("rollbackBtn", { version: version });
  btn.hidden = false;
  btn.disabled = false;
}
async function loadRollbackInfo() {
  if (!hasMethod("GetRollbackInfo")) {
    renderRollbackInfo(null);
    return;
  }
  renderRollbackInfo(await App().GetRollbackInfo());
}
if ($("rollbackBtn")) $("rollbackBtn").onclick = () => run(async () => {
  const info = lastRollbackInfo;
  if (!info || !info.verified || info.sameVersion) return;
  if (!hasMethod("StartRollback")) { setMessage(t("rollbackUnsupported")); return; }
  const go = await showConfirmDialog(t("rollbackConfirmTitle"),
    t("rollbackConfirmText", { version: String(info.version || "") }),
    { confirmLabel: t("rollbackConfirmBtn"), danger: true });
  if (!go) return;
  $("rollbackBtn").disabled = true;
  const res = await App().StartRollback();
  if (res && res.message) $("rollbackInfo").textContent = String(res.message);
  if (!res || !res.started) {
    $("rollbackBtn").disabled = false;
    loadRollbackInfo().catch(() => null);
  }
});
