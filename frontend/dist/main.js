const $ = (id) => document.getElementById(id);
const App = () => window.go.main.App;
let selected = 0;

async function refresh() {
  const nodes = await App().ListNodes();
  const list = $("nodeList");
  list.innerHTML = "";
  nodes.forEach((n, i) => {
    const li = document.createElement("li");
    li.textContent = `${n.name} · ${n.protocol} · ${n.server}:${n.port}`;
    if (i === selected) li.classList.add("selected");
    li.onclick = async () => { selected = i; await App().SelectNode(i); refresh(); };
    list.appendChild(li);
  });
  const st = await App().GetStatus();
  $("status").textContent = st.connected ? `已连接：${st.nodeName}` : "未连接";
  if (!st.kernelBuiltIn) $("message").textContent = "注意：此构建未包含 sing-box 内核，连接会明确报错。";
}

function showImport(res) {
  let msg = `导入 ${res.added} 个节点，过滤信息节点 ${res.skipped} 个，共 ${res.total} 个。`;
  if (res.errors && res.errors.length) msg += " 错误：" + res.errors.join("；");
  $("message").textContent = msg;
}

$("importBtn").onclick = async () => { showImport(await App().ImportText($("importText").value)); refresh(); };
$("subBtn").onclick = async () => { showImport(await App().FetchSubscription($("subUrl").value)); refresh(); };
$("connectBtn").onclick = async () => {
  const st = await App().Connect();
  $("message").textContent = st.message;
  refresh();
};
$("disconnectBtn").onclick = async () => {
  const st = await App().Disconnect();
  $("message").textContent = st.message;
  refresh();
};
$("exitIpBtn").onclick = async () => {
  $("exitIp").textContent = "出口 IP 查询中…";
  $("exitIp").textContent = "出口 IP：" + await App().ExitIP();
};

refresh();
