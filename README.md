# MuBox-Win

MuBox 的 Windows 桌面版：Go + Wails v2，原生亚克力（玻璃）半透明窗口，
内嵌 sing-box v1.15.0-beta.4 精简内核（六协议 VLESS/Trojan/Hysteria2/
AnyTLS/SOCKS/HTTP；Win 版不做 XHTTP，XHTTP 链接明确报错拒绝）。
桌面程序名为 **MuBox.exe**，许可证 **GPL-3.0**（见 LICENSE）。

## 功能（预览分支 feature/phase1-preview，第一+二阶段合并预览）

- 节点/订阅导入（六协议含 Reality/Vision）、信息节点过滤、按订阅分组、
  一键测速（经节点真实延迟）/延迟排序/选最快、订阅分组管理（更新/禁用/编辑/删除、流量到期显示）、节点详情打码
- 全局代理 / 智能分流（按进程直连走本地 IP、指定出口、坏节点明确报错）、
  链式代理多前置 urltest、主界面链式小字行
- 规则集 cn/private 直连、geolocation-!cn 代理、广告拦截（智能分流生效，
  远程下载、24 小时自动更新）
- DNS：Cloudflare DoH 走代理、Ali DoH 直连、TUN hijack 防泄漏、
  fake DNS 永久关、屏蔽 QUIC 开关（默认开）
- 托盘切换节点/模式、今日代理流量（午夜清零）、仅节点/订阅备份恢复、
  运行日志默认关、本地 mixed 入站 127.0.0.1:2080
- 打开不弹框、无盾牌；点连接建 TUN 时才要一次管理员确认（纯代理/系统代理不需要）

## 结构

- `main.go` / `app.go` — Wails 入口与 Go 绑定
- `internal/node` 节点解析/打码；`internal/configgen` 配置生成；
  `internal/settings` 设置与引用解析（断引用明确报错）；
  `internal/backup` 仅节点备份；`internal/traffic` 今日流量；
  `internal/frontcache` 前置 IP 缓存/DNS 竞速/唤醒预热；
  `internal/tray` Windows 托盘；`internal/processlist` 进程列表；
  `internal/core` 内核启停（`mubox_core` 标签外明确报错不假连接）
- `slim/kernel-slim.patch` — 全量 sing-box 内核 + VLESS encryption 客户端补丁（文件名保留兼容 CI；Win 版无 XHTTP overlay）
- `frontend/dist/` — 静态前端（玻璃拟态，无构建步骤）
- `.github/workflows/windows-build.yml` — Windows 构建

## 构建

推送到 `main` / `feature/phase1-preview` 或手动触发 `windows-build`
工作流后，在 Actions 产物中下载 `MuBox.exe`。

- 界面按安卓 MuBox 排版：侧边栏对应抽屉（仪表盘/节点列表（分组管理在分组胶囊菜单）/网络/工具/设置组/关于应用），主界面猫按钮居中、链式小字行在猫下方；点窗口 X 最小化到托盘不断连，托盘退出才真退出
- CI 产出 NSIS 安装程序 MuBox-Slim-Setup.exe（主包，装到 Program Files\MuBox，桌面/开始菜单快捷方式+卸载入口，管理员权限）与便携 MuBox.exe（附带）

## 代码签名（自签名）

预览版使用自签名代码签名证书（CN=MuBox，10 年期）签名 MuBox.exe 与
安装包，每个版本同一签名、发布者显示 MuBox。CI 从仓库 Secrets
`MUBOX_SIGN_PFX_BASE64` / `MUBOX_SIGN_PASSWORD` 读取证书签名并带时间戳；
未配置 Secrets 时产物为未签名，CI 日志会明确警告。自签名不受 Windows
信任链认可，安装时 SmartScreen 仍会提示未知发布者，点「仍要运行」即可。
证书 PFX 与密码由维护者本人保存，不进仓库。workflow 签名步骤见
`workflow-signing-patch.md`。

## 版本与包名元数据

单一版本来源：`wails.json` 的 `info.productVersion`（当前预览版
0.2.2）。CI 构建时把该版本注入程序（`-ldflags -X
mubox-win/internal/appinfo.Version=<version>`），Wails 把
`wails.json info`（产品名 MuBox、公司 MuBox、描述、版权
GPL-3.0、版本）写进 MuBox.exe 的 Windows 文件属性，NSIS 安装器
（MuBox-Slim-Setup.exe，名称/标题/BrandingText/VI 版本键/卸载注册表
DisplayName+DisplayVersion+Publisher）同样从该版本生成；关于页
版本由后端 `GetAppInfo` 运行时返回，不写死。`internal/appinfo`
单测锁定 wails.json / installer.nsi / manifest / 关于页一致，
改版本漏改一处 CI 直接失败。
