# MuBox-Win

MuBox 的 Windows 桌面版：Go + Wails v2，原生亚克力（玻璃）半透明窗口，
内嵌 sing-box v1.15.0-beta.4 精简内核（六协议 VLESS/Trojan/Hysteria2/
AnyTLS/SOCKS/HTTP + XHTTP overlay）。桌面程序名为 **MuBox.exe**，
许可证 **GPL-3.0**（见 LICENSE）。

## 第一阶段（预览分支 feature/phase1-preview）

- 节点链接导入（六协议 + XHTTP，含 Reality/Vision/downloadSettings）、
  订阅拉取（base64 正文）、信息节点过滤（占位服务器地址）
- 全局 TUN 连接（需管理员权限）+ 本地 mixed 入站 127.0.0.1:2080
- DNS：Cloudflare DoH 走代理、Ali DoH 直连、bootstrap 解析节点域名、
  fake DNS 永久关、DNS hijack 防泄漏
- 最小连接页：导入、选节点、连接/断开、状态、出口 IP 查询
- 未做：智能按进程分流、链式多前置、规则集、托盘、流量统计、备份恢复
  （见 MIGRATION.md）

## 结构

- `main.go` / `app.go` — Wails 入口与 Go 绑定
- `internal/node` — 节点链接解析与 outbound 生成（纯标准库，有单元测试）
- `internal/configgen` — sing-box 配置生成（纯标准库，有单元测试）
- `internal/core` — 内核启停；真实 sing-box 引擎只在 `mubox_core`
  构建标签下编译，无标签时连接会明确报错，不假报成功
- `slim/` — XHTTP kernel overlay + 六协议 slim patch（与安卓版同一份）
- `frontend/dist/` — 静态前端（玻璃拟态，无构建步骤）
- `.github/workflows/windows-build.yml` — Windows 构建：检出
  sing-box v1.15.0-beta.4、装 overlay、打 slim patch、跑测试、
  带内核标签构建 `MuBox.exe`

## 构建

推送到 `main` / `feature/phase1-preview` 或手动触发 `windows-build`
工作流后，在 Actions 产物中下载 `MuBox.exe`。本地完整构建需要
Go 1.26.11 与按 CI 步骤准备好的 sing-box 目录。
