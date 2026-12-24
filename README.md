# MuBox-Win

[![最新版本](https://img.shields.io/github/v/release/smallmu1022-pixel/MuBox-Win?label=%E6%9C%80%E6%96%B0%E7%89%88%E6%9C%AC)](https://github.com/smallmu1022-pixel/MuBox-Win/releases/latest)
[![许可证 GPL-3.0](https://img.shields.io/github/license/smallmu1022-pixel/MuBox-Win?label=%E8%AE%B8%E5%8F%AF%E8%AF%81)](LICENSE)
[![下载量](https://img.shields.io/github/downloads/smallmu1022-pixel/MuBox-Win/total?label=%E4%B8%8B%E8%BD%BD%E9%87%8F)](https://github.com/smallmu1022-pixel/MuBox-Win/releases)
![平台 Windows](https://img.shields.io/badge/%E5%B9%B3%E5%8F%B0-Windows%2010%2F11%2064%E4%BD%8D-blue)

MuBox 的 Windows 桌面版，界面与操作对齐安卓版 MuBox。内嵌
sing-box v1.15.0-beta.4 内核，固定 800×600 窗口，关闭窗口最小化到
托盘不断连。程序名为 **MuBox**，许可证 **GPL-3.0**（见 LICENSE）。

## 功能

- **六种协议**：VLESS（含 Reality / Vision 与加密）、Trojan、
  Hysteria2、AnyTLS、SOCKS、HTTP。Windows 版不含 XHTTP。
- **链式代理**：出口节点可多选前置节点，前置自动测速选优、故障时
  自动切换，出口保持不变；主界面底部显示当前链式路径。
- **智能分流 / 全局代理**：智能分流下国内流量直连、国外流量走代理，
  规则集 cn / private 直连、geolocation-!cn 代理、广告拦截，
  远程下载并每 24 小时自动更新；全局代理下全部流量走代理。
- **三种接管模式**：TUN（全局接管，需管理员权限）、系统代理、
  纯代理（仅本地端口）。
- **订阅与节点**：订阅链接、分享链接、Clash YAML、sing-box JSON
  与文件导入；按订阅分组，分组可拖动排序、折叠；导入时可选目标
  分组；一键测速、延迟排序、选最快；节点详情中凭据打码。
- **国内进程自动直连**：自动识别已安装的国内软件并直连，
  手动选择不会被覆盖。
- **DNS**：远程 Cloudflare DoH 经代理、直连 Ali DoH，解析策略
  自动 / 仅 IPv4 / 仅 IPv6（默认仅 IPv4）；预解析只预热缓存，
  只有开启 DNS 覆盖时才固定服务器 IP；屏蔽 QUIC 开关。
- **日常使用**：托盘切换节点与模式、今日代理流量统计（午夜清零）、
  备份与恢复（仅节点与订阅）、开机自启、运行日志默认关闭。

## 安装

从 [Releases](https://github.com/smallmu1022-pixel/MuBox-Win/releases)
下载 `MuBox-Slim-Setup.exe` 运行安装，可自由选择安装目录。
覆盖安装保留已有节点与设置。TUN 模式需要管理员权限，启动时会
请求确认。安装包为自签名，SmartScreen 提示未知发布者时点
「更多信息 → 仍要运行」即可。

系统要求：Windows 10 / 11 64 位均可安装，其他系统不兼容。

## 构建

推送到 `main` 或手动触发 `windows-build` 工作流后，在 Actions
产物中下载安装包。构建使用 Go + Wails v2，内核为 sing-box
v1.15.0-beta.4（含 VLESS encryption 客户端补丁）。

## 交流群

Telegram 群组：[t.me/MuBox_Slim](https://t.me/MuBox_Slim)

## 开源协议

本项目采用 **GPL-3.0** 公开协议开源，完整协议文本见
[LICENSE](LICENSE)。使用、分发与修改请遵守 GPL-3.0 条款。
