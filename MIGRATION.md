# Migration checklist (all MuBox-Slim projects)

Items marked [~] are wired in code and unit-tested where noted, but
NOT yet verified on a real Windows machine. CI green is not device
verification. Phase 1+2 ship as one combined preview.

- [~] Six protocols (Reality/Vision) parsing and outbound generation;
      slim patch in CI. XHTTP: NOT done on Windows (Liu 2026-12-22) —
      XHTTP/SplitHTTP links are rejected with an explicit error; the
      Android app keeps XHTTP, this only affects MuBox-Win
- [~] Chain proxy: exit detour through multi-front urltest (5m,
      tolerance 50); broken/renamed front reference errors explicitly,
      never silent direct; chain line under the connect button, only
      while chaining, no latency, follows current front via clash_api
- [~] Global TUN (auto_route + strict_route) / Smart per-process:
      direct processes = local IP, others proxy, per-process specified
      exit (broken node = explicit error); process/rule-set rules are
      smart-only, global excludes them; mode switch restarts the core
      (UI says reconnect needed, tray switch reconnects immediately);
      no manual per-app mode switch (auto decision, as Android)
- [~] Subscription + clipboard import, info-node filter (placeholder
      server), nodes grouped by subscription source, TCP latency,
      masked node details (UUID/password never shown in full)
- [~] DNS Cloudflare DoH via proxy / Ali DoH direct / bootstrap,
      fake DNS off, TUN hijack 53, DoT 853 reject, cn names resolve
      direct in smart mode, QUIC block toggle (default on)
- [~] Rule sets cn/private direct, geolocation-!cn proxy, ads reject;
      remote .srs (SagerNet), update_interval 24h, smart-only
- [~] Nodes-only backup/restore (settings/rules/theme excluded by
      format and by test); glass theme only, follow-system light/dark,
      250ms transitions, static frosted (power saving)
- [~] Tray node/mode switching (Win32 Shell_NotifyIcon, menu rebuilt
      on open, switch reconnects so exit truly changes); local mixed
      proxy 2080; traffic today only (clash_api counters, midnight
      clear, baseline not counted); running log default off
- [~] Background fake-death counterparts: front/exit domain
      pre-resolution race (system + direct DoH, 2.5s cap), IP cache
      TTL 1800s with <=24h stale fallback, debounced wake warmup
      (60s, max 8, no polling, cache-only for next connect), urltest
      true front switching. Android's live detour re-switch has no
      exact Windows equivalent; urltest interrupt_exist_connections
      is off so existing connections are not cut on front switch.
- [~] Preview-feedback round: UI rebuilt to Android MuBox layout
      (drawer->sidebar, home cat button, chain line below cat),
      one-tap through-proxy delay test + latency sort + fastest pick,
      subscription group management (update/disable/edit/delete,
      traffic/expiry from subscription-userinfo), NSIS installer
      MuBox-Setup.exe (main package) + portable MuBox.exe, close-to-tray
      (X hides to tray, connection stays; tray quit exits and restores)
- [~] Wiring round (Liu: connect all Win-useful unwired items):
      app language zh/en, ICMP echo routing (network=icmp direct),
      GitHub mirror for rule-set downloads (origin/jsdelivr/custom),
      subscription update timeout, backup DNS health switch (invalid
      address errors; both probes failing warns and keeps primary via
      proxy, never blocks), DNS strategy, exclude system processes
      (direct, both modes), route test, DNS leak auto-detection
      (system resolver TXT + DoH checks), clear traffic/delays/log
      (delays persisted, clear survives restart), check update +
      auto-check on startup, editable delay-test URL. Deleted as
      useless/duplicate on Windows: admin-permission info row,
      connection-info page, traffic page (clear moved to home card),
      diagnostics Ping (one-tap delay test covers it).

## 对齐安卓功能轮（2026-12-23）
已补：节点编辑全字段（服务器配置式）+订阅只读详情、订阅自动更新、自定义规则、拦截进程、sing-box JSON/Clash YAML 导入、文件导入节点/备份、备份导出文件、手动创建六协议、接管模式（TUN/纯代理/系统代理）、开机自启、启动最小化、单实例、DNS 查询超时、DNS 查询诊断、运行配置查看（打码）、日志导出、定位当前节点、语言跟随系统、默认值对齐（测速并发5/订阅超时30s）。
仍缺（后续轮）：规则集中心/自定义规则集、二维码图片解码、自定义组合配置、出口自动故障切换、节点高级字段（证书/ECH/Multiplex 等）、流量明细分布。连接信息页/流量页/Ping 为此前刘确认删除的重复项，未恢复。
