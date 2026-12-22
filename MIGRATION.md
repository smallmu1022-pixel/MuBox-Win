# Migration checklist (all MuBox-Slim projects)

Phase 1 (feature/phase1-preview): items marked [~] are wired in code and
unit-tested where noted, but NOT yet verified on a real Windows machine.
CI green is not device verification.

- [~] Six protocols + XHTTP (Reality/Vision/download-split) parsing and
      outbound generation; kernel overlay + slim patch in CI
- [ ] Chain front multi-select urltest
- [~] Global TUN config (auto_route + strict_route, verify exit IP on
      device) / Smart per-process direct + specified exit: not yet
- [~] Subscription + clipboard import, info-node filter (placeholder
      server); latency grouped by subscription: not yet (TCP latency only)
- [~] DNS Cloudflare DoH via proxy / Ali DoH direct, fake DNS off;
      QUIC block toggle: not yet
- [ ] Rule sets, domain routing, nodes-only backup/restore, masked node details
- [~] Glass theme only (acrylic window, static frosted); follow-system
      light/dark and 250ms transitions: partial
- [ ] Tray node/mode switching; [~] local mixed proxy 2080;
      traffic today, running log off default: not yet
- [ ] Background fake-death fixes: front IP cache, DNS race, wake
      warmup, true detour switch
