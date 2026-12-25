package agent

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Thresholds (named so tests and the UI copy stay honest):
const (
	highLatencyMs   = 350  // UI delay grading: >300ms is already red
	slowProbeMs     = 2500 // chain probe slower than this = front struggling
	frontFailWarnAt = 3    // repeated front failures in log tail
	logRepeatWarnAt = 3    // same error class repeated in log tail
)

// Evaluate runs every local rule over the snapshot and returns the
// report. Pure function: same snapshot, same report. No health
// score — cards carry severity + evidence only.
func Evaluate(s Snapshot) Report {
	var advices []Advice
	add := func(a Advice) { advices = append(advices, a) }

	sel := selectedNode(s)

	// 未连接：明确报状态，不猜链路质量。
	if !s.Connected && sel != nil {
		add(Advice{ID: "not_connected", Rule: "NOT_CONNECTED", Severity: SeverityWarning,
			Title:          "当前未连接",
			Evidence:       "内核未运行，出口未建立。连接后顾问会按实际链路重新诊断。",
			Recommendation: "回主界面点大猫连接；若连接失败，顾问会按失败证据重新诊断。",
			Action:         gotoAction("dashboard", "回主界面", "回主界面手动连接，不会自动连接。")})
	}

	// --- 节点类 ---
	if sel == nil {
		add(Advice{ID: "no_selected", Rule: "NODE_UNREACHABLE", Severity: SeverityCritical,
			Title:          "尚未选择节点",
			Evidence:       "当前没有选中的出口节点，连接无从建立。",
			Recommendation: "到节点列表选择一个节点，或先测速再选最快。",
			Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页选择节点，不会改动现有配置。")})
	} else {
		// 4 选中节点禁用
		if sel.Disabled {
			act := gotoAction("nodes", "打开节点列表", "打开节点列表页启用分组或改选节点，不会自动切换。")
			if alt := fastestEnabled(s, sel.ID); alt != nil {
				act = selectAction(alt, fmt.Sprintf("切换到 %s（%d ms）？当前节点所属分组已禁用，切换后出口变为该节点%s。", alt.Name, alt.DelayMs, reconnectNote(s)))
			}
			add(Advice{ID: "selected_disabled", Rule: "NODE_DISABLED", Severity: SeverityCritical,
				Title:          "当前节点所属分组已禁用",
				Evidence:       fmt.Sprintf("已选节点「%s」在分组「%s」，该分组已禁用，连接会被拒绝（不会静默直连）。", sel.Name, sel.GroupName),
				Recommendation: "启用该分组，或改选一个可用节点。",
				Action:         act})
		}
		// 1 当前节点不可达（测速失败，或连接后内存探测失败：
		// 旧延迟为正但节点已失效时只有后者能证明）
		if ((sel.DelayKnown && sel.DelayMs < 0) || s.SelectedProbeFailed) && !sel.Disabled {
			act := selectedTestAction(s, "立即测速")
			if alt := fastestEnabled(s, sel.ID); alt != nil {
				act = selectAction(alt, fmt.Sprintf("切换到 %s（%d ms）？当前节点测速失败，切换后出口变为该节点%s。", alt.Name, alt.DelayMs, reconnectNote(s)))
			}
			ev := fmt.Sprintf("已选节点「%s」最近一次测速为超时/失败。注意：TCP 测速失败不等于协议一定不可用，但继续用它连接大概率失败。", sel.Name)
			if s.SelectedProbeFailed && !(sel.DelayKnown && sel.DelayMs < 0) {
				ev = fmt.Sprintf("已选节点「%s」连接后整链/节点探测失败（内存证据，不依赖日志开关）；它存的延迟可能是旧值，节点可能已失效。", sel.Name)
			}
			add(Advice{ID: "selected_unreachable", Rule: "NODE_UNREACHABLE", Severity: SeverityCritical,
				Title:          "当前节点不可达",
				Evidence:       ev,
				Recommendation: "重新测速确认，或切换到已测通的备选节点。",
				Action:         act})
		}
		// 2 延迟过高 + 同组备选
		if sel.DelayMs >= highLatencyMs {
			alt := bestAlternative(s, sel)
			ev := fmt.Sprintf("已选节点「%s」延迟 %d ms（超过 %d ms 已属红色区间）。", sel.Name, sel.DelayMs, highLatencyMs)
			rec := "同组暂无明显更快的已测节点，建议先测速再决定。"
			act := selectedTestAction(s, "立即测速")
			if alt != nil {
				ev += fmt.Sprintf("同组「%s」延迟 %d ms，快 %d ms。", alt.Name, alt.DelayMs, sel.DelayMs-alt.DelayMs)
				rec = fmt.Sprintf("可切换到同组更快的「%s」。这是推荐，尚未切换。", alt.Name)
				act = selectAction(alt, fmt.Sprintf("切换到 %s（%d ms）？当前 %s 为 %d ms，切换后出口变为该节点%s。", alt.Name, alt.DelayMs, sel.Name, sel.DelayMs, reconnectNote(s)))
			}
			add(Advice{ID: "selected_high_latency", Rule: "NODE_HIGH_LATENCY", Severity: SeverityWarning,
				Title:    "当前节点延迟偏高",
				Evidence: ev, Recommendation: rec, Action: act})
		}
		// 3 延迟缺失：黄色需注意并计入角标（刘 2026-12-25）。
		// 有 DelayAt 按时间说；无时间戳只说旧记录无时间戳，
		// 不编造过期。计数排除当前节点，「另有 N」才准确。
		if !sel.DelayKnown || sel.DelayMs == 0 {
			untested := 0
			for _, n := range s.Nodes {
				if n.ID != sel.ID && !n.Disabled && (!n.DelayKnown || n.DelayMs == 0) {
					untested++
				}
			}
			ev := fmt.Sprintf("已选节点「%s」没有可用测速记录（全表另有 %d 个启用节点未测）。", sel.Name, untested)
			if sel.DelayAt > 0 {
				ev += fmt.Sprintf("上次测速时间为 %s，但当前无有效延迟值。", time.Unix(sel.DelayAt, 0).Format("2006-01-02 15:04"))
			} else {
				ev += "旧记录无测速时间戳，无法判断新旧，这里只报缺失、不猜过期。"
			}
			if s.Connected && s.ChainProbeKnown && !s.ChainProbeFailed {
				if s.ChainProbeMs > 0 {
					ev += fmt.Sprintf("最近一次整链探测正常（%d ms），链路本身是通的，仅缺单节点延迟。", s.ChainProbeMs)
				} else {
					ev += "最近一次整链探测正常，链路本身是通的，仅缺单节点延迟。"
				}
			}
			add(Advice{ID: "delay_unknown", Rule: "DELAY_STALE", Severity: SeverityWarning,
				Title:          "当前节点延迟未知",
				Evidence:       ev,
				Recommendation: "测速一次后再选节点，推荐才有依据。",
				Action:         selectedTestAction(s, "立即测速")})
		}
	}

	// 5 故障切换候选
	if s.FailoverEnabled {
		effective, untested, detail := effectiveFailover(s, sel)
		if effective == 0 && untested > 0 {
			// Candidates exist but none has a measured delay:
			// availability is unconfirmed, not proven usable.
			add(Advice{ID: "failover_candidates_untested", Rule: "NODE_NO_CANDIDATE", Severity: SeverityWarning,
				Title:          "故障切换候选未测速，可用性未确认",
				Evidence:       detail,
				Recommendation: "先对候选所在分组测速；测通的候选才算可用兜底，未测速不等于可用。",
				Action:         testAction(s, "立即测速")})
		} else if effective == 0 {
			add(Advice{ID: "failover_no_candidate", Rule: "NODE_NO_CANDIDATE", Severity: SeverityWarning,
				Title:          "故障切换没有可用候选",
				Evidence:       detail,
				Recommendation: "补充故障切换候选，或确保当前分组内有其他启用且测通的节点；否则当前节点故障时无处可切。",
				Action:         gotoAction("route", "打开路由设置", "打开路由设置页检查故障切换候选，不会自动修改。")})
		}
	}

	// --- 链式代理类 ---
	resolvedFronts := 0
	missingRefs := []string{}
	frontCountries := map[string]int{}
	for _, f := range s.Fronts {
		if !f.Resolved {
			missingRefs = append(missingRefs, f.Ref)
			continue
		}
		resolvedFronts++
		if f.Country != "" {
			frontCountries[f.Country]++
		}
	}
	// 7 前置引用失效 (selected exit + every other exit/combo;
	// Beta3: a ref invalidated on a non-selected exit must still
	// surface here, deduped against the selected-exit list)
	missingAll := []string{}
	missingList := []MissingFrontRef{}
	seenMissing := map[string]bool{}
	for _, m := range s.MissingFrontRefs {
		label := m.Ref
		if m.Exit != "" {
			label = m.Exit + " → " + m.Ref
		}
		if m.Combo != "" {
			label += "（组合「" + m.Combo + "」）"
		}
		if seenMissing[label] {
			continue
		}
		seenMissing[label] = true
		missingAll = append(missingAll, label)
		missingList = append(missingList, m)
	}
	if len(missingAll) == 0 {
		// Older snapshots without the all-exit scan: fall back to
		// the selected exit's unresolved refs.
		missingAll = missingRefs
		for _, ref := range missingRefs {
			missingList = append(missingList, MissingFrontRef{Ref: ref})
		}
	}
	if len(missingAll) > 0 {
		// Beta7: the button opens the first affected exit's
		// chain-front tab directly, where missing refs render as
		// red placeholder rows with per-row / clear-all removal.
		// The generic node list has no row for a deleted node, so
		// the old jump left the user hunting by fingerprint.
		exitName := ""
		for _, m := range missingList {
			if m.Exit != "" {
				exitName = m.Exit
				break
			}
		}
		label := "打开失效前置"
		confirm := "打开对应出口的链式前置页，失效引用会红色标记，可逐条或一键清除；不会自动改动正常勾选。"
		if exitName != "" {
			label = "打开「" + exitName + "」链式前置"
			confirm = "打开出口「" + exitName + "」的链式前置页，失效引用会红色标记，可逐条或一键清除；其他出口的失效引用在页内可切换处理。不会自动改动正常勾选。"
		}
		action := gotoAction("nodes", label, confirm)
		action.ExitName = exitName
		action.MissingRefs = missingList
		add(Advice{ID: "chain_missing_ref", Rule: "CHAIN_MISSING_REF", Severity: SeverityCritical,
			Title:          "链式前置引用失效",
			Evidence:       fmt.Sprintf("已勾选前置中有 %d 个引用找不到对应节点（订阅更新改名/删除后常见），连接时会明确报错、不会静默直连、也不会被自动删除。失效引用（出口 → 引用）：%s。", len(missingAll), strings.Join(missingAll, "、")),
			Recommendation: "点下面按钮直达对应出口的链式前置页，失效引用红色标记，可逐条清除或一键清除全部；正常勾选不受影响。",
			Action:         action})
	}
	// 前置被禁用：勾选前置所在分组禁用时连接会被拒/跳过，
	// 此前规则从不检查 FrontInfo.Disabled，顾问静默。
	{
		var disabledFronts []string
		for _, f := range s.Fronts {
			if f.Resolved && f.Disabled {
				disabledFronts = append(disabledFronts, f.Name)
			}
		}
		if len(disabledFronts) > 0 {
			sev := SeverityWarning
			ev := fmt.Sprintf("已勾选前置中有 %d 个所在分组已禁用：%s。这些前置不可用，链式实际只剩其余前置。", len(disabledFronts), strings.Join(disabledFronts, "、"))
			if len(disabledFronts) == resolvedFronts {
				sev = SeverityCritical
				ev = fmt.Sprintf("已勾选的 %d 个前置所在分组全部已禁用：%s。链式代理无可用前置，连接会被拒绝（不会静默直连）。", len(disabledFronts), strings.Join(disabledFronts, "、"))
			}
			add(Advice{ID: "chain_front_disabled", Rule: "CHAIN_FRONT_DISABLED", Severity: sev,
				Title:          "勾选前置所在分组已禁用",
				Evidence:       ev,
				Recommendation: "启用对应机场分组，或在链式前置页改勾其他可用前置。自建分组不可禁用，禁用只针对订阅分组。",
				Action:         gotoAction("nodes", "打开节点列表", "打开节点列表页启用分组或改勾前置，不会自动修改勾选。")})
		}
	}
	// 8 前置全同地区 + 异地推荐
	if resolvedFronts >= 2 && len(frontCountries) == 1 {
		var country string
		for c := range frontCountries {
			country = c
		}
		rec := recommendDiverseFronts(s, sel)
		ev := fmt.Sprintf("已勾选 %d 个前置，全部位于 %s；该地区线路集体故障时没有异地备份。", resolvedFronts, countryName(country))
		advice := Advice{ID: "chain_same_region", Rule: "CHAIN_SAME_REGION", Severity: SeverityWarning,
			Title: "勾选前置全在同一地区", Evidence: ev}
		if len(rec) >= 2 {
			names := nodeNames(rec)
			advice.Recommendation = fmt.Sprintf("推荐组合（尚未采纳）：%s。采纳后已勾选前置将被替换为这 %d 个，出口保持不变%s。", strings.Join(names, " + "), len(rec), reconnectNote(s))
			advice.Action = &Action{Kind: ActionApplyFronts, Label: "采纳推荐组合",
				TargetIDs: nodeIDs(rec), TargetNames: names,
				ConfirmText: fmt.Sprintf("把已勾选前置替换为推荐组合：%s？出口节点不变%s。原勾选会被覆盖。", strings.Join(names, "、"), reconnectNote(s))}
		} else {
			advice.Recommendation = "暂无已测速的异地节点可推荐，先对合并机场测速再回来采纳。"
			advice.Action = testAction(s, "立即测速")
		}
		add(advice)
	}
	// 6 链路断层定位 / 9 前置探测变慢
	if len(s.Fronts) > 0 && s.ChainProbeKnown && s.ChainProbeFailed {
		layer, ev := chainLayer(s)
		if s.DNSPinFallback == "failed" {
			ev += "已自动回退域名拨号仍失败：钉 IP 与域名两种方式均不通，故障不在预解析 IP。"
		}
		add(Advice{ID: "chain_broken", Rule: "CHAIN_BROKEN_FRONT", Severity: SeverityCritical,
			Title:           "链式代理探测失败",
			Evidence:        ev,
			Recommendation:  layer,
			Action:          testAction(s, "测速找可用前置"),
			SecondaryAction: chainTestActionIfEligible(s)})
	} else if len(s.Fronts) > 0 && ((s.ChainProbeKnown && s.ChainProbeMs >= slowProbeMs) || s.FrontFailCount >= frontFailWarnAt) {
		ev := ""
		if s.ChainProbeKnown && s.ChainProbeMs >= slowProbeMs {
			ev += fmt.Sprintf("最近一次链式探测 %d ms（超过 %d ms 算明显变慢）。", s.ChainProbeMs, slowProbeMs)
		}
		if s.FrontFailCount >= frontFailWarnAt {
			ev += fmt.Sprintf("日志尾部有 %d 次前置失败记录。", s.FrontFailCount)
		}
		if s.CurrentFront != "" {
			ev += fmt.Sprintf("当前前置：%s。", s.CurrentFront)
		}
		add(Advice{ID: "chain_front_slow", Rule: "CHAIN_FRONT_SLOW", Severity: SeverityWarning,
			Title:           "当前前置探测明显变慢",
			Evidence:        ev,
			Recommendation:  "对合并机场重新测速，优先选异地低延迟前置，再决定是否换勾选；出口本身未见异常证据时不要先动出口。也可以先测整链确认当前端到端状态。",
			Action:          testAction(s, "立即测速"),
			SecondaryAction: chainTestActionIfEligible(s)})
	}

	// 钉 IP 回退结果：recovered 是 info（已自愈，不计角标），
	// failed 是 warning（钉 IP 与域名均失败）。
	if s.DNSPinFallback == "recovered" {
		add(Advice{ID: "dns_pin_fallback_recovered", Rule: "DNS_PIN_FALLBACK", Severity: SeverityInfo,
			Title:          "已自动回退域名拨号",
			Evidence:       "本次连接钉入的预解析 IP 探测失败（可能被墙或已失效），已自动改用域名拨号重连并探测成功；相关预解析缓存已失效，下次连接重新解析。节点与前置选择未改动。",
			Recommendation: "无需处理。DNS 覆写可保持开启；若频繁回退，说明预解析 IP 经常不可用，可考虑关闭覆写。",
			Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页查看覆写与预解析设置，不会自动修改。")})
	} else if s.DNSPinFallback == "failed" {
		add(Advice{ID: "dns_pin_fallback_failed", Rule: "DNS_PIN_FALLBACK", Severity: SeverityWarning,
			Title:          "钉 IP 与域名拨号均失败",
			Evidence:       "本次连接先钉预解析 IP 探测失败，已自动回退域名拨号重连，探测仍失败。故障不在预解析 IP 本身，更像节点/前置/出口或本地网络问题。",
			Recommendation: "先测速换可用前置或直连出口验证；不要反复开关 DNS 覆写，两种拨号方式都已试过。",
			Action:         testAction(s, "立即测速")})
	}
	// --- DNS 与分流类 ---
	// 10 远程 DNS 探测失败 / 备用接管
	if s.DNSProbeKnown && s.DNSProbeSwitched {
		add(Advice{ID: "dns_backup_active", Rule: "DNS_REMOTE_PROBE_FAILED", Severity: SeverityWarning,
			Title:          "远程 DNS 探测失败，备用 DNS 已接管",
			Evidence:       "连接时远程 DNS 探测未通过，已自动切换到备用 DNS 解析。浏览不受影响，但说明远程 DNS 链路当前不通。",
			Recommendation: "检查远程 DNS 设置与代理连通性；恢复后重连会重新探测。",
			Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页查看，不会自动修改。")})
	} else if dnsBackupCheckFailed(s.LogLines) {
		// "backup dns check failed" is the invalid-backup-address
		// error that blocks connecting — a real failure, warning.
		add(Advice{ID: "dns_remote_failed", Rule: "DNS_REMOTE_PROBE_FAILED", Severity: SeverityWarning,
			Title:          "备用 DNS 检查失败，连接被拦截",
			Evidence:       "日志显示备用 DNS 检查失败（多为备用地址不合法），连接在 DNS 校验一步被拦下，未能建立。",
			Recommendation: "到 DNS 设置修正备用 DNS 地址（须为 https DoH 地址），或关闭备用 DNS 后重连。",
			Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页查看，不会自动修改。")})
	} else if dnsDirectLimited(s.LogLines) {
		// "DNS 直连探测未通" means both direct probes failed but
		// the primary DoH is kept through the proxy and works
		// (Liu log 2026-12-24: 解析正常). Normal state, info only,
		// never counts toward the badge.
		add(Advice{ID: "dns_direct_limited", Rule: "DNS_DIRECT_LIMITED", Severity: SeverityInfo,
			Title:          "直连 DNS 受限，主 DNS 经代理正常",
			Evidence:       "连接时主/备 DNS 直连探测未通（直连环境受限），已用主 DNS 经代理连接，解析正常，不影响使用。",
			Recommendation: "无需处理。这不是远程 DNS 故障，也不需要改 DNS 设置。",
			Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页查看，不会自动修改。")})
	} else if s.DNSProbeKnown && !s.DNSProbeSwitched {
		add(Advice{ID: "dns_ok", Rule: "DNS_OK", Severity: SeverityInfo,
			Title:          "DNS 状态正常",
			Evidence:       "最近一次连接时远程 DNS 探测通过，未触发备用切换。",
			Recommendation: "无需处理。需要时可手动刷新规则集，更新后重连生效。",
			Action: &Action{Kind: ActionRefreshRuleSets, Label: "刷新规则集",
				ConfirmText: "立即下载更新全部已启用规则集？失败的规则集保留旧文件，更新后重连生效。"}})
	}
	// 11 解析策略与网络不匹配（证据确凿才报）
	if s.IPFamilyKnown {
		if s.DNSStrategy == "ipv6_only" && !s.HasIPv6 {
			add(Advice{ID: "dns_strategy_mismatch", Rule: "DNS_STRATEGY_MISMATCH", Severity: SeverityWarning,
				Title:          "DNS 解析策略与网络不匹配",
				Evidence:       "解析策略设为「仅 IPv6」，但本机物理网卡没有全局 IPv6 地址（MuBox TUN 与私有 ULA 地址不算）。经代理的远程解析未必全挂，但直连解析与直连流量会受影响。",
				Recommendation: "把解析策略改回「仅 IPv4」或「自动」，重连后生效。",
				Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页修改解析策略，不会自动修改。")})
		} else if s.DNSStrategy == "ipv4_only" && !s.HasIPv4 {
			add(Advice{ID: "dns_strategy_mismatch", Rule: "DNS_STRATEGY_MISMATCH", Severity: SeverityWarning,
				Title:          "DNS 解析策略与网络不匹配",
				Evidence:       "解析策略设为「仅 IPv4」，但本机物理网卡没有可用的 IPv4 地址（MuBox TUN 地址不算）。经代理的远程解析未必全挂，但直连解析与直连流量会受影响。",
				Recommendation: "把解析策略改回「自动」或「仅 IPv6」，重连后生效。",
				Action:         gotoAction("dns", "打开 DNS 设置", "打开 DNS 设置页修改解析策略，不会自动修改。")})
		}
	}
	// 12 进程分流解释入口（不枚举进程进快照）
	{
		ev := fmt.Sprintf("当前已配置：直连进程 %d 个、指定出口 %d 个、拦截进程 %d 个。", s.DirectProcessCount, s.ProcessExitCount, s.BlockProcessCount)
		if s.Mode == "global" {
			ev += "现在是全局代理模式，这些进程规则不生效（见设置矛盾卡片）。"
		} else {
			ev += "智能分流下按这些规则判定；想查某个域名/进程实际走哪条路，用网络诊断的路由测试。"
		}
		add(Advice{ID: "process_route_entry", Rule: "ROUTE_PROCESS_DIRECT", Severity: SeverityInfo,
			Title:          "进程分流判定入口",
			Evidence:       ev,
			Recommendation: "到分应用代理页查看/调整规则，或到网络诊断做路由测试验证单个目标。",
			Action:         gotoAction("perapp", "打开分应用代理", "打开分应用代理页查看进程规则，不会自动修改。")})
	}

	// 订阅维护入口（手动采纳，不自动刷新）
	add(Advice{ID: "subscription_maintenance", Rule: "SUB_MAINTENANCE", Severity: SeverityInfo,
		Title: "订阅维护", Evidence: "顾问不会自动刷新订阅；节点改名、失效引用或机场换线路时，手动刷新可拉取最新节点表，链式勾选按指纹保留、失效引用会明确报错。",
		Recommendation: "需要时点「刷新订阅」，完成后顾问会重新诊断。",
		Action: &Action{Kind: ActionRefreshSubs, Label: "刷新订阅",
			ConfirmText: "立即刷新全部订阅？自建节点与链式勾选保留，失效引用不会被静默删除。"}})

	// --- 配置类 ---
	// 13 设置矛盾
	if s.Mode == "global" && (s.DirectProcessCount > 0 || s.ProcessExitCount > 0 || s.BlockProcessCount > 0) {
		add(Advice{ID: "settings_global_process_rules", Rule: "SETTINGS_CONFLICT", Severity: SeverityWarning,
			Title:          "全局模式下进程规则不生效",
			Evidence:       fmt.Sprintf("当前是全局代理，但配了直连 %d 个、指定出口 %d 个、拦截 %d 个进程规则；全局模式下它们全部不生效，流量一律走代理。", s.DirectProcessCount, s.ProcessExitCount, s.BlockProcessCount),
			Recommendation: "需要进程分流就切智能分流并重连；不需要就不用管，规则会保留。",
			Action:         gotoAction("perapp", "打开分应用代理", "打开分应用代理页查看规则，不会自动切换模式。")})
	}
	if s.Connected && s.ActiveMode != "" && s.Mode != "" && s.ActiveMode != s.Mode {
		add(Advice{ID: "settings_mode_pending", Rule: "SETTINGS_CONFLICT", Severity: SeverityWarning,
			Title:          "模式已改但未重连生效",
			Evidence:       fmt.Sprintf("设置里是「%s」，正在运行的内核仍是「%s」；模式切换需要重连才生效。", modeName(s.Mode), modeName(s.ActiveMode)),
			Recommendation: "回主界面点「重连生效」，或断开后重新连接。",
			Action:         gotoAction("dashboard", "回主界面", "回主界面使用重连按钮，不会自动断开。")})
	}
	// 14 日志反复错误归类（只进顾问卡片，不弹窗；计入角标）
	if !s.LogEnabled || !s.LogHasData {
		ev := "运行日志未开启，顾问没有日志证据可归类；这不代表没有错误，只是看不见。"
		if s.LogEnabled {
			ev = "运行日志已开启但暂无记录，顾问没有日志证据可归类。"
		}
		add(Advice{ID: "log_insufficient", Rule: "KERNEL_ERROR_IN_LOG", Severity: SeverityInfo,
			Title: "日志证据不足", Evidence: ev,
			Recommendation: "到运行日志页开启记录开关，重新连接后再看顾问，日志类诊断才有依据。",
			Action:         gotoAction("agent-log", "打开运行日志", "打开猫猫顾问运行日志页签开启记录开关，不会自动开启。")})
	} else if advice, ok := logErrorAdvice(s.LogLines); ok {
		add(advice)
	}

	// 三梯队：历史趋势 / 订阅健康 / 安全提醒 / 断线复盘。
	// 无历史证据时各自静默，绝不编造过去。
	for _, a := range trendAdvices(s, sel) {
		add(a)
	}
	for _, a := range subscriptionHealthAdvices(s) {
		add(a)
	}
	for _, a := range securityAdvices(s) {
		add(a)
	}
	for _, a := range sessionReviewAdvice(s) {
		add(a)
	}

	// 持久忽略：被忽略的卡不进列表/角标，但回报标题供恢复。
	var ignored []IgnoredAdvice
	if len(s.History.Ignored) > 0 {
		kept := advices[:0]
		for _, a := range advices {
			if at, ok := s.History.Ignored[a.ID]; ok {
				ignored = append(ignored, IgnoredAdvice{ID: a.ID, Title: a.Title, At: at})
				continue
			}
			kept = append(kept, a)
		}
		advices = kept
	}

	sort.SliceStable(advices, func(i, j int) bool {
		return severityRank(advices[i].Severity) < severityRank(advices[j].Severity)
	})

	warnings, infos := 0, 0
	for _, a := range advices {
		if a.Severity == SeverityWarning || a.Severity == SeverityCritical {
			warnings++
		} else {
			infos++
		}
	}
	exitName := ""
	if sel != nil {
		exitName = sel.Name
	}
	chainOK, chainReason := ChainTestEligibility(s)
	rep := Report{
		InfoCount: infos, Advices: advices,
		WarningCount: warnings, Connected: s.Connected, Mode: s.Mode,
		ExitName: exitName, CurrentFront: s.CurrentFront,
		GeneratedAt:        s.GeneratedAt,
		ChainTestAvailable: chainOK, ChainTestReason: chainReason,
		Ignored: ignored,
	}
	if ad := s.History.LastAdoption; ad != nil && !ad.Undone {
		rep.CanUndo = true
		rep.UndoLabel = ad.Label
	}
	return rep
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 0
	case SeverityWarning:
		return 1
	default:
		return 2
	}
}

func selectedNode(s Snapshot) *NodeInfo {
	for i := range s.Nodes {
		if s.SelectedID != "" && s.Nodes[i].ID == s.SelectedID {
			return &s.Nodes[i]
		}
	}
	return nil
}

func reconnectNote(s Snapshot) string {
	if s.Connected {
		return "，并自动重连（短暂断流）"
	}
	return "，下次连接时生效"
}

func gotoAction(page, label, confirm string) *Action {
	return &Action{Kind: ActionGotoPage, Label: label, Page: page, ConfirmText: confirm}
}

func selectAction(n *NodeInfo, confirm string) *Action {
	return &Action{Kind: ActionSelectNode, Label: "切换到 " + n.Name,
		TargetID: n.ID, TargetNames: []string{n.Name}, ConfirmText: confirm}
}

// testAction proposes a delay test: merged airport when merging is
// on (cross-airport fronts need it), else the selected node's group.
func testAction(s Snapshot, label string) *Action {
	groupID := ""
	scope := "全部节点"
	if s.MergedSubscriptions {
		groupID = "__merged__"
		scope = "合并机场全部订阅节点"
	} else if sel := selectedNode(s); sel != nil && sel.GroupID != "" {
		groupID = sel.GroupID
		scope = "当前分组「" + sel.GroupName + "」"
	}
	return &Action{Kind: ActionTestDelays, Label: label, GroupID: groupID,
		ConfirmText: fmt.Sprintf("立即对%s测速？测速只更新延迟数据，不切换节点、不改勾选。", scope)}
}

// selectedTestAction tests the SELECTED node's own group (a
// manual exit tests the manual group). Merged-subscriptions mode
// must not hijack a current-node card into testing every airport
// node instead of the exit the card is about (Liu 2026-12-25).
func selectedTestAction(s Snapshot, label string) *Action {
	sel := selectedNode(s)
	if sel == nil || sel.GroupID == "" {
		return testAction(s, label)
	}
	scope := "当前节点所在分组「" + sel.GroupName + "」"
	return &Action{Kind: ActionTestDelays, Label: label, GroupID: sel.GroupID,
		ConfirmText: fmt.Sprintf("立即对%s测速？测速只更新延迟数据，不切换节点、不改勾选。", scope)}
}

func fastestEnabled(s Snapshot, excludeID string) *NodeInfo {
	var best *NodeInfo
	for i := range s.Nodes {
		n := &s.Nodes[i]
		if n.Disabled || n.ID == excludeID || n.DelayMs <= 0 {
			continue
		}
		if best == nil || n.DelayMs < best.DelayMs {
			best = n
		}
	}
	return best
}

// bestAlternative: same-group enabled node at least 100ms faster
// and under 60% of the selected delay, so the advice is material.
func bestAlternative(s Snapshot, sel *NodeInfo) *NodeInfo {
	var best *NodeInfo
	for i := range s.Nodes {
		n := &s.Nodes[i]
		if n.Disabled || n.ID == sel.ID || n.GroupID != sel.GroupID || n.DelayMs <= 0 {
			continue
		}
		if sel.DelayMs-n.DelayMs < 100 || n.DelayMs*5 >= sel.DelayMs*3 {
			continue
		}
		if best == nil || n.DelayMs < best.DelayMs {
			best = n
		}
	}
	return best
}

// effectiveFailover mirrors failoverNow's candidate scope
// (configured candidates if any, else same group) and counts proven-usable candidates (resolved,
// enabled, measured delay > 0) separately from untested ones
// (resolved, enabled, no measurement). Known-dead (delay -1),
// disabled and unresolvable candidates count as neither: the
// old same-group fallback ignored delay entirely, so a group of
// timed-out nodes still looked like a safety net, and untested
// configured candidates silently counted as usable.
func effectiveFailover(s Snapshot, sel *NodeInfo) (usable, untested int, detail string) {
	if len(s.FailoverCandidates) > 0 {
		for _, c := range s.FailoverCandidates {
			if !c.Resolved || c.Disabled {
				continue
			}
			switch {
			case c.DelayKnown && c.DelayMs > 0:
				usable++
			case c.DelayKnown && c.DelayMs < 0:
				// known dead: neither usable nor untested
			default:
				untested++
			}
		}
		if usable == 0 && untested > 0 {
			return usable, untested, fmt.Sprintf("故障切换已开启，配置了 %d 个候选，其中 %d 个从未测速、其余失效（引用不存在、分组禁用或测速失败），没有一个被证明可用。", len(s.FailoverCandidates), untested)
		}
		return usable, untested, fmt.Sprintf("故障切换已开启，配置了 %d 个候选，但全部失效（引用不存在、分组禁用或测速失败），当前节点故障时无处可切。", len(s.FailoverCandidates))
	}
	if sel == nil {
		return 0, 0, "故障切换已开启但未配置候选，且当前没有选中节点，同组兜底也无从谈起。"
	}
	for _, n := range s.Nodes {
		if n.ID == sel.ID || n.GroupID != sel.GroupID || n.Disabled {
			continue
		}
		switch {
		case n.DelayKnown && n.DelayMs > 0:
			usable++
		case n.DelayKnown && n.DelayMs < 0:
		default:
			untested++
		}
	}
	if usable == 0 && untested > 0 {
		return usable, untested, fmt.Sprintf("故障切换已开启但未配置候选，同组「%s」其余启用节点 %d 个从未测速、其余测速失败，没有一个被证明可用。", sel.GroupName, untested)
	}
	return usable, untested, fmt.Sprintf("故障切换已开启但未配置候选，同组「%s」也没有其他启用且测通的节点兜底（测速超时的不算），当前节点故障时无处可切。", sel.GroupName)
}

// recommendDiverseFronts picks up to 3 enabled, measured nodes from
// distinct countries: the best current-region front first (keeps a
// known-good local leg), then fastest other regions. Subscription
// nodes preferred — fronts are airport entry nodes by design.
func recommendDiverseFronts(s Snapshot, sel *NodeInfo) []NodeInfo {
	frontIDs := map[string]bool{}
	for _, f := range s.Fronts {
		if f.Resolved {
			frontIDs[f.ID] = true
		}
	}
	var pool []NodeInfo
	for _, n := range s.Nodes {
		if n.Disabled || n.DelayMs <= 0 || n.Country == "" {
			continue
		}
		if sel != nil && n.ID == sel.ID {
			continue
		}
		pool = append(pool, n)
	}
	sort.SliceStable(pool, func(i, j int) bool {
		if pool[i].Subscription != pool[j].Subscription {
			return pool[i].Subscription
		}
		return pool[i].DelayMs < pool[j].DelayMs
	})
	// Best already-checked front leads, if it is measured.
	var out []NodeInfo
	usedCountry := map[string]bool{}
	for _, f := range s.Fronts {
		if f.Resolved && !f.Disabled && f.DelayMs > 0 && f.Country != "" {
			for _, n := range pool {
				if n.ID == f.ID {
					out = append(out, n)
					usedCountry[n.Country] = true
					break
				}
			}
			if len(out) > 0 {
				break
			}
		}
	}
	for _, n := range pool {
		if len(out) >= 3 {
			break
		}
		if usedCountry[n.Country] {
			continue
		}
		duplicate := false
		for _, o := range out {
			if o.ID == n.ID {
				duplicate = true
			}
		}
		if duplicate {
			continue
		}
		out = append(out, n)
		usedCountry[n.Country] = true
	}
	if len(out) < 2 || len(usedCountry) < 2 {
		return nil
	}
	return out
}

// chainLayer localises a failed chain probe: front layer, exit
// layer, or honestly uncertain when evidence cannot separate them.
func chainLayer(s Snapshot) (recommendation, evidence string) {
	resolved, frontBad, frontOK := 0, 0, 0
	for _, f := range s.Fronts {
		if !f.Resolved {
			continue
		}
		resolved++
		if f.DelayKnown && f.DelayMs < 0 {
			frontBad++
		} else if f.DelayMs > 0 {
			frontOK++
		}
	}
	base := "最近一次链式探测失败（经前置到出口的整条链不通）。"
	switch {
	case resolved > 0 && frontBad == resolved:
		return "先换前置：测速找可用前置并改勾选，出口暂时不用动。",
			base + fmt.Sprintf("已勾选 %d 个前置测速全部失败，故障在前置层。", resolved)
	case frontOK > 0 && frontBad == 0:
		return "前置测速都通、整链却失败，优先怀疑出口节点本身或出口到目标的路径；可先直连出口验证，再决定换出口。",
			base + fmt.Sprintf("已勾选前置测速均正常（%d 个），故障更像在出口层。", frontOK)
	default:
		return "证据不足以分清是前置还是出口：先测速前置，再直连出口各验一次，不要同时改两处。",
			base + "前置测速证据不完整（部分未测或有好有坏），无法确切定位，标记为不确定。"
	}
}

var logTimeRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})`)

// logErrorAdvice classifies repeated errors in the log tail.
// Kernel-start failures report on first occurrence; other classes
// need repetition so one transient timeout does not alarm.
func logErrorAdvice(lines []string) (Advice, bool) {
	type class struct {
		name   string
		search string
		match  func(string) bool
		count  int
		last   string
		when   string
	}
	classes := []*class{
		{name: "连接超时", search: "timeout", match: func(l string) bool {
			return strings.Contains(l, "i/o timeout") || strings.Contains(l, "deadline exceeded") || strings.Contains(l, "超时")
		}},
		{name: "连接被拒绝", search: "refused", match: func(l string) bool {
			return strings.Contains(l, "connection refused") || strings.Contains(l, "actively refused") || strings.Contains(l, "拒绝连接")
		}},
		{name: "DNS 解析失败", search: "dns", match: func(l string) bool {
			low := strings.ToLower(l)
			return strings.Contains(low, "no such host") || strings.Contains(low, "server misbehaving") ||
				(strings.Contains(low, "dns") && (strings.Contains(low, "fail") || strings.Contains(low, "error") || strings.Contains(l, "失败")))
		}},
		{name: "端口被占用", search: "already in use", match: func(l string) bool {
			return strings.Contains(l, "address already in use") || strings.Contains(l, "端口被占用") || strings.Contains(l, "bind: ")
		}},
		{name: "内核启动失败", search: "FATAL", match: func(l string) bool {
			return strings.Contains(l, "FATAL") || strings.Contains(l, "panic") ||
				strings.Contains(l, "start service") && strings.Contains(l, "error") ||
				strings.Contains(l, "内核启动失败") || strings.Contains(l, "connect config error")
		}},
	}
	for _, line := range lines {
		for _, c := range classes {
			if c.match(line) {
				c.count++
				c.last = MaskText(strings.TrimSpace(line))
				if m := logTimeRe.FindString(line); m != "" {
					c.when = m
				}
			}
		}
	}
	var parts []string
	var sample, search string
	severity := SeverityWarning
	for _, c := range classes {
		threshold := logRepeatWarnAt
		if c.name == "内核启动失败" || c.name == "端口被占用" {
			threshold = 1
		}
		if c.count >= threshold {
			part := fmt.Sprintf("%s %d 次", c.name, c.count)
			if c.when != "" {
				part += "（最近 " + c.when + "）"
			}
			parts = append(parts, part)
			if sample == "" || c.name == "内核启动失败" {
				sample = c.last
				search = c.search
			}
			if c.name == "内核启动失败" {
				severity = SeverityCritical
			}
		}
	}
	if len(parts) == 0 {
		return Advice{}, false
	}
	return Advice{ID: "log_repeated_errors", Rule: "KERNEL_ERROR_IN_LOG", Severity: severity,
		Title:          "日志反复出现同类错误",
		Evidence:       "日志尾部统计：" + strings.Join(parts, "；") + "。单次超时不报警，重复出现才报。脱敏示例：" + sample,
		Recommendation: "点「查看日志」跳运行日志页并预填搜索词定位原文；端口占用先关掉占用程序，内核启动失败看配置报错行。",
		Action: &Action{Kind: ActionGotoPage, Label: "查看日志", Page: "agent-log", Search: search,
			ConfirmText: "打开运行日志页并预填搜索词「" + search + "」查看原文，不会自动修改。"}}, true
}

// ParseChainProbe extracts the most recent chain-probe evidence
// from masked log lines: ok/failed, probe ms, front-failure count.
func ParseChainProbe(lines []string) (known, failed bool, ms, frontFails int) {
	msRe := regexp.MustCompile(`ms=(\d+)`)
	for _, line := range lines {
		if strings.Contains(line, "chain front failed") {
			frontFails++
		}
		switch {
		case strings.Contains(line, "chain probe ok"):
			known, failed = true, false
			if m := msRe.FindStringSubmatch(line); m != nil {
				ms, _ = strconv.Atoi(m[1])
			}
		case strings.Contains(line, "chain front switched"):
			known, failed = true, false
			if m := msRe.FindStringSubmatch(line); m != nil {
				ms, _ = strconv.Atoi(m[1])
			}
		case strings.Contains(line, "chain probe FAILED"):
			known, failed, ms = true, true, 0
		}
	}
	return known, failed, ms, frontFails
}

// ParseDNSPinFallback extracts the latest pin-fallback verdict
// from log lines: "recovered" / "failed" / "". A later user
// connect ("connected mode=") or disconnect supersedes an older
// verdict; the fallback's own disconnect/connect pair precedes its
// recovered/still_failed line, so it never clears itself.
func ParseDNSPinFallback(lines []string) string {
	verdict := ""
	for _, line := range lines {
		switch {
		case strings.Contains(line, "dns_pin_fallback recovered"):
			verdict = "recovered"
		case strings.Contains(line, "dns_pin_fallback still_failed"):
			verdict = "failed"
		case strings.Contains(line, "connected mode=") || strings.HasSuffix(strings.TrimSpace(line), "disconnected"):
			verdict = ""
		}
	}
	return verdict
}

func nodeNames(nodes []NodeInfo) []string {
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, fmt.Sprintf("%s（%s·%d ms）", n.Name, countryName(n.Country), n.DelayMs))
	}
	return names
}

func nodeIDs(nodes []NodeInfo) []string {
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	return ids
}

func modeName(mode string) string {
	if mode == "smart" {
		return "智能分流"
	}
	return "全局代理"
}

var countryNames = map[string]string{
	"HK": "香港", "TW": "台湾", "JP": "日本", "SG": "新加坡", "KR": "韩国",
	"US": "美国", "GB": "英国", "DE": "德国", "FR": "法国", "NL": "荷兰",
	"AU": "澳大利亚", "CA": "加拿大", "IN": "印度", "TH": "泰国", "VN": "越南",
	"MY": "马来西亚", "PH": "菲律宾", "ID": "印度尼西亚", "RU": "俄罗斯", "TR": "土耳其",
	"CH": "瑞士", "SE": "瑞典", "IT": "意大利", "ES": "西班牙", "PL": "波兰",
	"UA": "乌克兰", "BR": "巴西", "MX": "墨西哥", "ZA": "南非", "AE": "阿联酋",
	"CN": "中国大陆",
}

func countryName(code string) string {
	if name, ok := countryNames[code]; ok {
		return name
	}
	if code == "" {
		return "未知地区"
	}
	return code
}

// dnsLogMarker returns the most recent DNS probe verdict in the
// log: "direct_limited" (both direct probes failed, primary kept
// through the proxy — normal), "backup_failed" (invalid backup
// address blocked the connect — real failure), or "" when a later
// switch-to-backup marker supersedes both.
func dnsLogMarker(lines []string) string {
	marker := ""
	for _, line := range lines {
		if strings.Contains(line, "DNS 直连探测未通") {
			marker = "direct_limited"
		}
		if strings.Contains(line, "backup dns check failed") {
			marker = "backup_failed"
		}
		if strings.Contains(line, "备用 DNS 已切换") {
			marker = ""
		}
	}
	return marker
}

func dnsDirectLimited(lines []string) bool     { return dnsLogMarker(lines) == "direct_limited" }
func dnsBackupCheckFailed(lines []string) bool { return dnsLogMarker(lines) == "backup_failed" }

// ChainTestEligibility decides whether a manual whole-chain probe
// would really traverse front -> exit right now. Checked fronts in
// settings are not enough: the RUNNING chain must have fronts
// (ActiveFrontCount), and the running mode's final outbound must
// be the proxy (global, or smart with default rule proxy) — the
// same gate the post-connect chainProbeAsync uses. Anything else
// is refused with a plain reason, never a fake success.
func ChainTestEligibility(s Snapshot) (bool, string) {
	if !s.Connected {
		return false, "未连接：连接链式代理后才能测整链"
	}
	if s.ActiveFrontCount <= 0 {
		if len(s.Fronts) > 0 {
			return false, "当前运行链路没有前置（勾选前置后需重连生效），无法测整链"
		}
		return false, "当前出口未启用链式前置（直连出口），没有整链可测"
	}
	mode := s.ActiveMode
	if mode == "" {
		mode = s.Mode
	}
	if mode == "smart" && s.DefaultRule != "proxy" {
		return false, "智能分流默认规则不是代理，探测不会走整链；改默认规则为代理并重连后再测"
	}
	return true, ""
}

// ChainTestAction is the shared manual whole-chain probe action
// (panel header button and chain cards use this one definition).
// Measurement only: it must never switch fronts, change checks or
// reconnect — the confirm text says so before anything runs.
func ChainTestAction() *Action {
	return &Action{Kind: ActionTestChain, Label: "测整链",
		ConfirmText: "立即测一次整链（当前前置 → 出口的端到端延迟）？只测量并记录日志，不会自动换前置、不改勾选、不重连。"}
}

func chainTestActionIfEligible(s Snapshot) *Action {
	if ok, _ := ChainTestEligibility(s); ok {
		return ChainTestAction()
	}
	return nil
}

// ClassifyProbeError buckets a chain-probe error into a plain
// category for the result message. Input is the error string from
// probeViaProxyErrTimeout; unknown shapes stay "其他错误" with the
// caller still logging the raw error in the chain probe line.
func ClassifyProbeError(errText string) string {
	low := strings.ToLower(errText)
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "deadline exceeded"):
		return "超时"
	case strings.Contains(low, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(low, "no such host") || strings.Contains(low, "dns"):
		return "DNS 解析失败"
	case strings.Contains(low, "probe http"):
		return "探测目标返回异常状态"
	case strings.Contains(low, "eof") || strings.Contains(low, "connection reset"):
		return "连接被重置"
	default:
		return "其他错误"
	}
}

func chainFrontDisplay(frontName string) string {
	if frontName == "" || frontName == "unknown" {
		return "未知（自动选择中）"
	}
	return frontName
}

// ChainTestMessage renders the manual probe outcome for the UI:
// success carries whole-chain ms and the carrying front; failure
// carries the error category. frontName "unknown"/"" is shown as
// unknown, never guessed.
func ChainTestMessage(ms int64, frontName string, errText string) string {
	front := chainFrontDisplay(frontName)
	if errText != "" {
		return fmt.Sprintf("整链失败：%s（当前前置：%s）。只做了测量，未换前置、未改勾选。", ClassifyProbeError(errText), front)
	}
	return fmt.Sprintf("整链正常：%d ms（当前前置：%s）", ms, front)
}

// ChainTestMessageColdHot renders the Beta2 double probe: cold =
// first request paying the full handshake chain, hot = second
// request reusing the connection, close to everyday browsing.
// A single cold number (~1.9s on a JP-front -> UK-exit chain)
// reads as "slow" even when browsing is fine, so both are shown
// with the distinction spelled out.
func ChainTestMessageColdHot(coldMs, hotMs int64, frontName string, errText string) string {
	front := chainFrontDisplay(frontName)
	if errText != "" {
		if coldMs > 0 {
			return fmt.Sprintf("整链失败：冷连接 %d ms 成功，热连接失败：%s（当前前置：%s）。只做了测量，未换前置、未改勾选、未重连。",
				coldMs, ClassifyProbeError(errText), front)
		}
		return fmt.Sprintf("整链失败：%s（当前前置：%s）。只做了测量，未换前置、未改勾选、未重连。",
			ClassifyProbeError(errText), front)
	}
	return fmt.Sprintf("整链正常：冷 %d ms / 热 %d ms（当前前置：%s）\n热连接接近日常浏览打开网页的延迟；冷连接含前置、出口与目标站点的全套握手。",
		coldMs, hotMs, front)
}
