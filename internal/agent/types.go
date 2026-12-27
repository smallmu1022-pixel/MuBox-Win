// Package agent is the local, read-only advisor (M1): pure rules
// over a masked snapshot. It never imports the main package, never
// touches the kernel, the network or settings, and never executes
// anything — it only produces advice. Manual adoption (M2) goes
// through the app layer, which re-validates every target before
// calling existing app methods.
package agent

// Severity levels for advice cards. Only warning/critical count
// toward the advisor-cat badge.
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// Action kinds the advisor may propose. Anything else is forbidden
// by policy (see policy.go): no shell, no arbitrary file/URL access,
// no direct settings writes, no silent disconnect.
const (
	ActionApplyFronts     = "apply_fronts"
	ActionSelectNode      = "select_node"
	ActionTestDelays      = "test_delays"
	ActionTestChain       = "test_chain"
	ActionRefreshSubs     = "refresh_subscriptions"
	ActionRefreshRuleSets = "refresh_rulesets"
	ActionGotoPage        = "goto_page"
)

// Delay failure categories (mirror internal/delay ErrKind values;
// agent stays import-free of the delay package). "" = success,
// untested, unclassified, or a pre-Beta4 record with no category —
// rules treat "" as evidence-unknown, never as a guessed layer.
const (
	DelayErrDNS       = "dns"
	DelayErrTimeout   = "timeout"
	DelayErrRefused   = "refused"
	DelayErrCancelled = "cancelled"
)

// NodeInfo is the masked per-node snapshot entry. It deliberately
// carries no server, credentials, UUID or raw link — only display
// and diagnosis fields. DelayMs follows the app convention:
// >0 measured, 0 untested, -1 failed. The app stores no delay
// timestamp, so DelayKnown only says a measurement exists; the
// advisor must never claim a delay is "stale" by age.
type NodeInfo struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	GroupID      string `json:"groupId"`
	GroupName    string `json:"groupName"`
	Protocol     string `json:"protocol"`
	Country      string `json:"country"` // alpha-2 from name, "" = unknown
	Disabled     bool   `json:"disabled"`
	Subscription bool   `json:"subscription"`
	DelayMs      int    `json:"delayMs"`
	DelayKnown   bool   `json:"delayKnown"`
	// DelayAt is when DelayMs was measured (unix seconds), 0 =
	// measured before timestamps existed. Trend rules may only
	// call a delay stale when DelayAt > 0.
	DelayAt int64 `json:"delayAt,omitempty"`
	// DelayErrKind classifies a -1 delay (dns|timeout|refused|
	// cancelled); "" on success and on pre-Beta4 records.
	DelayErrKind string `json:"delayErrKind,omitempty"`
}

// FrontInfo is one checked chain front for the selected exit.
// Resolved=false means the stored reference no longer matches any
// node (subscription rename/delete) — reported, never dropped.
type FrontInfo struct {
	Ref        string `json:"ref"`
	Resolved   bool   `json:"resolved"`
	ID         string `json:"id,omitempty"`
	Name       string `json:"name,omitempty"`
	Country    string `json:"country,omitempty"`
	Disabled   bool   `json:"disabled,omitempty"`
	DelayMs    int    `json:"delayMs,omitempty"`
	DelayKnown bool   `json:"delayKnown,omitempty"`
	// DelayAt/DelayErrKind: when the delay was measured and, for
	// -1, why it failed. Chain layering only trusts fresh
	// (<=24h) records and reads dns failures as DNS-layer
	// evidence instead of blaming the front.
	DelayAt      int64  `json:"delayAt,omitempty"`
	DelayErrKind string `json:"delayErrKind,omitempty"`
}

// MissingFrontRef is one checked front reference on ANY exit
// (or combo) that no longer resolves. Beta3: Fronts only covers
// the selected exit, so invalidated refs on other exits were
// invisible to the advisor until that exit was selected.
type MissingFrontRef struct {
	Exit  string `json:"exit"`
	Combo string `json:"combo,omitempty"`
	Ref   string `json:"ref"`
}

// CandidateInfo is one configured failover candidate reference.
type CandidateInfo struct {
	Ref        string `json:"ref"`
	Resolved   bool   `json:"resolved"`
	Disabled   bool   `json:"disabled,omitempty"`
	DelayMs    int    `json:"delayMs,omitempty"`
	DelayKnown bool   `json:"delayKnown,omitempty"`
}

// Snapshot is the advisor's only input. The app layer builds it
// under its state lock from existing state (no side-effecting
// exported calls) and masks log lines before they land here.
type Snapshot struct {
	Connected  bool   `json:"connected"`
	Mode       string `json:"mode"`       // configured: smart|global
	ActiveMode string `json:"activeMode"` // running core mode, "" when stopped
	Takeover   string `json:"takeover"`   // tun|proxy|system
	SelectedID string `json:"selectedId"`
	Nodes      []NodeInfo
	Fronts     []FrontInfo // checked fronts for the selected exit
	// MissingFrontRefs lists unresolvable checked fronts across
	// ALL exits/combos (deduped by the app layer).
	MissingFrontRefs []MissingFrontRef
	CurrentFront     string `json:"currentFront"` // front actually carrying the chain, "" unknown
	// ActiveFrontCount is the number of fronts in the RUNNING
	// chain (app activeChain), not merely checked in settings:
	// checked-but-not-reconnected fronts cannot be probed.
	ActiveFrontCount int    `json:"activeFrontCount"`
	DefaultRule      string `json:"defaultRule"` // smart-mode final: direct|proxy|reject

	// SelectedProbeFailed is in-memory evidence that the most
	// recent post-connect probe through the selected node failed
	// (app layer, independent of the running-log switch and of
	// the stored delay, which may be an old positive value).
	SelectedProbeFailed bool `json:"selectedProbeFailed"`
	// Chain probe evidence: in-memory verdict from the app layer
	// first (connect probe / manual 测整链 / patrol), running-log
	// parse only as fallback. ChainProbeKnown=false means no
	// verdict exists — rules must say "evidence insufficient".
	ChainProbeKnown  bool `json:"chainProbeKnown"`
	ChainProbeFailed bool `json:"chainProbeFailed"`
	ChainProbeMs     int  `json:"chainProbeMs"`
	FrontFailCount   int  `json:"frontFailCount"` // "chain front failed" lines in log tail
	// DNSPinFallback is the latest pin-fallback verdict parsed
	// from the log: "recovered" (pinned IP probe failed, domain
	// rebuild works), "failed" (pinned and domain both failed),
	// "" none/superseded by a newer connect or disconnect.
	DNSPinFallback string `json:"dnsPinFallback"`

	FailoverEnabled    bool            `json:"failoverEnabled"`
	FailoverCandidates []CandidateInfo // configured candidates; empty = same-group fallback

	// DNS evidence from the app's backup-DNS probe cache. ProbeKnown
	// is false until a connect actually probed; no advice is derived
	// from an unknown probe.
	DNSBackupEnabled bool   `json:"dnsBackupEnabled"`
	DNSProbeKnown    bool   `json:"dnsProbeKnown"`
	DNSProbeSwitched bool   `json:"dnsProbeSwitched"` // remote failed, backup took over
	DNSStrategy      string `json:"dnsStrategy"`      // auto|ipv4_only|ipv6_only
	// Local address-family evidence from network interfaces.
	// IPFamilyKnown=false when interfaces could not be read.
	IPFamilyKnown bool `json:"ipFamilyKnown"`
	HasIPv4       bool `json:"hasIpv4"`
	HasIPv6       bool `json:"hasIpv6"`

	DirectProcessCount  int  `json:"directProcessCount"`
	ProcessExitCount    int  `json:"processExitCount"`
	BlockProcessCount   int  `json:"blockProcessCount"`
	MergedSubscriptions bool `json:"mergedSubscriptions"`

	// LogLines is the masked running/core log tail (newest last),
	// capped by the app layer. Rules classify repeated errors from
	// it; evidence quotes are masked again before display.
	LogLines []string `json:"-"`
	// LogEnabled/LogHasData drive the evidence-insufficient card:
	// log off or empty means the log rule cannot judge, shown as
	// info (never counted in the badge), with an entry to enable it.
	LogEnabled bool `json:"logEnabled"`
	LogHasData bool `json:"logHasData"`

	GeneratedAt string `json:"generatedAt"`
	// NowUnix anchors every age/trend judgement (tests pin it).
	NowUnix int64 `json:"nowUnix,omitempty"`
	// Subscriptions is the masked per-airport health snapshot:
	// scheme only, never the URL or token.
	Subscriptions []SubInfo `json:"subscriptions,omitempty"`
	// RuleSets is the masked per-set freshness snapshot for the
	// stale/auto-update-failure card: key, enabled, local file
	// mtime, scheduler switch/interval, latest auto-update
	// failure. No URL ever enters here.
	RuleSets []RuleSetInfo `json:"ruleSets,omitempty"`
	AllowLAN      bool      `json:"allowLan,omitempty"`
	// History is the capped local advisor history (tier 1 data
	// foundation). Empty on first run: trend rules stay silent
	// instead of inventing a past.
	History History `json:"-"`
}

// RuleSetInfo is one rule set's freshness evidence. UpdatedAt
// is the local .srs mtime (0 = never downloaded, kernel uses the
// remote definition — age unknown, never judged stale).
// AutoFailAt is the latest automatic-update failure time; it
// only counts when newer than UpdatedAt (a later success, manual
// or automatic, supersedes it).
type RuleSetInfo struct {
	Key          string `json:"key"`
	Enabled      bool   `json:"enabled"`
	UpdatedAt    int64  `json:"updatedAt"`
	AutoUpdate   bool   `json:"autoUpdate"`
	IntervalMin  int    `json:"intervalMin"`
	AutoFailAt   int64  `json:"autoFailAt,omitempty"`
	AutoFailKind string `json:"autoFailKind,omitempty"` // classified category, no URL/host
}

// Action is a proposed manual-adoption step. The frontend shows
// ConfirmText in a confirmation dialog before anything runs; the
// backend re-validates targets at execution time.
type Action struct {
	Kind        string   `json:"kind"`
	Label       string   `json:"label"`
	TargetID    string   `json:"targetId,omitempty"`
	TargetIDs   []string `json:"targetIds,omitempty"`
	TargetNames []string `json:"targetNames,omitempty"`
	GroupID     string   `json:"groupId,omitempty"`
	Page        string   `json:"page,omitempty"`
	Search      string   `json:"search,omitempty"` // log-page search prefill for goto_page
	// ExitName/MissingRefs: chain_missing_ref goto carries the
	// first affected exit plus every missing ref, so the frontend
	// opens that exit's chain-front tab (red missing rows, Beta7)
	// instead of the generic node list where no row exists.
	ExitName    string            `json:"exitName,omitempty"`
	MissingRefs []MissingFrontRef `json:"missingRefs,omitempty"`
	ConfirmText string            `json:"confirmText"`
}

// Advice is one diagnosis card: what, the evidence for it, and
// what to do. No health score (Liu 2026-12-25: score removed,
// diagnosis + recommendation only).
type Advice struct {
	ID             string  `json:"id"`
	Rule           string  `json:"rule"`
	Severity       string  `json:"severity"`
	Title          string  `json:"title"`
	Evidence       string  `json:"evidence"`
	Recommendation string  `json:"recommendation"`
	Action         *Action `json:"action,omitempty"`
	// SecondaryAction is an optional second entry on the same
	// card (chain cards: speed-test fronts + test whole chain).
	SecondaryAction *Action `json:"secondaryAction,omitempty"`
}

// Report is the full advisor result rendered by the panel.
type Report struct {
	InfoCount    int      `json:"infoCount"` // info cards, for the status strip summary
	Advices      []Advice `json:"advices"`
	WarningCount int      `json:"warningCount"` // warning+critical, drives the cat badge
	Connected    bool     `json:"connected"`
	Mode         string   `json:"mode"`
	ExitName     string   `json:"exitName"`
	CurrentFront string   `json:"currentFront"`
	GeneratedAt  string   `json:"generatedAt"`
	// ChainTestAvailable/Reason drive the panel header 测整链
	// button: enabled only when a probe would really traverse
	// front -> exit; otherwise disabled with the reason shown.
	ChainTestAvailable bool   `json:"chainTestAvailable"`
	ChainTestReason    string `json:"chainTestReason,omitempty"`
	// Ignored lists advice cards the user persistently ignored
	// (filtered out of Advices/badge), so the panel can offer
	// restore. Titles are captured before filtering.
	Ignored []IgnoredAdvice `json:"ignored,omitempty"`
	// CanUndo/UndoLabel drive the panel 撤销上次采纳 button.
	CanUndo   bool   `json:"canUndo,omitempty"`
	UndoLabel string `json:"undoLabel,omitempty"`
}

// IgnoredAdvice is one persistently ignored card.
type IgnoredAdvice struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	At    int64  `json:"at"`
}
