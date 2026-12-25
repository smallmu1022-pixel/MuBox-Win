package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// LAN share QR (Beta5, Liu: 两种登录方式都要). The LAN inbound is
// a SEPARATE mixed inbound (lan-in, ProxyPort+1) listening on
// 0.0.0.0; the main mixed inbound stays 127.0.0.1 with no auth, so
// local apps / system proxy never need a password. Auth (when the
// user picks 账号密码) applies to lan-in only. Credentials live in
// settings.json (0600) and are shown only on the share card; they
// are never logged, reported or backed up (backup carries nodes
// and subscriptions only, never settings).

// LANShareInfo is everything the share card renders. Link and
// QRDataURL are empty when Error is set (no usable LAN IP / port
// conflict) — never hand out a fake QR.
type LANShareInfo struct {
	Enabled     bool     `json:"enabled"`
	IP          string   `json:"ip"`
	IPs         []string `json:"ips"`
	Port        int      `json:"port"`
	Protocol    string   `json:"protocol"` // socks5|http
	AuthMode    string   `json:"authMode"` // none|password
	Username    string   `json:"username,omitempty"`
	Password    string   `json:"password,omitempty"`
	Link        string   `json:"link,omitempty"`
	QRDataURL   string   `json:"qrDataUrl,omitempty"`
	Connected   bool     `json:"connected"`
	NeedsReconn bool     `json:"needsReconnect"`
	Error       string   `json:"error,omitempty"`
}

const lanCredAlphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789"

func randomLANString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, v := range b {
		out[i] = lanCredAlphabet[int(v)%len(lanCredAlphabet)]
	}
	return string(out), nil
}

// generateLANCredentials returns a fresh random username/password.
func generateLANCredentials() (string, string, error) {
	suffix, err := randomLANString(6)
	if err != nil {
		return "", "", err
	}
	pass, err := randomLANString(16)
	if err != nil {
		return "", "", err
	}
	return "mubox-" + suffix, pass, nil
}

// ensureLANCredsLocked generates credentials when password mode is
// on and none exist yet. Caller holds a.mu.
func (a *App) ensureLANCredsLocked() error {
	if a.settings.LANAuthMode != "password" {
		return nil
	}
	if a.settings.LANUsername != "" && a.settings.LANPassword != "" {
		return nil
	}
	user, pass, err := generateLANCredentials()
	if err != nil {
		return err
	}
	a.settings.LANUsername = user
	a.settings.LANPassword = pass
	a.saveSettingsLocked()
	return nil
}

// buildLANLink builds the QR/link content. Credentials are
// URL-encoded via net/url userinfo escaping.
func buildLANLink(protocol, ip string, port int, authMode, user, pass string) string {
	if protocol != "http" {
		protocol = "socks5"
	}
	// Fragment names the node on import (Android MuBox-Slim
	// parseSocks5Link/parseHttpLink decode it as the node name).
	u := url.URL{Scheme: protocol, Host: net.JoinHostPort(ip, fmt.Sprint(port)), Fragment: "MuBox-LAN"}
	if authMode == "password" && user != "" {
		u.User = url.UserPassword(user, pass)
	}
	return u.String()
}

type lanCandidate struct {
	IP      string
	Iface   string
	Default bool // local addr of the default route
}

func lanIPScore(c lanCandidate) int {
	ip := net.ParseIP(c.IP)
	if ip == nil || !ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return -1
	}
	// The MuBox TUN adapter (172.19.0.1) is private but is not a
	// LAN other devices can reach.
	name := strings.ToLower(c.Iface)
	if strings.Contains(name, "mubox") || strings.Contains(name, "wintun") ||
		strings.Contains(name, "tun") || strings.Contains(name, "tap") {
		return -1
	}
	score := 0
	switch {
	case strings.HasPrefix(c.IP, "192.168."):
		score = 30
	case strings.HasPrefix(c.IP, "10."):
		score = 20
	default: // 172.16.0.0/12
		score = 10
	}
	if c.Default {
		score += 100
	}
	return score
}

// pickLANIPs returns usable private IPv4 addresses, best first:
// default-route NIC first, then 192.168 > 10 > 172.16/12.
func pickLANIPs(cands []lanCandidate) []string {
	type scored struct {
		ip    string
		score int
	}
	var list []scored
	seen := map[string]bool{}
	for _, c := range cands {
		s := lanIPScore(c)
		if s < 0 || seen[c.IP] {
			continue
		}
		seen[c.IP] = true
		list = append(list, scored{c.IP, s})
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].score > list[j].score })
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.ip)
	}
	return out
}

func collectLANIPs() []string {
	var cands []lanCandidate
	// Default-route local address (no packet is sent by UDP dial).
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil {
			cands = append(cands, lanCandidate{IP: addr.IP.String(), Default: true})
		}
		conn.Close()
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return pickLANIPs(cands)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil {
				continue
			}
			cands = append(cands, lanCandidate{IP: ip.String(), Iface: iface.Name})
		}
	}
	// Mark the default-route candidate's interface copies as default
	// too so TUN-name exclusion still applies to that address.
	def := ""
	for _, c := range cands {
		if c.Default {
			def = c.IP
		}
	}
	if def != "" {
		for i := range cands {
			if cands[i].IP == def && cands[i].Iface != "" {
				cands[i].Default = true
			}
		}
	}
	return pickLANIPs(cands)
}

// lanShareInfoLocked builds the card payload. Caller holds a.mu.
// ipOverride lets the UI pick among multiple NIC addresses.
func (a *App) lanShareInfoLocked(protocol, ipOverride string) LANShareInfo {
	if protocol != "http" {
		protocol = "socks5"
	}
	info := LANShareInfo{
		Enabled:   a.settings.AllowLAN,
		Port:      a.settings.EffectiveLANPort(),
		Protocol:  protocol,
		AuthMode:  a.settings.LANAuthMode,
		Connected: a.engine.Running(),
	}
	if info.AuthMode != "password" {
		info.AuthMode = "none"
	}
	if !info.Enabled {
		return info
	}
	if err := a.ensureLANCredsLocked(); err != nil {
		info.Error = "生成局域网账号失败：" + err.Error()
		return info
	}
	ips := collectLANIPs()
	info.IPs = ips
	if len(ips) == 0 {
		info.Error = "未找到局域网 IPv4 地址（请确认已连接 Wi-Fi/网线），无法生成二维码"
		return info
	}
	info.IP = ips[0]
	for _, ip := range ips {
		if ip == ipOverride {
			info.IP = ip
		}
	}
	// Port conflict probe only while our core is stopped; while
	// running we hold the port ourselves.
	if !info.Connected {
		if ln, err := net.Listen("tcp", net.JoinHostPort("0.0.0.0", fmt.Sprint(info.Port))); err != nil {
			info.Error = fmt.Sprintf("局域网端口 %d 已被其他程序占用，请关闭占用程序或改代理端口后重试", info.Port)
			return info
		} else {
			ln.Close()
		}
	}
	if info.AuthMode == "password" {
		info.Username = a.settings.LANUsername
		info.Password = a.settings.LANPassword
	}
	info.Link = buildLANLink(protocol, info.IP, info.Port, info.AuthMode, info.Username, info.Password)
	png, err := qrcode.Encode(info.Link, qrcode.Medium, 320)
	if err != nil {
		info.Error = "生成二维码失败：" + err.Error()
		info.Link = ""
		return info
	}
	info.QRDataURL = "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	return info
}

// GetLANShareInfo returns the share-card payload for the chosen
// protocol (socks5|http) and optional NIC IP override.
func (a *App) GetLANShareInfo(protocol, ipOverride string) LANShareInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.lanShareInfoLocked(protocol, ipOverride)
}

// SetLANAuthMode switches 免密/账号密码. Password mode generates
// credentials on first use. Takes effect on reconnect.
func (a *App) SetLANAuthMode(mode string) LANShareInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	if mode != "password" {
		mode = "none"
	}
	changed := a.settings.LANAuthMode != mode
	a.settings.LANAuthMode = mode
	if err := a.ensureLANCredsLocked(); err != nil {
		info := a.lanShareInfoLocked("socks5", "")
		info.Error = "生成局域网账号失败：" + err.Error()
		return info
	}
	a.saveSettingsLocked()
	info := a.lanShareInfoLocked("socks5", "")
	info.NeedsReconn = changed && info.Connected
	return info
}

// ResetLANPassword regenerates the password; the old QR/link stops
// working after reconnect. Username is kept.
func (a *App) ResetLANPassword() LANShareInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	pass, err := randomLANString(16)
	if err != nil {
		info := a.lanShareInfoLocked("socks5", "")
		info.Error = "重置密码失败：" + err.Error()
		return info
	}
	if a.settings.LANUsername == "" {
		user, _, err := generateLANCredentials()
		if err != nil {
			info := a.lanShareInfoLocked("socks5", "")
			info.Error = "重置密码失败：" + err.Error()
			return info
		}
		a.settings.LANUsername = user
	}
	a.settings.LANPassword = pass
	a.settings.LANAuthMode = "password"
	a.saveSettingsLocked()
	info := a.lanShareInfoLocked("socks5", "")
	info.NeedsReconn = info.Connected
	return info
}
