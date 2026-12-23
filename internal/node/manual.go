package node

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Rename changes the node's display name by rewriting the fragment of
// Raw (the persisted share link) and updating Name, so the new name
// survives a restart and the node ID (hash of Raw) follows it.
// An empty/whitespace name is an explicit error; nothing is changed.
func (n *Node) Rename(name string) error {
	if n == nil {
		return fmt.Errorf("节点为空，无法改名")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("节点名不能为空")
	}
	u, err := url.Parse(n.Raw)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("节点链接损坏，无法改名")
	}
	u.Fragment = name
	// RawFragment would override Fragment when encoding; clear it so
	// the new name is what actually gets persisted.
	u.RawFragment = ""
	n.Raw = u.String()
	n.Name = name
	return nil
}

// NewSocksNode builds a manually-added SOCKS5 node from form fields.
// Name and server are required and the port must be 1-65535;
// username/password are optional (no-auth SOCKS), but a password
// without a username is rejected explicitly. Credentials are escaped
// via net/url and the result is round-tripped through ParseLink, so
// what is stored is exactly what will be parsed back after a restart.
// The returned node's Raw contains the password: never log it or put
// it in a user-facing message.
func NewSocksNode(name, server string, port int, username, password string) (*Node, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("节点名不能为空")
	}
	server = strings.TrimSpace(server)
	// Accept a bracketed IPv6 literal from the form ("[::1]").
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		server = strings.TrimSpace(server[1 : len(server)-1])
	}
	if server == "" {
		return nil, fmt.Errorf("服务器地址不能为空")
	}
	if strings.Contains(server, "://") || strings.ContainsAny(server, " \t\r\n/") {
		return nil, fmt.Errorf("服务器地址无效: %s（只填域名或 IP，不要带协议和路径）", server)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("端口无效: %d（应为 1-65535）", port)
	}
	if username == "" && password != "" {
		return nil, fmt.Errorf("填了密码必须同时填用户名")
	}
	u := &url.URL{
		Scheme:   "socks",
		Host:     net.JoinHostPort(server, strconv.Itoa(port)),
		Fragment: name,
	}
	if username != "" {
		// UserPassword even with an empty password keeps the ":"
		// in userinfo, so ParseLink never mistakes the username
		// for a base64-encoded "user:pass" blob.
		u.User = url.UserPassword(username, password)
	}
	raw := u.String()
	n, err := ParseLink(raw)
	if err != nil {
		return nil, err
	}
	if n.Name != name || n.Server != server || n.Port != port ||
		n.Username != username || n.Password != password {
		return nil, fmt.Errorf("SOCKS 节点校验失败（字段含无法安全保存的字符），请检查输入")
	}
	return n, nil
}
