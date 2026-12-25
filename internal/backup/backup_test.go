package backup

import (
	"strings"
	"testing"
)

func TestBackupScopeNodesOnly(t *testing.T) {
	data, err := Export([]string{"socks://u:p@203.0.113.1:1080#a"}, []string{"https://example.com/sub"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, forbidden := range []string{"settings", "ruleSets", "theme", "mode", "blockQuic"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("backup must not contain %s: %s", forbidden, s)
		}
	}
	res, err := Import(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 1 || len(res.Subscriptions) != 1 {
		t.Fatalf("round trip wrong: %+v", res)
	}
}

func TestImportRejectsSettingsFileAndXHTTP(t *testing.T) {
	if _, err := Import([]byte(`{"mode":"smart","blockQuic":true}`)); err == nil {
		t.Fatal("settings file must be rejected as backup")
	}
	data, _ := Export([]string{
		"vless://00000000-0000-4000-8000-000000000000@203.0.113.1:443?type=xhttp&security=tls#x",
		"socks://u:p@203.0.113.1:1080#ok",
	}, nil)
	res, err := Import(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "XHTTP") {
		t.Fatalf("XHTTP must be explicit error, rest imported: %+v", res)
	}
}

func TestManualGroupsRoundTripAndOldFormat(t *testing.T) {
	data, err := ExportAll(
		[]string{"socks://u:p@203.0.113.1:1080#builtin"},
		[]GroupBackup{{Name: "英国", Nodes: []string{
			"socks://u:p@203.0.113.2:9800#UK-SOCKS",
			"vless://00000000-0000-4000-8000-000000000000@203.0.113.2:9753?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&sni=www.apple.com&flow=xtls-rprx-vision#UK-Vision",
		}}},
		[]GroupBackup{{Name: "机场", URL: "https://example.com/sub", Nodes: []string{"socks://u:p@203.0.113.3:1080#jp"}}},
	)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Import(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 1 || len(res.ManualGroups) != 1 ||
		res.ManualGroups[0].Name != "英国" || len(res.ManualGroups[0].Nodes) != 2 ||
		len(res.Groups) != 1 || len(res.Groups[0].Nodes) != 1 ||
		len(res.Subscriptions) != 1 {
		t.Fatalf("manual group round trip wrong: %+v", res)
	}
	// Old backup (no manualGroups field): flat nodes still import.
	old := []byte(`{"version":2,"nodes":["socks://u:p@203.0.113.1:1080#old"],"subscriptions":[],"groups":[{"name":"机场","url":"https://example.com/sub","nodes":["socks://u:p@203.0.113.3:1080#jp"]}]}`)
	res, err = Import(old)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Nodes) != 1 || len(res.ManualGroups) != 0 || len(res.Groups) != 1 {
		t.Fatalf("old backup import wrong: %+v", res)
	}
}
