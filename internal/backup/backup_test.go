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
