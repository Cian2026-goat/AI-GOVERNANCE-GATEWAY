package auth

import (
	"strings"
	"testing"
)

func TestNewKeyAndAuthenticate(t *testing.T) {
	k1, l1, err := NewKey("app-1")
	if err != nil {
		t.Fatal(err)
	}
	k2, l2, _ := NewKey("app-2")
	if k1 == k2 || !strings.HasPrefix(k1, "aigw_") || len(k1) < 40 {
		t.Fatalf("keys not random or too short: %q %q", k1, k2)
	}
	if strings.Contains(l1, k1) {
		t.Fatal("the key file line contains the key itself")
	}
	a, err := ParseKeys([]byte("# clients\n" + l1 + "\n\n" + l2 + "\n"))
	if err != nil || a.Clients() != 2 {
		t.Fatalf("ParseKeys: %v", err)
	}
	for _, tc := range []struct {
		name, header, want string
		ok                 bool
	}{
		{"first client", "Bearer " + k1, "app-1", true},
		{"second client", "Bearer " + k2, "app-2", true},
		{"scheme is case-insensitive", "bearer " + k1, "app-1", true},
		{"surrounding spaces", "Bearer   " + k1 + "  ", "app-1", true},
		{"empty header", "", "", false},
		{"no scheme", k1, "", false},
		{"wrong scheme", "Basic " + k1, "", false},
		{"empty token", "Bearer ", "", false},
		{"wrong key", "Bearer " + k1 + "x", "", false},
		{"truncated key", "Bearer " + k1[:len(k1)-1], "", false},
		{"fingerprint instead of key", "Bearer " + strings.Fields(l1)[1], "", false},
		{"client name instead of key", "Bearer app-1", "", false},
		{"very long token", "Bearer " + strings.Repeat("a", 10000), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := a.Authenticate(tc.header)
			if ok != tc.ok || got != tc.want {
				t.Errorf("Authenticate = %q, %v; want %q, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestParseKeysRejects(t *testing.T) {
	_, good, _ := NewKey("app-1")
	sum := strings.Fields(good)[1]
	for name, in := range map[string]string{
		"empty file":          "",
		"only comments":       "# nothing\n\n",
		"one field":           "app-1\n",
		"three fields":        "app-1 " + sum + " extra\n",
		"bad client id":       "App 1 " + sum + "\n",
		"upper-case client":   "App-1 " + sum + "\n",
		"short fingerprint":   "app-1 abcd\n",
		"upper-case hex":      "app-1 " + strings.ToUpper(sum) + "\n",
		"non-hex":             "app-1 " + strings.Repeat("z", 64) + "\n",
		"duplicate client":    good + "\n" + "app-1 " + strings.Repeat("a", 64) + "\n",
		"duplicate key":       good + "\napp-2 " + sum + "\n",
		"file too large":      strings.Repeat("# x\n", MaxKeyFileBytes),
		"fingerprint missing": "app-1 \n",
	} {
		t.Run(name, func(t *testing.T) {
			if a, err := ParseKeys([]byte(in)); err == nil || a != nil {
				t.Errorf("ParseKeys accepted %q", name)
			}
		})
	}
	if _, _, err := NewKey("Bad Name"); err == nil {
		t.Error("NewKey accepted an invalid client id")
	}
}
