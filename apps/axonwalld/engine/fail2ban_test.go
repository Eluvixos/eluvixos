package engine

import (
	"reflect"
	"testing"
)

func TestParseFail2banStatusAndJail(t *testing.T) {
	statusOut := `Status
|- Number of jail:      3
\` + "`" + `- Jail list:           sshd, axonwall-console, recidive`

	jails := ParseFail2banStatus(statusOut)
	wantJails := []string{"sshd", "axonwall-console", "recidive"}
	if !reflect.DeepEqual(jails, wantJails) {
		t.Fatalf("ParseFail2banStatus = %v, want %v", jails, wantJails)
	}

	jailOut := `Status for the jail: sshd
|- Filter
|  |- Currently failed: 2
|  |- Total failed:     19
|  \` + "`" + `- Journal matches:  _SYSTEMD_UNIT=ssh.service + _COMM=sshd
\` + "`" + `- Actions
   |- Currently banned: 2
   |- Total banned:     7
   \` + "`" + `- Banned IP list:   203.0.113.10 2001:db8::5`

	parsed := ParseFail2banJailStatus("sshd", jailOut)
	if parsed.Name != "sshd" || parsed.CurrentlyFailed != 2 || parsed.TotalFailed != 19 ||
		parsed.CurrentlyBanned != 2 || parsed.TotalBanned != 7 {
		t.Fatalf("unexpected jail counters: %+v", parsed)
	}
	wantIPs := []string{"203.0.113.10", "2001:db8::5"}
	if !reflect.DeepEqual(parsed.BannedIPs, wantIPs) {
		t.Fatalf("BannedIPs = %v, want %v", parsed.BannedIPs, wantIPs)
	}
}

func TestValidateFail2banInputs(t *testing.T) {
	if _, err := ValidateFail2banJail("axonwall-console"); err != nil {
		t.Fatalf("expected valid jail name, got %v", err)
	}
	for _, badJail := range []string{"", "-exec", "sshd; rm -rf /", "../etc/passwd", "jail with spaces"} {
		if _, err := ValidateFail2banJail(badJail); err == nil {
			t.Fatalf("expected invalid jail error for %q", badJail)
		}
	}

	if ip, err := ValidateFail2banIP("198.51.100.42"); err != nil || ip != "198.51.100.42" {
		t.Fatalf("expected valid IP, got (%q, %v)", ip, err)
	}
	if pfx, err := ValidateFail2banIP("198.51.100.0/24"); err != nil || pfx != "198.51.100.0/24" {
		t.Fatalf("expected valid CIDR, got (%q, %v)", pfx, err)
	}
	for _, badIP := range []string{"", "--all", "1.2.3.4; id", "not-an-ip"} {
		if _, err := ValidateFail2banIP(badIP); err == nil {
			t.Fatalf("expected invalid IP error for %q", badIP)
		}
	}
}
