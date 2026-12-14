package engine

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const fail2banCmdTimeout = 10 * time.Second

var fail2banJailRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

// Fail2banJailStatus holds live counters and banned IPs for a single Fail2ban jail.
type Fail2banJailStatus struct {
	Name            string   `json:"name"`
	CurrentlyFailed int      `json:"currentlyFailed"`
	TotalFailed     int      `json:"totalFailed"`
	CurrentlyBanned int      `json:"currentlyBanned"`
	TotalBanned     int      `json:"totalBanned"`
	BannedIPs       []string `json:"bannedIps"`
}

// Fail2banStatus represents the live runtime status of fail2ban.service.
type Fail2banStatus struct {
	Installed   bool                 `json:"installed"`
	Running     bool                 `json:"running"`
	ActiveJails []string             `json:"activeJails"`
	Jails       []Fail2banJailStatus `json:"jails"`
	TotalBanned int                  `json:"totalBanned"`
	Error       string               `json:"error,omitempty"`
}

// ValidateFail2banJail ensures jail names cannot inject flags or path traversal.
func ValidateFail2banJail(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if !fail2banJailRe.MatchString(clean) {
		return "", fmt.Errorf("invalid fail2ban jail name %q", raw)
	}
	return clean, nil
}

// ValidateFail2banIP ensures ban/unban targets are valid IP addresses or CIDR prefixes.
func ValidateFail2banIP(raw string) (string, error) {
	clean := strings.TrimSpace(raw)
	if clean == "" || strings.HasPrefix(clean, "-") {
		return "", fmt.Errorf("invalid IP address %q", raw)
	}
	if addr, err := netip.ParseAddr(clean); err == nil {
		return addr.String(), nil
	}
	if pfx, err := netip.ParsePrefix(clean); err == nil {
		return pfx.String(), nil
	}
	return "", fmt.Errorf("invalid IP or CIDR target %q", raw)
}

// ParseFail2banStatus parses `fail2ban-client status` output into an ordered list of jail names.
func ParseFail2banStatus(raw string) []string {
	var jails []string
	for _, line := range strings.Split(raw, "\n") {
		idx := strings.Index(line, "Jail list:")
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[idx+len("Jail list:"):])
		if rest == "" {
			return nil
		}
		for _, part := range strings.Split(rest, ",") {
			clean := strings.TrimSpace(part)
			if clean != "" {
				jails = append(jails, clean)
			}
		}
	}
	return jails
}

// ParseFail2banJailStatus parses `fail2ban-client status <jail>` output.
func ParseFail2banJailStatus(jail, raw string) Fail2banJailStatus {
	out := Fail2banJailStatus{
		Name:      jail,
		BannedIPs: []string{},
	}
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.Contains(trimmed, "Currently failed:"):
			if v, ok := parseTrailingInt(trimmed, "Currently failed:"); ok {
				out.CurrentlyFailed = v
			}
		case strings.Contains(trimmed, "Total failed:"):
			if v, ok := parseTrailingInt(trimmed, "Total failed:"); ok {
				out.TotalFailed = v
			}
		case strings.Contains(trimmed, "Currently banned:"):
			if v, ok := parseTrailingInt(trimmed, "Currently banned:"); ok {
				out.CurrentlyBanned = v
			}
		case strings.Contains(trimmed, "Total banned:"):
			if v, ok := parseTrailingInt(trimmed, "Total banned:"); ok {
				out.TotalBanned = v
			}
		case strings.Contains(trimmed, "Banned IP list:"):
			idx := strings.Index(trimmed, "Banned IP list:")
			rest := strings.TrimSpace(trimmed[idx+len("Banned IP list:"):])
			for _, ip := range strings.Fields(rest) {
				if ip != "" {
					out.BannedIPs = append(out.BannedIPs, ip)
				}
			}
		}
	}
	return out
}

func parseTrailingInt(line, prefix string) (int, bool) {
	idx := strings.Index(line, prefix)
	if idx < 0 {
		return 0, false
	}
	valStr := strings.TrimSpace(line[idx+len(prefix):])
	n, err := strconv.Atoi(valStr)
	if err != nil {
		return 0, false
	}
	return n, true
}

// GetFail2banStatus inspects live Fail2ban jails via fail2ban-client (graceful when offline).
func GetFail2banStatus(ctx context.Context) Fail2banStatus {
	res := Fail2banStatus{
		ActiveJails: []string{},
		Jails:       []Fail2banJailStatus{},
	}
	bin, err := exec.LookPath("fail2ban-client")
	if err != nil || bin == "" {
		res.Error = "fail2ban-client binary not installed"
		return res
	}
	res.Installed = true

	qCtx, cancel := context.WithTimeout(ctx, fail2banCmdTimeout)
	defer cancel()

	out, runErr := exec.CommandContext(qCtx, bin, "status").CombinedOutput()
	if runErr != nil {
		res.Error = fmt.Sprintf("fail2ban service is not running: %s", strings.TrimSpace(string(out)))
		return res
	}

	res.Running = true
	jails := ParseFail2banStatus(string(out))
	if jails != nil {
		res.ActiveJails = jails
	}

	for _, j := range jails {
		safeJail, jErr := ValidateFail2banJail(j)
		if jErr != nil {
			continue
		}
		jOut, jRunErr := exec.CommandContext(qCtx, bin, "status", safeJail).CombinedOutput()
		if jRunErr != nil {
			continue
		}
		parsed := ParseFail2banJailStatus(safeJail, string(jOut))
		res.Jails = append(res.Jails, parsed)
		res.TotalBanned += parsed.CurrentlyBanned
	}

	return res
}

// BanFail2banIP bans a validated IP/CIDR inside the specified Fail2ban jail.
func BanFail2banIP(ctx context.Context, jail, ip string) error {
	safeJail, err := ValidateFail2banJail(jail)
	if err != nil {
		return err
	}
	safeIP, err := ValidateFail2banIP(ip)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath("fail2ban-client")
	if err != nil || bin == "" {
		return fmt.Errorf("fail2ban-client binary not installed")
	}
	qCtx, cancel := context.WithTimeout(ctx, fail2banCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(qCtx, bin, "set", safeJail, "banip", safeIP).CombinedOutput()
	if err != nil {
		return fmt.Errorf("fail2ban banip failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UnbanFail2banIP unbans a validated IP/CIDR inside the specified Fail2ban jail.
func UnbanFail2banIP(ctx context.Context, jail, ip string) error {
	safeJail, err := ValidateFail2banJail(jail)
	if err != nil {
		return err
	}
	safeIP, err := ValidateFail2banIP(ip)
	if err != nil {
		return err
	}
	bin, err := exec.LookPath("fail2ban-client")
	if err != nil || bin == "" {
		return fmt.Errorf("fail2ban-client binary not installed")
	}
	qCtx, cancel := context.WithTimeout(ctx, fail2banCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(qCtx, bin, "set", safeJail, "unbanip", safeIP).CombinedOutput()
	if err != nil {
		return fmt.Errorf("fail2ban unbanip failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
