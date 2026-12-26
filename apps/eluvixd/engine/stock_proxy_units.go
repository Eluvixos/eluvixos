package engine

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Stock caddy/nginx unit conflicts (lab 2026-12-15): the
// identity-aware-proxy plugin installs the distro caddy package,
// whose stock caddy.service auto-starts on :80 and blocks the
// daemon-managed IAP caddy (a child process, not a unit) from
// binding :80/:443 — decknexus enable failed and, on .100, the
// reverse-proxy-waf stock nginx default site held :80 and drove
// an apply/rollback loop. The daemon caddy is the only caddy that
// may run; nginx may run only with EluvixOS's conf.d, never the
// distro default site.

var (
	// stockUnitRunner runs systemctl for stock-unit management;
	// tests substitute a recorder.
	stockUnitRunner = func(args ...string) error {
		return exec.Command("systemctl", args...).Run()
	}
	// nginxSitesEnabledDir is a variable so tests can redirect it.
	nginxSitesEnabledDir = "/etc/nginx/sites-enabled"
)

// MaskStockCaddyUnit masks and stops the distro caddy.service so it
// can never hold :80/:443 against the daemon IAP caddy. A missing
// unit or missing systemctl is not an error; a unit that stays
// active after the mask attempt is.
func MaskStockCaddyUnit() error {
	if !systemctlAvailable() {
		return nil
	}
	if err := stockUnitRunner("--no-ask-password", "mask", "--now", "caddy.service"); err != nil {
		if isSystemdServiceActive("caddy.service") {
			return fmt.Errorf("stock caddy.service is still active and holding :80/:443 against the daemon IAP caddy (mask failed: %w)", err)
		}
		log.Printf("[IAP] mask stock caddy.service: %v (unit inactive, continuing)", err)
	}
	return nil
}

// RemoveStockNginxDefaultSite removes the distro default site
// symlink (sites-enabled/default -> sites-available/default),
// which binds :80 and conflicts with the daemon IAP caddy and
// with reverse-proxy-waf's own listeners. A regular file (operator
// customization) is left alone. Reports whether anything was
// removed.
func RemoveStockNginxDefaultSite() (bool, error) {
	path := filepath.Join(nginxSitesEnabledDir, "default")
	fi, err := os.Lstat(path)
	if err != nil {
		return false, nil
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		return false, nil
	}
	target, err := os.Readlink(path)
	if err != nil {
		return false, err
	}
	if filepath.Base(target) != "default" || !strings.Contains(filepath.ToSlash(target), "sites-available") {
		return false, nil
	}
	if err := os.Remove(path); err != nil {
		return false, fmt.Errorf("remove stock nginx default site %s: %w", path, err)
	}
	log.Printf("[IAP] removed stock nginx default site %s (held :80 against the daemon caddy)", path)
	return true, nil
}

// reconcileStockProxyUnits clears stock-unit port conflicts before
// the daemon IAP caddy starts: mask stock caddy, drop the stock
// nginx default site, and reload nginx if it is running so :80 is
// actually freed (reverse-proxy-waf's conf.d listeners survive).
func reconcileStockProxyUnits() error {
	if err := MaskStockCaddyUnit(); err != nil {
		return err
	}
	removed, err := RemoveStockNginxDefaultSite()
	if err != nil {
		return err
	}
	if removed && systemctlAvailable() && isSystemdServiceActive("nginx.service") {
		if err := stockUnitRunner("--no-ask-password", "reload", "nginx.service"); err != nil {
			log.Printf("[IAP] reload nginx after default-site removal: %v", err)
		}
	}
	return nil
}
