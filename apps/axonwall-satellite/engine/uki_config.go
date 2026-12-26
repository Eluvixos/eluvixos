package engine

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

var (
	ukiIfaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	ukiCommentRe   = regexp.MustCompile(`^[a-zA-Z0-9 _.:/-]{0,64}$`)
)

// UkiPortForwardRule declares a WAN-to-LAN DNAT port forward compiled natively in Go.
type UkiPortForwardRule struct {
	Proto      string `json:"proto"`
	WanPort    int    `json:"wanPort"`
	TargetIP   string `json:"targetIp"`
	TargetPort int    `json:"targetPort"`
	Comment    string `json:"comment,omitempty"`
}

// UkiFilterRule declares an explicit stateful filter rule compiled natively in Go.
type UkiFilterRule struct {
	Action       string `json:"action"` // "accept" | "drop" | "reject"
	InInterface  string `json:"inInterface,omitempty"`
	OutInterface string `json:"outInterface,omitempty"`
	Proto        string `json:"proto,omitempty"`
	SrcCIDR      string `json:"srcCidr,omitempty"`
	DstCIDR      string `json:"dstCidr,omitempty"`
	DstPort      int    `json:"dstPort,omitempty"`
	Comment      string `json:"comment,omitempty"`
}

// UkiIPv6AllowRule permits inbound IPv6 traffic toward an internal host or prefix.
type UkiIPv6AllowRule struct {
	Proto      string `json:"proto"`
	DstCIDR    string `json:"dstCidr,omitempty"`
	DstPort    int    `json:"dstPort"`
	Comment    string `json:"comment,omitempty"`
}

// UkiCompanionsToggle reconciles embedded static companion daemons.
type UkiCompanionsToggle struct {
	Enable  []string `json:"enable,omitempty"`
	Disable []string `json:"disable,omitempty"`
}

// UkiFirewallSpec holds high-level declarative firewall and NAT configuration.
type UkiFirewallSpec struct {
	DefaultForwardPolicy string               `json:"defaultForwardPolicy,omitempty"` // "drop" (default) | "accept"
	Masquerade           *bool                `json:"masquerade,omitempty"`
	AllowLanToWan        *bool                `json:"allowLanToWan,omitempty"`
	APIAllowCIDRs        []string             `json:"apiAllowCidrs,omitempty"`
	PortForwards         []UkiPortForwardRule `json:"portForwards,omitempty"`
	Rules                []UkiFilterRule      `json:"rules,omitempty"`
	IPv6Allow            []UkiIPv6AllowRule   `json:"ipv6Allow,omitempty"`
}

// UkiDesiredConfig is the self-contained declarative configuration accepted by the
// standalone Axonwall UKI API (PUT /api/v1/config and POST /api/v1/config/compile).
type UkiDesiredConfig struct {
	WanInterface      string              `json:"wanInterface,omitempty"`
	LanInterface      string              `json:"lanInterface,omitempty"`
	MgmtInterface     string              `json:"mgmtInterface,omitempty"`
	Interfaces        []EdgeInterfaceSpec `json:"interfaces,omitempty"`
	Routes            []EdgeRouteSpec     `json:"routes,omitempty"`
	Firewall          UkiFirewallSpec     `json:"firewall,omitempty"`
	PortForwards      []UkiPortForwardRule `json:"portForwards,omitempty"`
	WireGuard         *WireGuardConfig    `json:"wireguard,omitempty"`
	Vrrp              *EdgeVrrpSpec       `json:"vrrp,omitempty"`
	Companions        *UkiCompanionsToggle `json:"companions,omitempty"`
	Harvester         *HarvesterConfig    `json:"harvester,omitempty"`
	EdgeVault         *EdgeVaultPolicy    `json:"edgeVault,omitempty"`
	RawNftOverride    string              `json:"rawNftOverride,omitempty"`
	ConfirmTimeoutSec int                 `json:"confirmTimeoutSec,omitempty"`
}

func validateIfaceName(field, name string) error {
	clean := strings.TrimSpace(name)
	if clean == "" {
		return nil
	}
	if !ukiIfaceNameRe.MatchString(clean) || strings.Contains(clean, "..") {
		return fmt.Errorf("invalid %s interface name %q", field, name)
	}
	return nil
}

func validateProto(proto string, allowEmpty bool) (string, error) {
	p := strings.ToLower(strings.TrimSpace(proto))
	if p == "" && allowEmpty {
		return "", nil
	}
	switch p {
	case "tcp", "udp", "icmp", "icmpv6":
		return p, nil
	default:
		return "", fmt.Errorf("invalid protocol %q (expected tcp, udp, icmp, or icmpv6)", proto)
	}
}

func validatePort(field string, port int, allowZero bool) error {
	if port == 0 && allowZero {
		return nil
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid %s port %d (must be 1..65535)", field, port)
	}
	return nil
}

func validateIPOrCIDR(field, val string) (isIPv6 bool, normalized string, err error) {
	clean := strings.TrimSpace(val)
	if clean == "" {
		return false, "", nil
	}
	if ip := net.ParseIP(clean); ip != nil {
		return ip.To4() == nil, ip.String(), nil
	}
	ip, _, parseErr := net.ParseCIDR(clean)
	if parseErr != nil {
		return false, "", fmt.Errorf("invalid %s IP/CIDR %q", field, val)
	}
	return ip.To4() == nil, clean, nil
}

func validateComment(comment string) (string, error) {
	clean := strings.TrimSpace(comment)
	if !ukiCommentRe.MatchString(clean) {
		return "", fmt.Errorf("invalid comment %q (allowed: alphanumeric, space, _.:/- up to 64 chars)", comment)
	}
	return clean, nil
}

// ValidateUkiDesiredConfig strictly validates all identifiers, addresses, ports, and comments.
func ValidateUkiDesiredConfig(cfg UkiDesiredConfig) error {
	if err := validateIfaceName("wanInterface", cfg.WanInterface); err != nil {
		return err
	}
	if err := validateIfaceName("lanInterface", cfg.LanInterface); err != nil {
		return err
	}
	if err := validateIfaceName("mgmtInterface", cfg.MgmtInterface); err != nil {
		return err
	}
	if pol := strings.ToLower(strings.TrimSpace(cfg.Firewall.DefaultForwardPolicy)); pol != "" && pol != "drop" && pol != "accept" {
		return fmt.Errorf("invalid firewall.defaultForwardPolicy %q", cfg.Firewall.DefaultForwardPolicy)
	}
	for _, cidr := range cfg.Firewall.APIAllowCIDRs {
		if _, _, err := validateIPOrCIDR("firewall.apiAllowCidrs", cidr); err != nil {
			return err
		}
	}
	allPFs := append(append([]UkiPortForwardRule(nil), cfg.Firewall.PortForwards...), cfg.PortForwards...)
	for i, pf := range allPFs {
		if err := validatePortForward(i, pf); err != nil {
			return err
		}
	}
	for i, rule := range cfg.Firewall.Rules {
		if err := validateFilterRule(i, rule); err != nil {
			return err
		}
	}
	for i, v6 := range cfg.Firewall.IPv6Allow {
		if _, err := validateProto(v6.Proto, false); err != nil {
			return fmt.Errorf("ipv6Allow[%d]: %w", i, err)
		}
		if err := validatePort("ipv6Allow.dstPort", v6.DstPort, false); err != nil {
			return err
		}
		if _, _, err := validateIPOrCIDR("ipv6Allow.dstCidr", v6.DstCIDR); err != nil {
			return err
		}
		if _, err := validateComment(v6.Comment); err != nil {
			return err
		}
	}
	if cfg.EdgeVault != nil {
		if err := ValidateEdgeVaultPolicy(*cfg.EdgeVault); err != nil {
			return err
		}
	}
	if cfg.ConfirmTimeoutSec < 0 || cfg.ConfirmTimeoutSec > 600 {
		return fmt.Errorf("confirmTimeoutSec must be between 0 and 600")
	}
	return nil
}

func validatePortForward(idx int, pf UkiPortForwardRule) error {
	p, err := validateProto(pf.Proto, false)
	if err != nil || (p != "tcp" && p != "udp") {
		return fmt.Errorf("portForwards[%d]: invalid proto %q (expected tcp or udp)", idx, pf.Proto)
	}
	if err := validatePort("wanPort", pf.WanPort, false); err != nil {
		return fmt.Errorf("portForwards[%d]: %w", idx, err)
	}
	if err := validatePort("targetPort", pf.TargetPort, false); err != nil {
		return fmt.Errorf("portForwards[%d]: %w", idx, err)
	}
	ip := net.ParseIP(strings.TrimSpace(pf.TargetIP))
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("portForwards[%d]: targetIp %q must be a valid IPv4 address", idx, pf.TargetIP)
	}
	_, err = validateComment(pf.Comment)
	return err
}

func validateFilterRule(idx int, rule UkiFilterRule) error {
	switch strings.ToLower(strings.TrimSpace(rule.Action)) {
	case "accept", "drop", "reject":
	default:
		return fmt.Errorf("rules[%d]: invalid action %q", idx, rule.Action)
	}
	if err := validateIfaceName("rules.inInterface", rule.InInterface); err != nil {
		return err
	}
	if err := validateIfaceName("rules.outInterface", rule.OutInterface); err != nil {
		return err
	}
	if _, err := validateProto(rule.Proto, true); err != nil {
		return fmt.Errorf("rules[%d]: %w", idx, err)
	}
	if err := validatePort("rules.dstPort", rule.DstPort, true); err != nil {
		return err
	}
	if _, _, err := validateIPOrCIDR("rules.srcCidr", rule.SrcCIDR); err != nil {
		return err
	}
	if _, _, err := validateIPOrCIDR("rules.dstCidr", rule.DstCIDR); err != nil {
		return err
	}
	_, err := validateComment(rule.Comment)
	return err
}

// CompileUkiFirewallNft compiles a validated UkiDesiredConfig into a deterministic
// table inet axonwall script compatible with the pure-Go NETLINK_NETFILTER compiler.
func CompileUkiFirewallNft(cfg UkiDesiredConfig, apiListenPort int) (string, error) {
	if err := ValidateUkiDesiredConfig(cfg); err != nil {
		return "", err
	}
	wan := strings.TrimSpace(cfg.WanInterface)
	lan := strings.TrimSpace(cfg.LanInterface)
	mgmt := strings.TrimSpace(cfg.MgmtInterface)
	fwdPol := strings.ToLower(strings.TrimSpace(cfg.Firewall.DefaultForwardPolicy))
	if fwdPol == "" {
		fwdPol = "drop"
	}
	masq := wan != "" && (cfg.Firewall.Masquerade == nil || *cfg.Firewall.Masquerade)
	allowLanWan := wan != "" && lan != "" && (cfg.Firewall.AllowLanToWan == nil || *cfg.Firewall.AllowLanToWan)
	pfs := append(append([]UkiPortForwardRule(nil), cfg.Firewall.PortForwards...), cfg.PortForwards...)

	var b strings.Builder
	writeNftHeader(&b)
	writeNftInputChain(&b, wan, lan, mgmt, apiListenPort, cfg.Firewall.APIAllowCIDRs)
	writeNftForwardChain(&b, wan, lan, fwdPol, allowLanWan, pfs, cfg.Firewall.Rules, cfg.Firewall.IPv6Allow)
	b.WriteString("  chain output {\n    type filter hook output priority filter; policy accept;\n  }\n\n")
	writeNftNatChains(&b, wan, masq, pfs)
	b.WriteString("}\n")
	return b.String(), nil
}

func writeNftHeader(b *strings.Builder) {
	b.WriteString("#!/usr/sbin/nft -f\n")
	b.WriteString("# Compiled natively by Axonwall UKI (pure-Go declarative compiler)\n")
	b.WriteString("flush ruleset\n\n")
	b.WriteString("table inet axonwall {\n")
	b.WriteString("  set blocked_ips {\n    type ipv4_addr;\n    flags interval;\n  }\n")
	b.WriteString("  set blocked_ips6 {\n    type ipv6_addr;\n    flags interval;\n  }\n")
	b.WriteString("  set blocked_macs {\n    type ether_addr;\n  }\n\n")
}

func writeNftInputChain(b *strings.Builder, wan, lan, mgmt string, apiPort int, apiAllowCIDRs []string) {
	b.WriteString("  chain input {\n")
	b.WriteString("    type filter hook input priority filter; policy drop;\n")
	b.WriteString("    ip saddr @blocked_ips drop\n")
	b.WriteString("    ip6 saddr @blocked_ips6 drop\n")
	b.WriteString("    ether saddr @blocked_macs drop\n")
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    ct state invalid drop\n")
	b.WriteString("    iif \"lo\" accept\n")
	b.WriteString("    meta l4proto ipv6-icmp accept\n")
	b.WriteString("    udp sport 67 udp dport 68 accept comment \"allow-dhcpv4\"\n")
	if lan != "" {
		fmt.Fprintf(b, "    iifname \"%s\" accept comment \"allow-lan-input\"\n", lan)
	}
	if mgmt != "" && mgmt != lan {
		fmt.Fprintf(b, "    iifname \"%s\" accept comment \"allow-mgmt-input\"\n", mgmt)
	}
	if apiPort > 0 {
		for _, cidr := range apiAllowCIDRs {
			isV6, norm, err := validateIPOrCIDR("apiAllowCidrs", cidr)
			if err != nil || norm == "" {
				continue
			}
			fam := "ip"
			if isV6 {
				fam = "ip6"
			}
			fmt.Fprintf(b, "    %s saddr %s tcp dport %d accept comment \"allow-uki-api\"\n", fam, norm, apiPort)
		}
		if wan == "" && lan == "" && mgmt == "" {
			fmt.Fprintf(b, "    tcp dport %d accept comment \"allow-uki-api-local\"\n", apiPort)
		}
	}
	b.WriteString("  }\n\n")
}

func writeNftForwardChain(
	b *strings.Builder,
	wan, lan, fwdPol string,
	allowLanWan bool,
	pfs []UkiPortForwardRule,
	rules []UkiFilterRule,
	v6Allow []UkiIPv6AllowRule,
) {
	fmt.Fprintf(b, "  chain forward {\n    type filter hook forward priority filter; policy %s;\n", fwdPol)
	b.WriteString("    ct state established,related accept\n")
	b.WriteString("    ct state invalid drop\n")
	b.WriteString("    ip saddr @blocked_ips drop\n")
	b.WriteString("    ip6 saddr @blocked_ips6 drop\n")
	b.WriteString("    ether saddr @blocked_macs drop\n")
	if allowLanWan {
		fmt.Fprintf(b, "    iifname \"%s\" oifname \"%s\" accept comment \"allow-lan-to-wan\"\n", lan, wan)
	}
	for _, pf := range pfs {
		proto := strings.ToLower(strings.TrimSpace(pf.Proto))
		cmt := sanitizeNftComment(pf.Comment, fmt.Sprintf("pf-%d", pf.WanPort))
		fmt.Fprintf(b, "    ip daddr %s %s dport %d accept comment \"%s\"\n", pf.TargetIP, proto, pf.TargetPort, cmt)
	}
	for _, r := range rules {
		writeFilterRuleLine(b, r)
	}
	for _, v6 := range v6Allow {
		proto := strings.ToLower(strings.TrimSpace(v6.Proto))
		cmt := sanitizeNftComment(v6.Comment, fmt.Sprintf("v6-%d", v6.DstPort))
		dstPart := ""
		if strings.TrimSpace(v6.DstCIDR) != "" {
			dstPart = fmt.Sprintf("ip6 daddr %s ", strings.TrimSpace(v6.DstCIDR))
		}
		fmt.Fprintf(b, "    %s%s dport %d accept comment \"%s\"\n", dstPart, proto, v6.DstPort, cmt)
	}
	b.WriteString("  }\n\n")
}

func writeFilterRuleLine(b *strings.Builder, r UkiFilterRule) {
	var parts []string
	if in := strings.TrimSpace(r.InInterface); in != "" {
		parts = append(parts, fmt.Sprintf("iifname \"%s\"", in))
	}
	if out := strings.TrimSpace(r.OutInterface); out != "" {
		parts = append(parts, fmt.Sprintf("oifname \"%s\"", out))
	}
	if src := strings.TrimSpace(r.SrcCIDR); src != "" {
		if isV6, norm, err := validateIPOrCIDR("src", src); err == nil && norm != "" {
			fam := "ip"
			if isV6 {
				fam = "ip6"
			}
			parts = append(parts, fmt.Sprintf("%s saddr %s", fam, norm))
		}
	}
	if dst := strings.TrimSpace(r.DstCIDR); dst != "" {
		if isV6, norm, err := validateIPOrCIDR("dst", dst); err == nil && norm != "" {
			fam := "ip"
			if isV6 {
				fam = "ip6"
			}
			parts = append(parts, fmt.Sprintf("%s daddr %s", fam, norm))
		}
	}
	if proto := strings.ToLower(strings.TrimSpace(r.Proto)); proto != "" {
		if r.DstPort > 0 && (proto == "tcp" || proto == "udp") {
			parts = append(parts, fmt.Sprintf("%s dport %d", proto, r.DstPort))
		} else {
			parts = append(parts, fmt.Sprintf("meta l4proto %s", proto))
		}
	}
	parts = append(parts, strings.ToLower(strings.TrimSpace(r.Action)))
	if cmt := strings.TrimSpace(r.Comment); cmt != "" {
		parts = append(parts, fmt.Sprintf("comment \"%s\"", sanitizeNftComment(cmt, "rule")))
	}
	fmt.Fprintf(b, "    %s\n", strings.Join(parts, " "))
}

func writeNftNatChains(b *strings.Builder, wan string, masq bool, pfs []UkiPortForwardRule) {
	if len(pfs) > 0 {
		b.WriteString("  chain prerouting {\n    type nat hook prerouting priority dstnat; policy accept;\n")
		for _, pf := range pfs {
			proto := strings.ToLower(strings.TrimSpace(pf.Proto))
			inPart := ""
			if wan != "" {
				inPart = fmt.Sprintf("iifname \"%s\" ", wan)
			}
			fmt.Fprintf(b, "    %s%s dport %d dnat ip to %s:%d\n", inPart, proto, pf.WanPort, pf.TargetIP, pf.TargetPort)
		}
		b.WriteString("  }\n\n")
	}
	if masq && wan != "" {
		b.WriteString("  chain postrouting {\n    type nat hook postrouting priority srcnat; policy accept;\n")
		fmt.Fprintf(b, "    oifname \"%s\" masquerade\n", wan)
		b.WriteString("  }\n")
	}
}

func sanitizeNftComment(raw, fallback string) string {
	clean := strings.TrimSpace(raw)
	if clean == "" || !ukiCommentRe.MatchString(clean) {
		return fallback
	}
	return clean
}
