package engine

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// CloudInitPayload holds raw configuration blobs retrieved from a Cloud-Init datasource
// (NoCloud cidata, ConfigDrive config-2, QEMU fw_cfg, or Cloud IMDS 169.254.169.254).
type CloudInitPayload struct {
	Datasource    string
	UserData      string
	MetaData      string
	NetworkConfig string
}

// CloudInitWriteFile represents a file entry in a #cloud-config write_files section.
type CloudInitWriteFile struct {
	Path        string
	Content     string
	Encoding    string
	Permissions string
}

func isIMDSDatasource(datasource string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(datasource)), "imds")
}

// MergeCloudInitIntoBootConfig merges parsed Cloud-Init metadata, network-config, and user-data
// into an existing EdgeBootConfig. Values present in Cloud-Init override baked-in UKI defaults,
// except unauthenticated IMDS payloads, which can never supply credential-bearing fields
// (HubURL, ZtpToken, CA/client certs, WireGuard keys — Audit C1) and cannot overwrite
// pre-populated HubURL, ZtpToken, SatelliteID, existing CA/client certs, firewall policy,
// or enable InsecureBootstrap. At most, IMDS may set hostname / network configuration.
func MergeCloudInitIntoBootConfig(base *EdgeBootConfig, payload CloudInitPayload, rootDir string) error {
	if base == nil {
		return fmt.Errorf("nil EdgeBootConfig")
	}
	if rootDir == "" {
		rootDir = "/"
	}
	fromIMDS := isIMDSDatasource(payload.Datasource) || isIMDSDatasource(base.CloudInitSource)

	// 1. Parse meta-data (hostname / instance-id)
	if strings.TrimSpace(payload.MetaData) != "" {
		metaID, metaHost := ParseCloudInitMetaData(payload.MetaData)
		if base.Hostname == "" && metaHost != "" {
			base.Hostname = metaHost
		}
		if base.SatelliteID == "" {
			if metaHost != "" {
				base.SatelliteID = metaHost
			} else if metaID != "" {
				base.SatelliteID = metaID
			}
		}
	}

	// 2. Parse network-config (Cloud-Init v1 physical subnets or v2 Netplan ethernets)
	if strings.TrimSpace(payload.NetworkConfig) != "" {
		ifaces, routes := ParseCloudInitNetworkConfig(payload.NetworkConfig)
		if len(ifaces) > 0 {
			base.Interfaces = mergeInterfaceSpecs(base.Interfaces, ifaces)
		}
		if len(routes) > 0 {
			base.Routes = append(base.Routes, routes...)
		}
	}

	// 3. Parse user-data (#cloud-config YAML, JSON, or AXONWALL_* env lines)
	if strings.TrimSpace(payload.UserData) != "" {
		if err := applyCloudInitUserDataWithOpts(base, payload.UserData, rootDir, fromIMDS); err != nil {
			return err
		}
	}

	return nil
}

// ParseCloudInitMetaData extracts instance-id and local-hostname from JSON or YAML meta-data.
func ParseCloudInitMetaData(raw string) (instanceID string, hostname string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ""
	}

	// Try JSON first (ConfigDrive meta_data.json / OpenStack)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			for _, k := range []string{"instance-id", "instance_id", "uuid"} {
				if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
					instanceID = strings.TrimSpace(v)
					break
				}
			}
			for _, k := range []string{"local-hostname", "local_hostname", "hostname", "name"} {
				if v, ok := obj[k].(string); ok && strings.TrimSpace(v) != "" {
					hostname = strings.TrimSpace(v)
					break
				}
			}
			return sanitizeIdentifier(instanceID), sanitizeIdentifier(hostname)
		}
	}

	// Line-based YAML / key-value parsing (NoCloud meta-data)
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(parts[0]))
		v := unquoteYAML(strings.TrimSpace(parts[1]))
		switch k {
		case "instance-id", "instance_id", "uuid":
			if instanceID == "" {
				instanceID = v
			}
		case "local-hostname", "local_hostname", "hostname":
			if hostname == "" {
				hostname = v
			}
		}
	}

	return sanitizeIdentifier(instanceID), sanitizeIdentifier(hostname)
}

// ApplyCloudInitUserData parses #cloud-config YAML, JSON, or key=value user-data
// and populates EdgeBootConfig as well as writing any provisioned certificates or files.
func ApplyCloudInitUserData(cfg *EdgeBootConfig, raw string, rootDir string) error {
	return applyCloudInitUserDataWithOpts(cfg, raw, rootDir, cfg != nil && isIMDSDatasource(cfg.CloudInitSource))
}

func applyCloudInitUserDataWithOpts(cfg *EdgeBootConfig, raw string, rootDir string, fromIMDS bool) error {
	if rootDir == "" {
		rootDir = "/"
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}

	// Support JSON user-data payloads directly
	if strings.HasPrefix(trimmed, "{") {
		return applyCloudInitJSONWithOpts(cfg, trimmed, rootDir, fromIMDS)
	}

	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")

	var (
		inAxonwallSection         bool
		axonwallIndent            int
		inInterfacesList          bool
		inRoutesList              bool
		inWriteFilesList          bool
		inVrrpSection             bool
		inVrrpVipsList            bool
		vrrpIndent                int
		listSectionIndent         int
		currentBlockKey           string
		currentBlockIndent        int
		currentBlockContentIndent = -1
		currentBlockBuilder       strings.Builder

		curIface     *EdgeInterfaceSpec
		curRoute     *EdgeRouteSpec
		curWriteFile *CloudInitWriteFile
		writeFiles   []CloudInitWriteFile

		caCertPEM     string
		clientCertPEM string
		clientKeyPEM  string
	)

	flushBlockScalar := func() {
		if currentBlockKey == "" {
			return
		}
		content := currentBlockBuilder.String()
		switch currentBlockKey {
		case "ca_cert", "cacert":
			caCertPEM = content
		case "client_cert", "satellite_cert", "cert":
			clientCertPEM = content
		case "client_key", "satellite_key", "key":
			clientKeyPEM = content
		case "write_file_content":
			if curWriteFile != nil {
				curWriteFile.Content = content
			}
		}
		currentBlockKey = ""
		currentBlockContentIndent = -1
		currentBlockBuilder.Reset()
	}

	flushPendingItems := func() {
		if curIface != nil && curIface.Device != "" {
			if curIface.MTU <= 0 {
				curIface.MTU = 1500
			}
			curIface.Enabled = true
			cfg.Interfaces = mergeInterfaceSpecs(cfg.Interfaces, []EdgeInterfaceSpec{*curIface})
			curIface = nil
		}
		if curRoute != nil && curRoute.Destination != "" && curRoute.Gateway != "" {
			cfg.Routes = append(cfg.Routes, *curRoute)
			curRoute = nil
		}
		if curWriteFile != nil && curWriteFile.Path != "" {
			writeFiles = append(writeFiles, *curWriteFile)
			curWriteFile = nil
		}
	}

	for _, rawLine := range lines {
		trimmedLine := strings.TrimSpace(rawLine)
		indent := countLeadingSpaces(rawLine)

		// Handle multiline YAML block scalar (| or >)
		if currentBlockKey != "" {
			if trimmedLine == "" {
				currentBlockBuilder.WriteString("\n")
				continue
			}
			if indent > currentBlockIndent {
				if currentBlockContentIndent < 0 {
					currentBlockContentIndent = indent
				}
				stripLen := currentBlockContentIndent
				if stripLen > indent {
					stripLen = indent
				}
				currentBlockBuilder.WriteString(stripLeadingColumns(rawLine, stripLen) + "\n")
				continue
			}
			flushBlockScalar()
		}

		if trimmedLine == "" || strings.HasPrefix(trimmedLine, "#") {
			continue
		}

		// Check if we exited `axonwall:` section
		if inAxonwallSection && indent <= axonwallIndent && !strings.HasPrefix(trimmedLine, "-") {
			flushPendingItems()
			inAxonwallSection = false
			inInterfacesList = false
			inRoutesList = false
			inVrrpSection = false
			inVrrpVipsList = false
		}

		if inVrrpSection && !strings.HasPrefix(trimmedLine, "-") && indent <= vrrpIndent {
			inVrrpSection = false
			inVrrpVipsList = false
		}

		// Exit any active list section when dedented back to or above the list section header
		// (A-H9, round 2): the old check only closed on indent 0, so a
		// scalar dedented back to the axonwall section's child indent
		// (e.g. `hub:` / `token:` after an `interfaces:` list) was
		// consumed by the list branch and silently dropped.
		if (inInterfacesList || inRoutesList || inWriteFilesList) && !strings.HasPrefix(trimmedLine, "-") && indent <= listSectionIndent {
			flushPendingItems()
			inInterfacesList = false
			inRoutesList = false
			inWriteFilesList = false
		}

		// Top-level or section transitions
		if !strings.HasPrefix(trimmedLine, "-") && strings.HasSuffix(trimmedLine, ":") {
			sectionName := strings.ToLower(strings.TrimSuffix(trimmedLine, ":"))
			flushPendingItems()
			switch sectionName {
			case "axonwall":
				inAxonwallSection = true
				axonwallIndent = indent
				inInterfacesList = false
				inRoutesList = false
				inWriteFilesList = false
				inVrrpSection = false
				inVrrpVipsList = false
				continue
			case "vrrp":
				if !fromIMDS {
					inVrrpSection = true
					vrrpIndent = indent
					inVrrpVipsList = false
					if cfg.Vrrp == nil {
						cfg.Vrrp = &EdgeVrrpSpec{}
					}
				}
				inInterfacesList = false
				inRoutesList = false
				inWriteFilesList = false
				continue
			case "virtual_ips", "virtualips":
				if inVrrpSection && !fromIMDS {
					inVrrpVipsList = true
				}
				continue
			case "interfaces":
				inInterfacesList = true
				inRoutesList = false
				inWriteFilesList = false
				inVrrpSection = false
				inVrrpVipsList = false
				listSectionIndent = indent
				continue
			case "routes":
				inRoutesList = true
				inInterfacesList = false
				inWriteFilesList = false
				inVrrpSection = false
				inVrrpVipsList = false
				listSectionIndent = indent
				continue
			case "write_files":
				inWriteFilesList = true
				inInterfacesList = false
				inRoutesList = false
				inVrrpSection = false
				inVrrpVipsList = false
				listSectionIndent = indent
				continue
			default:
				inInterfacesList = false
				inRoutesList = false
				inWriteFilesList = false
				inVrrpVipsList = false
				continue
			}
		}

		if inVrrpSection && !fromIMDS && cfg.Vrrp != nil {
			if inVrrpVipsList && strings.HasPrefix(trimmedLine, "-") {
				vipVal := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmedLine, "-")))
				if vipVal != "" {
					cfg.Vrrp.VirtualIPs = append(cfg.Vrrp.VirtualIPs, vipVal)
				}
				continue
			}
			inVrrpVipsList = false
			if strings.Contains(trimmedLine, ":") {
				parts := strings.SplitN(trimmedLine, ":", 2)
				vk := strings.ToLower(strings.TrimSpace(parts[0]))
				vv := unquoteYAML(strings.TrimSpace(parts[1]))
				switch vk {
				case "enabled":
					cfg.Vrrp.Enabled = strings.EqualFold(vv, "true") || vv == "1"
				case "vrid":
					if n, err := strconv.Atoi(vv); err == nil {
						cfg.Vrrp.VRID = n
					}
				case "interface", "device", "dev":
					cfg.Vrrp.Interface = vv
				case "priority":
					if n, err := strconv.Atoi(vv); err == nil {
						cfg.Vrrp.Priority = n
					}
				case "nopreempt":
					cfg.Vrrp.NoPreempt = strings.EqualFold(vv, "true") || vv == "1"
				case "advert_int", "advertintsec":
					if n, err := strconv.Atoi(vv); err == nil {
						cfg.Vrrp.AdvertIntSec = n
					}
				case "auth_password", "authpassword", "password":
					cfg.Vrrp.AuthPassword = vv
				}
				continue
			}
		}

		// Handle list items under interfaces:, routes:, or write_files:
		if inInterfacesList {
			if strings.HasPrefix(trimmedLine, "-") {
				flushPendingItems()
				curIface = &EdgeInterfaceSpec{MTU: 1500, Enabled: true}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "-"))
				if rest != "" {
					applyInterfaceKV(curIface, rest)
				}
				continue
			} else if curIface != nil && strings.Contains(trimmedLine, ":") {
				applyInterfaceKV(curIface, trimmedLine)
				continue
			}
		}

		if inRoutesList {
			if strings.HasPrefix(trimmedLine, "-") {
				flushPendingItems()
				curRoute = &EdgeRouteSpec{}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "-"))
				if rest != "" {
					applyRouteKV(curRoute, rest)
				}
				continue
			} else if curRoute != nil && strings.Contains(trimmedLine, ":") {
				applyRouteKV(curRoute, trimmedLine)
				continue
			}
		}

		if inWriteFilesList {
			if strings.HasPrefix(trimmedLine, "-") {
				flushPendingItems()
				curWriteFile = &CloudInitWriteFile{Permissions: "0600"}
				rest := strings.TrimSpace(strings.TrimPrefix(trimmedLine, "-"))
				if rest != "" {
					if isBlock := applyWriteFileKV(curWriteFile, rest); isBlock {
						currentBlockKey = "write_file_content"
						currentBlockIndent = indent
						currentBlockContentIndent = -1
					}
				}
				continue
			} else if curWriteFile != nil && strings.Contains(trimmedLine, ":") {
				if isBlock := applyWriteFileKV(curWriteFile, trimmedLine); isBlock {
					currentBlockKey = "write_file_content"
					currentBlockIndent = indent
					currentBlockContentIndent = -1
				}
				continue
			}
		}

		// Handle key=value or key: value pairs
		var key, val string
		if strings.Contains(trimmedLine, ":") && (!strings.Contains(trimmedLine, "=") || strings.Index(trimmedLine, ":") < strings.Index(trimmedLine, "=")) {
			parts := strings.SplitN(trimmedLine, ":", 2)
			key = strings.ToLower(strings.TrimSpace(parts[0]))
			val = strings.TrimSpace(parts[1])
		} else if strings.Contains(trimmedLine, "=") {
			parts := strings.SplitN(trimmedLine, "=", 2)
			key = strings.ToLower(strings.TrimSpace(parts[0]))
			val = strings.TrimSpace(parts[1])
		} else {
			continue
		}

		if val == "|" || val == "|-" || val == ">" || val == ">-" {
			currentBlockKey = strings.TrimPrefix(strings.TrimPrefix(key, "axonwall."), "axonwall_")
			currentBlockIndent = indent
			currentBlockContentIndent = -1
			continue
		}

		val = unquoteYAML(val)
		applyScalarConfigKVWithOpts(cfg, key, val, fromIMDS)
	}

	flushBlockScalar()
	flushPendingItems()

	// Write any inline certificates through the symlink-safe O_NOFOLLOW helper
	if caCertPEM != "" {
		if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
			Path:        "/etc/axonwall/certs/ca.crt",
			Content:     strings.TrimSpace(caCertPEM) + "\n",
			Permissions: "0600",
		}, rootDir, fromIMDS); err != nil {
			slog.Warn("Skipped cloud-init inline ca_cert write", "error", err)
		}
	}
	if clientCertPEM != "" {
		if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
			Path:        "/etc/axonwall/certs/satellite.crt",
			Content:     strings.TrimSpace(clientCertPEM) + "\n",
			Permissions: "0600",
		}, rootDir, fromIMDS); err != nil {
			slog.Warn("Skipped cloud-init inline client_cert write", "error", err)
		}
	}
	if clientKeyPEM != "" {
		if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
			Path:        "/etc/axonwall/certs/satellite.key",
			Content:     strings.TrimSpace(clientKeyPEM) + "\n",
			Permissions: "0600",
		}, rootDir, fromIMDS); err != nil {
			slog.Warn("Skipped cloud-init inline client_key write", "error", err)
		}
	}

	// Process write_files entries
	for _, wf := range writeFiles {
		if err := writeCloudInitFileWithOpts(cfg, wf, rootDir, fromIMDS); err != nil {
			slog.Warn("Skipped cloud-init write_files entry", "path", wf.Path, "error", err)
		}
	}

	return nil
}

// ParseCloudInitNetworkConfig parses Cloud-Init Networking Config v1 (config: physical)
// and v2 (Netplan ethernets:) into EdgeInterfaceSpec and EdgeRouteSpec slices.
func ParseCloudInitNetworkConfig(raw string) ([]EdgeInterfaceSpec, []EdgeRouteSpec) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}

	// Detect JSON format (OpenStack network_data.json)
	if strings.HasPrefix(trimmed, "{") {
		return parseNetworkConfigJSON(trimmed)
	}

	var (
		ifaces []EdgeInterfaceSpec
		routes []EdgeRouteSpec
	)

	lines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")

	// Detect whether this is v2 (ethernets:) or v1 (config:)
	isV2 := false
	for _, l := range lines {
		tl := strings.TrimSpace(l)
		if tl == "ethernets:" || strings.HasPrefix(tl, "ethernets:") {
			isV2 = true
			break
		}
	}

	if isV2 {
		var (
			inEthernets   bool
			ethIndent     int
			curDev        string
			devIndent     int
			curSpec       *EdgeInterfaceSpec
			inAddresses   bool
			inRoutes      bool
			curRoute      *EdgeRouteSpec
			firstStaticV4 string
			firstStaticV6 string
		)
		// A-M40 (round 2): "routes:" lists under ethernets were
		// silently dropped. A pending route is flushed into the
		// routes slice (with the current device attached) when the
		// list ends, and only complete routes (destination +
		// parseable gateway) are kept.
		flushRoute := func() {
			if curRoute != nil && curRoute.Destination != "" && net.ParseIP(curRoute.Gateway) != nil {
				routes = append(routes, *curRoute)
			}
			curRoute = nil
			inRoutes = false
		}
		flushDev := func() {
			flushRoute()
			if curSpec != nil && curSpec.Device != "" {
				if curSpec.Address == "" && firstStaticV4 != "" {
					curSpec.Address = firstStaticV4
				}
				if curSpec.IPv6Address == "" && firstStaticV6 != "" {
					curSpec.IPv6Address = firstStaticV6
				}
				// A-M40 side note: a device with only "dhcp6:
				// true" used to be dropped entirely. Keep it
				// when it carries IPv6 configuration (mode or
				// address) so the link still comes up.
				if curSpec.Address != "" || curSpec.IPv6Mode != "" || curSpec.IPv6Address != "" {
					if curSpec.Name == "" {
						curSpec.Name = inferInterfaceRole(len(ifaces), curSpec.Gateway != "")
					}
					curSpec.Enabled = true
					if curSpec.MTU <= 0 {
						curSpec.MTU = 1500
					}
					ifaces = append(ifaces, *curSpec)
				}
			}
			curSpec = nil
			firstStaticV4 = ""
			firstStaticV6 = ""
			inAddresses = false
		}

		for _, rawLine := range lines {
			tl := strings.TrimSpace(rawLine)
			if tl == "" || strings.HasPrefix(tl, "#") {
				continue
			}
			indent := countLeadingSpaces(rawLine)

			if tl == "ethernets:" {
				inEthernets = true
				ethIndent = indent
				continue
			}
			if !inEthernets {
				continue
			}
			if indent <= ethIndent {
				flushDev()
				inEthernets = false
				continue
			}

			// New device key under ethernets: (e.g. "  eth0:")
			if strings.HasSuffix(tl, ":") && !strings.HasPrefix(tl, "-") && (curSpec == nil || indent <= devIndent) {
				flushDev()
				curDev = strings.TrimSuffix(tl, ":")
				devIndent = indent
				curSpec = &EdgeInterfaceSpec{
					Device:  curDev,
					MTU:     1500,
					Enabled: true,
				}
				continue
			}

			if curSpec == nil {
				continue
			}

			if tl == "addresses:" {
				inAddresses = true
				continue
			}
			if inAddresses {
				if strings.HasPrefix(tl, "-") {
					addrVal := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(tl, "-")))
					if ip, _, err := net.ParseCIDR(addrVal); err == nil {
						if ip.To4() != nil {
							if firstStaticV4 == "" {
								firstStaticV4 = addrVal
							}
						} else if firstStaticV6 == "" {
							firstStaticV6 = addrVal
						}
					}
					continue
				}
				inAddresses = false
			}

			// A-M40: "routes:" lists under ethernets. A "- to:"
			// item starts a route; deeper "to:"/"via:" lines fill
			// it. Any other device-level key ends the list.
			if tl == "routes:" {
				flushRoute()
				inRoutes = true
				inAddresses = false
				continue
			}
			if inRoutes {
				if strings.HasPrefix(tl, "-") {
					flushRoute()
					curRoute = &EdgeRouteSpec{Device: curDev}
					inRoutes = true
					if rest := strings.TrimSpace(strings.TrimPrefix(tl, "-")); rest != "" {
						applyRouteKV(curRoute, rest)
					}
					continue
				}
				if strings.Contains(tl, ":") {
					k := strings.ToLower(strings.TrimSpace(strings.SplitN(tl, ":", 2)[0]))
					// Route keys keep the list open (applyRouteKV
					// records to/via and ignores the rest); any
					// other device-level key ends it.
					if k == "to" || k == "via" || k == "destination" || k == "gateway" || k == "from" || k == "metric" || k == "table" || k == "on-link" {
						if curRoute != nil {
							applyRouteKV(curRoute, tl)
						}
						continue
					}
				}
				flushRoute()
			}

			if strings.Contains(tl, ":") {
				parts := strings.SplitN(tl, ":", 2)
				k := strings.ToLower(strings.TrimSpace(parts[0]))
				v := unquoteYAML(strings.TrimSpace(parts[1]))
				switch k {
				case "dhcp4":
					if v == "true" || v == "yes" || v == "1" {
						curSpec.Address = "dhcp"
					}
				case "dhcp6":
					// A-M40 side note: a dhcp6-only device was
					// dropped entirely; record the mode so the
					// device survives flushDev.
					if (v == "true" || v == "yes" || v == "1") && curSpec.IPv6Mode == "" {
						curSpec.IPv6Mode = "auto"
					}
				case "gateway6":
					// A-M40 side note: no IPv6 gateway field
					// exists on the spec, so carry it as a
					// default route (the route layer handles
					// IPv6 gateways).
					if ip := net.ParseIP(v); ip != nil && ip.To4() == nil {
						routes = append(routes, EdgeRouteSpec{Destination: "default", Gateway: v, Device: curDev})
					}
				case "addresses":
					// Inline array e.g. addresses: [10.0.0.1/24, 2001:db8::1/64]
					v = strings.Trim(v, "[]")
					for _, item := range strings.Split(v, ",") {
						item = unquoteYAML(strings.TrimSpace(item))
						if ip, _, err := net.ParseCIDR(item); err == nil {
							if ip.To4() != nil {
								if firstStaticV4 == "" {
									firstStaticV4 = item
								}
							} else if firstStaticV6 == "" {
								firstStaticV6 = item
							}
						}
					}
				case "gateway4", "via":
					if net.ParseIP(v) != nil {
						curSpec.Gateway = v
					}
				case "mtu":
					if mtu, err := strconv.Atoi(v); err == nil && mtu >= 576 && mtu <= 9216 {
						curSpec.MTU = mtu
					}
				}
			}
		}
		flushDev()
		return ifaces, routes
	}

	// Cloud-Init v1 networking config (`version: 1`, `config:` list of `type: physical` and `subnets:`)
	var (
		curSpec   *EdgeInterfaceSpec
		inSubnets bool
		curAddr   string
		curMask   string
		curGW     string
		curType   string
		inRoute   bool
		curRoute  *EdgeRouteSpec
	)
	// A-M40 (round 2): "- type: route" entries were discarded
	// (flushV1Spec ran and curSpec was set to nil without recording
	// anything). Capture them as EdgeRouteSpecs.
	flushRouteV1 := func() {
		if curRoute != nil && curRoute.Destination != "" && net.ParseIP(curRoute.Gateway) != nil {
			routes = append(routes, *curRoute)
		}
		curRoute = nil
		inRoute = false
	}
	flushSubnet := func() {
		if curSpec == nil {
			return
		}
		if strings.EqualFold(curType, "dhcp") || strings.EqualFold(curType, "dhcp4") {
			curSpec.Address = "dhcp"
		} else if curAddr != "" {
			if strings.Contains(curAddr, "/") {
				curSpec.Address = curAddr
			} else if curMask != "" {
				if cidr := ipAndMaskToCIDR(curAddr, curMask); cidr != "" {
					curSpec.Address = cidr
				}
			} else {
				curSpec.Address = curAddr + "/24"
			}
		}
		if curGW != "" && net.ParseIP(curGW) != nil {
			curSpec.Gateway = curGW
		}
		curAddr, curMask, curGW, curType = "", "", "", ""
	}
	flushV1Spec := func() {
		flushRouteV1()
		flushSubnet()
		if curSpec != nil && curSpec.Device != "" && curSpec.Address != "" {
			if curSpec.Name == "" {
				curSpec.Name = inferInterfaceRole(len(ifaces), curSpec.Gateway != "")
			}
			ifaces = append(ifaces, *curSpec)
		}
		curSpec = nil
		inSubnets = false
	}

	for _, rawLine := range lines {
		tl := strings.TrimSpace(rawLine)
		if tl == "" || strings.HasPrefix(tl, "#") {
			continue
		}
		if tl == "subnets:" {
			inSubnets = true
			continue
		}
		if strings.HasPrefix(tl, "- type:") {
			typeVal := unquoteYAML(strings.TrimSpace(strings.TrimPrefix(tl, "- type:")))
			if inSubnets && (typeVal == "dhcp" || typeVal == "dhcp4" || typeVal == "static") {
				flushSubnet()
				curType = typeVal
				continue
			}
			flushV1Spec()
			if typeVal == "physical" {
				curSpec = &EdgeInterfaceSpec{MTU: 1500, Enabled: true}
			}
			// A-M40: "- type: route" entries carry destination /
			// gateway keys on the following lines.
			if typeVal == "route" {
				inRoute = true
				curRoute = &EdgeRouteSpec{}
			}
			continue
		}
		// A-M40: route-entry keys (destination/gateway) are parsed
		// even though no physical spec is active.
		if inRoute {
			if strings.Contains(tl, ":") {
				applyRouteKV(curRoute, strings.TrimSpace(strings.TrimPrefix(tl, "-")))
			}
			continue
		}
		if curSpec == nil {
			continue
		}
		if strings.Contains(tl, ":") {
			parts := strings.SplitN(strings.TrimSpace(strings.TrimPrefix(tl, "-")), ":", 2)
			if len(parts) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(parts[0]))
			v := unquoteYAML(strings.TrimSpace(parts[1]))
			if inSubnets {
				switch k {
				case "type":
					curType = v
				case "address", "ip_address":
					curAddr = v
				case "netmask":
					curMask = v
				case "gateway":
					curGW = v
				}
			} else {
				switch k {
				case "name":
					curSpec.Device = v
				case "mtu":
					if mtu, err := strconv.Atoi(v); err == nil && mtu >= 576 && mtu <= 9216 {
						curSpec.MTU = mtu
					}
				}
			}
		}
	}
	flushV1Spec()

	return ifaces, routes
}

// DiscoverLocalCloudInit probes local seed datasources (QEMU fw_cfg and NoCloud/ConfigDrive
// block devices /dev/vd*, /dev/sr*, /dev/sd*, /dev/nvme*) without requiring network access.
func DiscoverLocalCloudInit() (CloudInitPayload, bool) {
	// 1. Check QEMU fw_cfg sysfs (/sys/firmware/qemu_fw_cfg/by_name/...)
	fwCfgCandidates := []string{
		"/sys/firmware/qemu_fw_cfg/by_name/opt/org.axonwall/user-data/raw",
		"/sys/firmware/qemu_fw_cfg/by_name/opt/cloud-init/user-data/raw",
		"/sys/firmware/qemu_fw_cfg/by_name/opt/com.coreos/config/raw",
	}
	for _, p := range fwCfgCandidates {
		if data, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(data)) > 0 {
			meta := readFirstExistingFile("/sys/firmware/qemu_fw_cfg/by_name",
				"opt/org.axonwall/meta-data/raw",
				"opt/cloud-init/meta-data/raw",
			)
			netCfg := readFirstExistingFile("/sys/firmware/qemu_fw_cfg/by_name",
				"opt/org.axonwall/network-config/raw",
				"opt/cloud-init/network-config/raw",
			)
			return CloudInitPayload{
				Datasource:    "qemu-fw-cfg",
				UserData:      string(data),
				MetaData:      meta,
				NetworkConfig: netCfg,
			}, true
		}
	}

	// 2. Scan block devices in /sys/class/block for NoCloud (cidata) or ConfigDrive (config-2)
	entries, err := os.ReadDir("/sys/class/block")
	if err != nil {
		return CloudInitPayload{}, false
	}

	mntDir := "/run/cloud-init-seed"
	_ = os.MkdirAll(mntDir, 0700)
	defer os.Remove(mntDir)

	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "dm-") {
			continue
		}
		devPath := filepath.Join("/dev", name)
		ensureBlockDeviceNode(name, devPath)

		for _, fstype := range []string{"iso9660", "vfat"} {
			if err := syscall.Mount(devPath, mntDir, fstype, syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err != nil {
				continue
			}

			payload, found := readMountedCloudInitSeed(mntDir, fmt.Sprintf("block:%s(%s)", devPath, fstype))
			_ = syscall.Unmount(mntDir, 0)
			if found {
				return payload, true
			}
		}
	}

	return CloudInitPayload{}, false
}

// FetchIMDSCloudInit probes cloud hypervisor HTTP metadata services (AWS
// IMDSv2 only, GCP, and Azure) at baseURL (default "http://169.254.169.254").
// OpenStack user-data is deliberately NOT fetched over HTTP (audit L-15):
// the OpenStack metadata service has no token auth, so only a locally
// mounted ConfigDrive (probed by DiscoverLocalCloudInit) supplies it.
func FetchIMDSCloudInit(ctx context.Context, baseURL string) (CloudInitPayload, bool) {
	if baseURL == "" {
		baseURL = "http://169.254.169.254"
	}
	baseURL = strings.TrimRight(baseURL, "/")

	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. OpenStack user-data over HTTP is NOT fetched here (audit L-15).
	// The OpenStack metadata service has no IMDSv2-style token auth, so
	// an unauthenticated link-local responder could supply user-data
	// that writes /etc/axonwall/ files and network config. OpenStack
	// user-data is accepted only from a locally mounted ConfigDrive
	// (config-2), which DiscoverLocalCloudInit probes before this
	// function is consulted. Log once so an operator can find why HTTP
	// OpenStack metadata is ignored.
	slog.Info("skipping unauthenticated OpenStack IMDS user-data fetch; OpenStack user-data is accepted only from a locally mounted ConfigDrive (audit L-15)")

	// 2. AWS EC2 / Generic IMDSv2 only. Audit C1: there is no IMDSv1
	// fallback — user-data is fetched only with a valid IMDSv2 session
	// token, so a link-local responder that cannot issue one gets nothing.
	var awsHeaders map[string]string
	if tokenReq, err := http.NewRequestWithContext(ctx, http.MethodPut, baseURL+"/latest/api/token", nil); err == nil {
		tokenReq.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
		if resp, err := client.Do(tokenReq); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && len(bytes.TrimSpace(body)) > 0 {
				awsHeaders = map[string]string{
					"X-aws-ec2-metadata-token": strings.TrimSpace(string(body)),
				}
			}
		}
	}
	if awsHeaders == nil {
		// No IMDSv2 token: do not fall back to unauthenticated IMDSv1.
	} else if userData, ok := httpGetString(ctx, client, baseURL+"/latest/user-data", awsHeaders); ok && strings.TrimSpace(userData) != "" {
		instID, _ := httpGetString(ctx, client, baseURL+"/latest/meta-data/instance-id", awsHeaders)
		localHost, _ := httpGetString(ctx, client, baseURL+"/latest/meta-data/local-hostname", awsHeaders)
		metaCombined := fmt.Sprintf("instance-id: %s\nlocal-hostname: %s\n", strings.TrimSpace(instID), strings.TrimSpace(localHost))
		return CloudInitPayload{
			Datasource: "imds-ec2",
			UserData:   userData,
			MetaData:   metaCombined,
		}, true
	}

	// 3. Google Cloud Platform (GCP) Metadata Server
	gcpHeaders := map[string]string{"Metadata-Flavor": "Google"}
	if userData, ok := httpGetString(ctx, client, baseURL+"/computeMetadata/v1/instance/attributes/user-data", gcpHeaders); ok && strings.TrimSpace(userData) != "" {
		instName, _ := httpGetString(ctx, client, baseURL+"/computeMetadata/v1/instance/name", gcpHeaders)
		return CloudInitPayload{
			Datasource: "imds-gcp",
			UserData:   userData,
			MetaData:   fmt.Sprintf("local-hostname: %s\n", strings.TrimSpace(instName)),
		}, true
	}

	// 4. Microsoft Azure IMDS
	azureHeaders := map[string]string{"Metadata": "true"}
	if b64UserData, ok := httpGetString(ctx, client, baseURL+"/metadata/instance/compute/userData?api-version=2021-01-01&format=text", azureHeaders); ok && strings.TrimSpace(b64UserData) != "" {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64UserData)); err == nil && len(decoded) > 0 {
			vmName, _ := httpGetString(ctx, client, baseURL+"/metadata/instance/compute/name?api-version=2021-01-01&format=text", azureHeaders)
			return CloudInitPayload{
				Datasource: "imds-azure",
				UserData:   string(decoded),
				MetaData:   fmt.Sprintf("local-hostname: %s\n", strings.TrimSpace(vmName)),
			}, true
		}
	}

	return CloudInitPayload{}, false
}

// DiscoverPrimaryNIC finds the first non-loopback network interface in /sys/class/net
// (e.g. "eth0", "enp1s0", "ens3") for zero-touch DHCPv4 + IMDS bootstrap when no
// explicit interface list was supplied on the kernel command line or local cidata drive.
func DiscoverPrimaryNIC(sysClassNetDir string) string {
	if sysClassNetDir == "" {
		sysClassNetDir = "/sys/class/net"
	}
	entries, err := os.ReadDir(sysClassNetDir)
	if err != nil {
		return ""
	}
	// Prefer eth0 first if present
	for _, e := range entries {
		if e.Name() == "eth0" {
			return "eth0"
		}
	}
	for _, e := range entries {
		name := e.Name()
		if name == "lo" || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tailscale") ||
			strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br") || strings.HasPrefix(name, "bond") ||
			strings.HasPrefix(name, "sit") || strings.HasPrefix(name, "tun") {
			continue
		}
		return name
	}
	return ""
}

// Helper functions

func readMountedCloudInitSeed(mntDir, sourceLabel string) (CloudInitPayload, bool) {
	// Check NoCloud layout (/user-data, /meta-data, /network-config)
	userData := readFirstExistingFile(mntDir, "user-data", "USER-DATA", "USER_DATA", "user_data")
	metaData := readFirstExistingFile(mntDir, "meta-data", "META-DATA", "META_DATA", "meta_data")
	netConfig := readFirstExistingFile(mntDir, "network-config", "NETWORK-CONFIG", "NETWORK_CONFIG", "network_config")

	if userData != "" || metaData != "" || netConfig != "" {
		return CloudInitPayload{
			Datasource:    "nocloud:" + sourceLabel,
			UserData:      userData,
			MetaData:      metaData,
			NetworkConfig: netConfig,
		}, true
	}

	// Check ConfigDrive v2 layout (/openstack/latest/...)
	osDir := filepath.Join(mntDir, "openstack", "latest")
	osUser := readFirstExistingFile(osDir, "user_data", "USER_DATA")
	osMeta := readFirstExistingFile(osDir, "meta_data.json", "META_DATA.JSON")
	osNet := readFirstExistingFile(osDir, "network_data.json", "NETWORK_DATA.JSON")

	if osUser != "" || osMeta != "" || osNet != "" {
		return CloudInitPayload{
			Datasource:    "configdrive:" + sourceLabel,
			UserData:      osUser,
			MetaData:      osMeta,
			NetworkConfig: osNet,
		}, true
	}

	return CloudInitPayload{}, false
}

func readFirstExistingFile(dir string, names ...string) string {
	for _, name := range names {
		p := filepath.Join(dir, name)
		if data, err := os.ReadFile(p); err == nil && len(bytes.TrimSpace(data)) > 0 {
			return string(data)
		}
	}
	return ""
}

func ensureBlockDeviceNode(devName, devPath string) {
	if _, err := os.Stat(devPath); err == nil {
		return
	}
	devNumBytes, err := os.ReadFile(filepath.Join("/sys/class/block", devName, "dev"))
	if err != nil {
		return
	}
	parts := strings.SplitN(strings.TrimSpace(string(devNumBytes)), ":", 2)
	if len(parts) != 2 {
		return
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return
	}
	dev := int((maj << 8) | (min & 0xff) | ((min & 0xfff00) << 12))
	_ = syscall.Mknod(devPath, syscall.S_IFBLK|0600, dev)
}

func httpGetString(ctx context.Context, client *http.Client, reqURL string, headers map[string]string) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", false
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", false
	}
	return string(body), true
}

func applyScalarConfigKV(cfg *EdgeBootConfig, rawKey, val string) {
	applyScalarConfigKVWithOpts(cfg, rawKey, val, cfg != nil && isIMDSDatasource(cfg.CloudInitSource))
}

func applyScalarConfigKVWithOpts(cfg *EdgeBootConfig, rawKey, val string, fromIMDS bool) {
	if val == "" {
		return
	}
	key := strings.ToLower(strings.TrimSpace(rawKey))
	key = strings.TrimPrefix(key, "export ")
	key = strings.TrimPrefix(key, "axonwall.")
	key = strings.TrimPrefix(key, "axonwall_")

	switch key {
	case "hub", "hub_url", "huburl", "core", "core_url", "controller_url", "controllerurl", "ztp_controller_url":
		// Audit C1: IMDS is unauthenticated plaintext, so it may never
		// supply the hub URL — even on a fresh boot with no pre-populated
		// value. The hub must come from kernel cmdline, CLI flags, or a
		// trusted (non-IMDS) cloud-init datasource.
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set HubURL")
			return
		}
		if strings.EqualFold(val, "standalone") || strings.EqualFold(val, "none") {
			cfg.Standalone = true
			cfg.HubURL = ""
		} else {
			cfg.HubURL = val
		}
	case "api_listen", "apilisten", "api":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set APIListen")
			return
		}
		cfg.APIListen = val
	case "standalone":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set Standalone")
			return
		}
		cfg.Standalone = (val == "1" || strings.EqualFold(val, "true") || strings.EqualFold(val, "yes"))
	case "id", "satellite_id", "satelliteid", "hostname", "fqdn":
		cleanID := sanitizeIdentifier(val)
		if key == "hostname" || key == "fqdn" {
			if fromIMDS && cfg.Hostname != "" {
				slog.Warn("Ignoring IMDS attempt to overwrite pre-populated Hostname")
			} else {
				cfg.Hostname = cleanID
			}
			if cfg.SatelliteID == "" {
				cfg.SatelliteID = cleanID
			}
		} else {
			if fromIMDS && cfg.SatelliteID != "" {
				slog.Warn("Ignoring IMDS attempt to overwrite pre-populated SatelliteID")
				return
			}
			cfg.SatelliteID = cleanID
		}
	case "token", "ztp_token", "ztptoken", "enrollment_token", "enrollmenttoken", "ztp_enrollment_token":
		// Audit C1: IMDS may never supply the ZTP token, even on a fresh
		// boot. The token must come from kernel cmdline, CLI flags, or a
		// trusted (non-IMDS) cloud-init datasource.
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set ZtpToken")
			return
		}
		cfg.ZtpToken = val
	case "sku", "sku_profile", "skuprofile":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set SkuProfile")
			return
		}
		cfg.SkuProfile = val
	case "slot", "uki_slot", "ukislot":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set UkiSlot")
			return
		}
		cfg.UkiSlot = val
	case "companions", "enabled_companions":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set EnabledCompanions")
			return
		}
		for _, item := range strings.Split(val, ",") {
			if clean := strings.TrimSpace(item); clean != "" {
				cfg.EnabledCompanions = append(cfg.EnabledCompanions, clean)
			}
		}
	case "watchdog", "watchdog_sec", "watchdogsec":
		if fromIMDS {
			slog.Warn("Ignoring IMDS attempt to set WatchdogSec")
			return
		}
		if sec, err := strconv.Atoi(val); err == nil {
			if sec < 10 {
				sec = 10
			} else if sec > 3600 {
				sec = 3600
			}
			cfg.WatchdogSec = sec
		}
	case "insecure_bootstrap", "insecurebootstrap":
		// Audit C2: insecure bootstrap may only be enabled from the kernel
		// command line or the -insecure-bootstrap CLI flag. No cloud-init
		// payload — IMDS or otherwise — may enable it.
		slog.Warn("Ignoring cloud-init attempt to enable insecure_bootstrap")
		return
	case "wan", "lan", "mgmt":
		if spec, ok := parseInterfaceBootArg(key, val); ok {
			cfg.Interfaces = mergeInterfaceSpecs(cfg.Interfaces, []EdgeInterfaceSpec{spec})
		}
	}
}

func applyInterfaceKV(spec *EdgeInterfaceSpec, line string) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return
	}
	k := strings.ToLower(strings.TrimSpace(parts[0]))
	v := unquoteYAML(strings.TrimSpace(parts[1]))
	switch k {
	case "name", "role":
		spec.Name = v
	case "device", "dev", "interface", "ifname":
		spec.Device = v
	case "address", "ip", "cidr":
		spec.Address = v
	case "gateway", "gw":
		spec.Gateway = v
	case "ipv6_mode", "ipv6mode":
		spec.IPv6Mode = v
	case "ipv6_address", "ipv6address", "ip6":
		spec.IPv6Address = v
	case "mtu":
		if mtu, err := strconv.Atoi(v); err == nil && mtu >= 576 && mtu <= 9216 {
			spec.MTU = mtu
		}
	case "dhcp_server", "dhcpserver", "expected_dhcp_server":
		// Audit C7: optional pin for the expected DHCP server. When set,
		// offers/acks from any other server are rejected.
		if ip := net.ParseIP(v); ip != nil {
			spec.ExpectedDHCPServer = ip.String()
		}
	}
}

func applyRouteKV(rt *EdgeRouteSpec, line string) {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return
	}
	k := strings.ToLower(strings.TrimSpace(parts[0]))
	v := unquoteYAML(strings.TrimSpace(parts[1]))
	switch k {
	case "destination", "to", "dst":
		rt.Destination = v
	case "gateway", "via", "gw":
		rt.Gateway = v
	case "device", "dev":
		rt.Device = v
	}
}

func applyWriteFileKV(wf *CloudInitWriteFile, line string) bool {
	parts := strings.SplitN(line, ":", 2)
	if len(parts) != 2 {
		return false
	}
	k := strings.ToLower(strings.TrimSpace(parts[0]))
	v := strings.TrimSpace(parts[1])
	if k == "content" && (v == "|" || v == "|-" || v == ">" || v == ">-") {
		return true
	}
	v = unquoteYAML(v)
	switch k {
	case "path":
		wf.Path = v
	case "content":
		wf.Content = v
	case "encoding":
		wf.Encoding = strings.ToLower(v)
	case "permissions", "perm":
		wf.Permissions = v
	}
	return false
}

func writeCloudInitFile(cfg *EdgeBootConfig, wf CloudInitWriteFile, rootDir string) error {
	return writeCloudInitFileWithOpts(cfg, wf, rootDir, cfg != nil && isIMDSDatasource(cfg.CloudInitSource))
}

func isProtectedIMDSCertPath(cleanRel string) bool {
	switch cleanRel {
	case "/etc/axonwall/certs/ca.crt", "/etc/axonwall/certs/satellite.crt", "/etc/axonwall/certs/satellite.key":
		return true
	default:
		return false
	}
}

// isCredentialPath reports whether a cloud-init write target can hold key
// material: anything under the certs / WireGuard directories, or any
// *.key / *.pem file. Audit C1/C8: IMDS may never write these paths, and
// no cloud-init seed may leave them world-readable.
func isCredentialPath(cleanRel string) bool {
	if strings.HasPrefix(cleanRel, "/etc/axonwall/certs/") || strings.HasPrefix(cleanRel, "/etc/wireguard/") ||
		strings.HasPrefix(cleanRel, "/etc/axonwall/release-signing.d/") {
		return true
	}
	switch cleanRel {
	case "/etc/axonwall/agent.token", "/etc/axonwall/release-signing.pub",
		"/etc/axonwall/version", "/etc/axonwall/edition",
		"/etc/axonwall/release-channel", "/etc/axonwall/install-mode":
		return true
	}
	return strings.HasSuffix(cleanRel, ".key") || strings.HasSuffix(cleanRel, ".pem") ||
		strings.HasSuffix(cleanRel, ".token") || strings.HasSuffix(cleanRel, ".pub") ||
		strings.HasSuffix(cleanRel, ".env")
}

func writeCloudInitFileWithOpts(cfg *EdgeBootConfig, wf CloudInitWriteFile, rootDir string, fromIMDS bool) error {
	cleanRel := filepath.Clean("/" + strings.TrimSpace(wf.Path))
	// Restrict cloud-init write_files to safe configuration paths in RAM
	allowedExactFiles := []string{
		"/etc/nftables.conf",
		"/etc/resolv.conf",
		"/etc/hosts",
	}
	allowedDirPrefixes := []string{
		"/etc/axonwall/",
		"/etc/wireguard/",
	}
	allowed := false
	for _, f := range allowedExactFiles {
		if cleanRel == f {
			allowed = true
			break
		}
	}
	if !allowed {
		for _, prefix := range allowedDirPrefixes {
			if strings.HasPrefix(cleanRel, prefix) {
				allowed = true
				break
			}
		}
	}
	if !allowed {
		return fmt.Errorf("path %q outside allowed /etc/axonwall scope", cleanRel)
	}
	// Hunt S4-1/S3-1: IMDS is unauthenticated (GCP/Azure are header-only
	// here and a fake AWS IMDSv2 responder issues its own token), so it
	// may set hostname / network configuration only — never files. The
	// old denylist blocked certs/WireGuard/*.key/*.pem but still let an
	// IMDS payload write /etc/axonwall/agent.token,
	// release-signing.pub, release-signing.d/*.pub, version, edition,
	// release-channel and install-mode, planting a release trust anchor
	// and defeating downgrade/flavor checks. Deny IMDS write_files
	// outright; trusted (non-IMDS) seeds keep the allowlist below.
	if fromIMDS {
		return fmt.Errorf("refusing IMDS write_files entry %q: IMDS may set hostname/network configuration only", cleanRel)
	}

	rawBytes := []byte(wf.Content)
	switch wf.Encoding {
	case "b64", "base64":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wf.Content))
		if err != nil {
			return err
		}
		rawBytes = decoded
	case "gz+b64", "gzip+base64":
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wf.Content))
		if err != nil {
			return err
		}
		zr, err := gzip.NewReader(bytes.NewReader(decoded))
		if err != nil {
			return err
		}
		uncompressed, err := io.ReadAll(io.LimitReader(zr, 512*1024))
		_ = zr.Close()
		if err != nil {
			return err
		}
		rawBytes = uncompressed
	}

	perm := os.FileMode(0600)
	if wf.Permissions != "" {
		if parsed, err := strconv.ParseUint(wf.Permissions, 8, 32); err == nil {
			perm = os.FileMode(parsed) & 0777
		}
	}
	// Audit C8: a seed must never be able to leave key material
	// world-readable or set setuid/setgid/world-writable bits.
	// Credential paths are always 0600, whatever the seed requested.
	perm &= ^os.FileMode(0o022)
	if isCredentialPath(cleanRel) {
		perm = os.FileMode(0600)
	}

	rootClean := filepath.Clean(rootDir)
	if _, err := os.Stat(rootClean); os.IsNotExist(err) {
		if err := os.MkdirAll(rootClean, 0755); err != nil {
			return err
		}
	}
	relParts := strings.Split(strings.TrimPrefix(cleanRel, "/"), "/")
	curDir := rootClean
	for i := 0; i < len(relParts)-1; i++ {
		part := relParts[i]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return fmt.Errorf("invalid path traversal in write_files path %q", cleanRel)
		}
		curDir = filepath.Join(curDir, part)
		if fi, lerr := os.Lstat(curDir); lerr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink directory %q during cloud-init write_files", curDir)
			}
			if !fi.IsDir() {
				return fmt.Errorf("expected directory at %q, found non-directory", curDir)
			}
		} else if os.IsNotExist(lerr) {
			if merr := os.Mkdir(curDir, 0700); merr != nil {
				return merr
			}
		} else {
			return lerr
		}
	}

	destPath := filepath.Join(rootClean, strings.TrimPrefix(cleanRel, "/"))
	if fi, lerr := os.Lstat(destPath); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink target %q during cloud-init write_files", destPath)
	} else if fromIMDS && isProtectedIMDSCertPath(cleanRel) {
		if lerr == nil {
			return fmt.Errorf("refusing IMDS overwrite of existing certificate %q", cleanRel)
		} else if !os.IsNotExist(lerr) {
			return lerr
		}
	}
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
	if err != nil {
		return err
	}
	_, werr := f.Write(rawBytes)
	if cerr := f.Chmod(perm); werr == nil && cerr != nil {
		werr = cerr
	}
	if clErr := f.Close(); werr == nil && clErr != nil {
		werr = clErr
	}
	if werr != nil {
		return werr
	}

	// If the written file is an Axonwall environment file, also parse its key=value lines
	if strings.HasSuffix(cleanRel, ".env") || strings.HasSuffix(cleanRel, ".conf") {
		for _, line := range strings.Split(string(rawBytes), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
				continue
			}
			parts := strings.SplitN(line, "=", 2)
			applyScalarConfigKVWithOpts(cfg, parts[0], unquoteYAML(strings.TrimSpace(parts[1])), fromIMDS)
		}
	}

	return nil
}

func applyCloudInitJSONMap(cfg *EdgeBootConfig, m map[string]interface{}) {
	for k, v := range m {
		switch tv := v.(type) {
		case string:
			applyScalarConfigKV(cfg, k, tv)
		case bool:
			applyScalarConfigKV(cfg, k, strconv.FormatBool(tv))
		case float64:
			// A-L37: the old walker dropped every numeric scalar,
			// so watchdog_sec (and any other number) silently
			// stayed zero. Format it and route it through the
			// same scalar handling the YAML path uses.
			applyScalarConfigKV(cfg, k, strconv.FormatFloat(tv, 'f', -1, 64))
		case []interface{}:
			// A-L37: interfaces/routes lists were silently
			// dropped; the YAML path supports them.
			applyCloudInitJSONArray(cfg, k, tv)
		case map[string]interface{}:
			applyCloudInitJSONMap(cfg, tv)
		}
	}
}

// applyCloudInitJSONArray maps a JSON interfaces/routes list onto the
// boot config, mirroring the YAML list handling. Entries are decoded
// through the structs' JSON tags (keys match case-insensitively, and
// underscores are stripped, so "ipv6_mode" and "ipv6Mode" both work);
// unparseable entries are skipped rather than failing the boot.
func applyCloudInitJSONArray(cfg *EdgeBootConfig, key string, arr []interface{}) {
	decodeEntry := func(item interface{}) map[string]interface{} {
		m, ok := item.(map[string]interface{})
		if !ok {
			return nil
		}
		normalised := make(map[string]interface{}, len(m))
		for k, v := range m {
			normalised[strings.ReplaceAll(strings.ToLower(k), "_", "")] = v
		}
		return normalised
	}
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "interfaces":
		var ifaces []EdgeInterfaceSpec
		for _, item := range arr {
			entry := decodeEntry(item)
			if entry == nil {
				continue
			}
			raw, err := json.Marshal(entry)
			if err != nil {
				continue
			}
			spec := EdgeInterfaceSpec{MTU: 1500, Enabled: true}
			if err := json.Unmarshal(raw, &spec); err != nil {
				continue
			}
			ifaces = append(ifaces, spec)
		}
		cfg.Interfaces = mergeInterfaceSpecs(cfg.Interfaces, ifaces)
	case "routes":
		for _, item := range arr {
			entry := decodeEntry(item)
			if entry == nil {
				continue
			}
			raw, err := json.Marshal(entry)
			if err != nil {
				continue
			}
			var rt EdgeRouteSpec
			if err := json.Unmarshal(raw, &rt); err != nil {
				continue
			}
			cfg.Routes = append(cfg.Routes, rt)
		}
	}
}

func applyCloudInitJSON(cfg *EdgeBootConfig, rawJSON, rootDir string) error {
	return applyCloudInitJSONWithOpts(cfg, rawJSON, rootDir, cfg != nil && isIMDSDatasource(cfg.CloudInitSource))
}

func applyCloudInitJSONWithOpts(cfg *EdgeBootConfig, rawJSON, rootDir string, fromIMDS bool) error {
	var doc map[string]interface{}
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return err
	}
	writeInlineCert := func(normKey, val string) bool {
		switch normKey {
		case "cacert", "cacertpem":
			if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
				Path:        "/etc/axonwall/certs/ca.crt",
				Content:     strings.TrimSpace(val) + "\n",
				Permissions: "0600",
			}, rootDir, fromIMDS); err != nil {
				slog.Warn("Skipped JSON cloud-init ca_cert write", "error", err)
			}
			return true
		case "clientcert", "clientcertpem", "satellitecert":
			if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
				Path:        "/etc/axonwall/certs/satellite.crt",
				Content:     strings.TrimSpace(val) + "\n",
				Permissions: "0600",
			}, rootDir, fromIMDS); err != nil {
				slog.Warn("Skipped JSON cloud-init client_cert write", "error", err)
			}
			return true
		case "clientkey", "clientkeypem", "satellitekey":
			if err := writeCloudInitFileWithOpts(cfg, CloudInitWriteFile{
				Path:        "/etc/axonwall/certs/satellite.key",
				Content:     strings.TrimSpace(val) + "\n",
				Permissions: "0600",
			}, rootDir, fromIMDS); err != nil {
				slog.Warn("Skipped JSON cloud-init client_key write", "error", err)
			}
			return true
		}
		return false
	}
	processDoc := func(m map[string]interface{}) {
		for k, v := range m {
			normKey := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "")
			switch tv := v.(type) {
			case string:
				if !writeInlineCert(normKey, tv) {
					applyScalarConfigKVWithOpts(cfg, k, tv, fromIMDS)
				}
			case bool:
				applyScalarConfigKVWithOpts(cfg, k, strconv.FormatBool(tv), fromIMDS)
			case float64:
				applyScalarConfigKVWithOpts(cfg, k, strconv.FormatFloat(tv, 'f', -1, 64), fromIMDS)
			case []interface{}:
				if normKey == "writefiles" {
					for _, item := range tv {
						raw, err := json.Marshal(item)
						if err != nil {
							continue
						}
						var wf CloudInitWriteFile
						if err := json.Unmarshal(raw, &wf); err != nil || wf.Path == "" {
							continue
						}
						if err := writeCloudInitFileWithOpts(cfg, wf, rootDir, fromIMDS); err != nil {
							slog.Warn("Skipped JSON cloud-init write_files entry", "path", wf.Path, "error", err)
						}
					}
				} else {
					applyCloudInitJSONArray(cfg, k, tv)
				}
			case map[string]interface{}:
				if normKey == "vrrp" && !fromIMDS {
					if rawVrrp, mErr := json.Marshal(tv); mErr == nil {
						var spec EdgeVrrpSpec
						if uErr := json.Unmarshal(rawVrrp, &spec); uErr == nil {
							cfg.Vrrp = &spec
						}
					}
				}
			}
		}
	}
	processDoc(doc)
	if ax, ok := doc["axonwall"].(map[string]interface{}); ok {
		processDoc(ax)
	}
	return nil
}

func parseNetworkConfigJSON(rawJSON string) ([]EdgeInterfaceSpec, []EdgeRouteSpec) {
	var doc struct {
		Services []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"services"`
		Networks []struct {
			Type      string `json:"type"`
			NetworkID string `json:"network_id"`
			Link      string `json:"link"`
			IPAddress string `json:"ip_address"`
			Netmask   string `json:"netmask"`
			Routes    []struct {
				Network string `json:"network"`
				Netmask string `json:"netmask"`
				Gateway string `json:"gateway"`
			} `json:"routes"`
		} `json:"networks"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return nil, nil
	}

	var (
		ifaces []EdgeInterfaceSpec
		routes []EdgeRouteSpec
	)
	for i, n := range doc.Networks {
		dev := n.Link
		if dev == "" {
			dev = fmt.Sprintf("eth%d", i)
		}
		spec := EdgeInterfaceSpec{
			Device:  dev,
			MTU:     1500,
			Enabled: true,
		}
		if strings.Contains(n.Type, "dhcp") {
			spec.Address = "dhcp"
		} else if n.IPAddress != "" {
			spec.Address = ipAndMaskToCIDR(n.IPAddress, n.Netmask)
		}
		for _, r := range n.Routes {
			if (r.Network == "0.0.0.0" || r.Network == "::") && net.ParseIP(r.Gateway) != nil {
				spec.Gateway = r.Gateway
			} else if r.Network != "" && net.ParseIP(r.Gateway) != nil {
				dst := ipAndMaskToCIDR(r.Network, r.Netmask)
				if dst != "" {
					routes = append(routes, EdgeRouteSpec{
						Destination: dst,
						Gateway:     r.Gateway,
						Device:      dev,
					})
				}
			}
		}
		if spec.Address != "" {
			spec.Name = inferInterfaceRole(len(ifaces), spec.Gateway != "")
			ifaces = append(ifaces, spec)
		}
	}
	return ifaces, routes
}

func mergeInterfaceSpecs(existing, incoming []EdgeInterfaceSpec) []EdgeInterfaceSpec {
	out := make([]EdgeInterfaceSpec, len(existing))
	copy(out, existing)
	for _, inc := range incoming {
		replaced := false
		for i := range out {
			sameName := inc.Name != "" && out[i].Name == inc.Name
			bothUnnamedSameDev := inc.Name == "" && out[i].Name == "" && inc.Device != "" && out[i].Device == inc.Device
			if sameName || bothUnnamedSameDev {
				out[i] = inc
				replaced = true
				break
			}
		}
		if !replaced {
			out = append(out, inc)
		}
	}
	return out
}

func inferInterfaceRole(index int, hasDefaultGateway bool) string {
	if index == 0 || hasDefaultGateway {
		return "wan"
	}
	if index == 1 {
		return "lan"
	}
	return "mgmt"
}

func ipAndMaskToCIDR(ipStr, maskStr string) string {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return ""
	}
	if maskStr == "" {
		if ip.To4() != nil {
			return ip.String() + "/24"
		}
		return ip.String() + "/64"
	}
	maskIP := net.ParseIP(strings.TrimSpace(maskStr))
	if maskIP == nil {
		return ""
	}
	if v4Mask := maskIP.To4(); v4Mask != nil {
		ones, bits := net.IPv4Mask(v4Mask[0], v4Mask[1], v4Mask[2], v4Mask[3]).Size()
		if bits > 0 {
			return fmt.Sprintf("%s/%d", ip.String(), ones)
		}
	}
	return ip.String() + "/24"
}

func countLeadingSpaces(s string) int {
	n := 0
	for _, ch := range s {
		if ch == ' ' {
			n++
		} else if ch == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

// stripLeadingColumns strips up to cols visual indentation columns (where '\t' is 2 columns)
// safely by byte offset so tab-indented YAML block scalars cannot cause out-of-bounds slices.
func stripLeadingColumns(s string, cols int) string {
	if cols <= 0 {
		return s
	}
	consumed := 0
	i := 0
	for i < len(s) && consumed < cols {
		if s[i] == ' ' {
			consumed++
			i++
		} else if s[i] == '\t' {
			consumed += 2
			i++
		} else {
			break
		}
	}
	if consumed > cols {
		return strings.Repeat(" ", consumed-cols) + s[i:]
	}
	return s[i:]
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func sanitizeIdentifier(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
