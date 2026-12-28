package engine

import (
	"context"
	"fmt"
	"math"
	"math/rand"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// MultiDcNetBoxSourceSnapshot holds the exported NetBox inventory for one DC source.
type MultiDcNetBoxSourceSnapshot struct {
	SourceID   string                  `json:"sourceId"`
	Name       string                  `json:"name"`
	Datacenter string                  `json:"datacenter"`
	Color      string                  `json:"color,omitempty"`
	IsLocal    bool                    `json:"isLocal,omitempty"`
	LatencyMs  int64                   `json:"latencyMs,omitempty"`
	Inventory  *NetBoxInventorySnapshot `json:"inventory"`
}

// MultiDcNetBoxSnapshot aggregates inventories pulled concurrently from multiple NetBox instances.
type MultiDcNetBoxSnapshot struct {
	Timestamp string                        `json:"timestamp"`
	Sources   []MultiDcNetBoxSourceSnapshot `json:"sources"`
}

// MultiDcNetBoxPushResult reports the per-source result of a dry-run preview or bi-directional push.
type MultiDcNetBoxPushResult struct {
	SourceID   string                 `json:"sourceId"`
	Name       string                 `json:"name"`
	Datacenter string                 `json:"datacenter"`
	Result     *NetBoxCablesSyncResult `json:"result,omitempty"`
	Error      string                 `json:"error,omitempty"`
}

func (m *NetBoxManager) resolveMultiDcClient(
	ctx context.Context,
	src TopologyNetBoxSourcePayload,
	token string,
	httpClient *http.Client,
) (*netBoxAPIClient, error) {
	if src.IsLocal || strings.TrimSpace(src.APIURL) == "" {
		c, _, err := m.resolveClient(ctx, "")
		return c, err
	}
	validEndpoint, err := validateNetBoxEndpointURL(src.APIURL)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = m.httpClient
	}
	return &netBoxAPIClient{
		baseURL:    validEndpoint,
		token:      strings.TrimSpace(token),
		httpClient: httpClient,
	}, nil
}

func (m *NetBoxManager) exportInventoryWithClient(ctx context.Context, client *netBoxAPIClient, siteFilter string) *NetBoxInventorySnapshot {
	out := &NetBoxInventorySnapshot{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Endpoint:   client.baseURL,
		Sites:      []string{},
		Racks:      []NetBoxExportedRack{},
		Devices:    []NetBoxExportedDevice{},
		Interfaces: []NetBoxExportedInterface{},
		Cables:     []NetBoxExportedCable{},
		Prefixes:   []string{},
		VLANs:      []int{},
	}

	sites, err := client.listAllResults(ctx, "/api/dcim/sites/")
	if err != nil && !strings.HasSuffix(strings.TrimRight(client.baseURL, "/"), "/netbox") && strings.Contains(err.Error(), "HTTP 404") {
		netboxClient := &netBoxAPIClient{
			baseURL:    strings.TrimRight(client.baseURL, "/") + "/netbox",
			hostHeader: client.hostHeader,
			token:      client.token,
			httpClient: client.httpClient,
		}
		if retrySites, retryErr := netboxClient.listAllResults(ctx, "/api/dcim/sites/"); retryErr == nil {
			client = netboxClient
			out.Endpoint = client.baseURL
			sites = retrySites
			err = nil
		}
	}
	if err != nil {
		out.Error = fmt.Sprintf("NetBox unreachable (%v)", err)
		return out
	}
	out.Available = true
	filterLower := strings.ToLower(strings.TrimSpace(siteFilter))

	for _, s := range sites {
		if name, _ := s["name"].(string); name != "" {
			if filterLower != "" {
				slugVal, _ := s["slug"].(string)
				if strings.ToLower(name) != filterLower && strings.ToLower(slugVal) != filterLower {
					continue
				}
			}
			out.Sites = append(out.Sites, name)
		}
	}

	allowedDevices := map[string]bool{}
	if racks, rErr := client.listAllResults(ctx, "/api/dcim/racks/"); rErr == nil {
		for _, r := range racks {
			site := nestedMapName(r, "site")
			if filterLower != "" && strings.ToLower(site) != filterLower {
				continue
			}
			idF, _ := r["id"].(float64)
			uF, _ := r["u_height"].(float64)
			name, _ := r["name"].(string)
			out.Racks = append(out.Racks, NetBoxExportedRack{
				ID:      int(idF),
				Name:    name,
				Site:    site,
				UHeight: int(uF),
			})
		}
	}

	if devs, dErr := client.listAllResults(ctx, "/api/dcim/devices/"); dErr == nil {
		for _, d := range devs {
			site := nestedMapName(d, "site")
			if filterLower != "" && strings.ToLower(site) != filterLower {
				continue
			}
			idF, _ := d["id"].(float64)
			name, _ := d["name"].(string)
			comments, _ := d["comments"].(string)
			primIP := ""
			if pip, ok := d["primary_ip4"].(map[string]any); ok {
				primIP, _ = pip["address"].(string)
			} else if pip6, ok := d["primary_ip"].(map[string]any); ok {
				primIP, _ = pip6["address"].(string)
			}
			if name != "" {
				allowedDevices[strings.ToLower(name)] = true
			}
			out.Devices = append(out.Devices, NetBoxExportedDevice{
				ID:         int(idF),
				Name:       name,
				Role:       nestedMapName(d, "role"),
				DeviceType: nestedMapName(d, "device_type"),
				Site:       site,
				Rack:       nestedMapName(d, "rack"),
				PrimaryIP:  primIP,
				Status:     nestedMapName(d, "status"),
				Comments:   comments,
			})
		}
	}

	if ifaces, iErr := client.listAllResults(ctx, "/api/dcim/interfaces/"); iErr == nil {
		for _, ifc := range ifaces {
			var devID int
			devName := ""
			if devMap, ok := ifc["device"].(map[string]any); ok {
				if dIDF, ok := devMap["id"].(float64); ok {
					devID = int(dIDF)
				}
				devName, _ = devMap["name"].(string)
			}
			if filterLower != "" && !allowedDevices[strings.ToLower(devName)] {
				continue
			}
			idF, _ := ifc["id"].(float64)
			name, _ := ifc["name"].(string)
			en, _ := ifc["enabled"].(bool)
			mtuF, _ := ifc["mtu"].(float64)
			mac, _ := ifc["mac_address"].(string)
			desc, _ := ifc["description"].(string)
			out.Interfaces = append(out.Interfaces, NetBoxExportedInterface{
				ID:          int(idF),
				DeviceID:    devID,
				DeviceName:  devName,
				Name:        name,
				Type:        nestedMapName(ifc, "type"),
				Enabled:     en,
				MTU:         int(mtuF),
				MACAddress:  mac,
				Description: desc,
			})
		}
	}

	if cables, cErr := client.listAllResults(ctx, "/api/dcim/cables/"); cErr == nil {
		for _, c := range cables {
			aDev, aIface, _ := extractNetBoxCableTermination(c["a_terminations"])
			bDev, bIface, _ := extractNetBoxCableTermination(c["b_terminations"])
			if filterLower != "" && (!allowedDevices[strings.ToLower(aDev)] || !allowedDevices[strings.ToLower(bDev)]) {
				continue
			}
			idF, _ := c["id"].(float64)
			label, _ := c["label"].(string)
			color, _ := c["color"].(string)
			lengthF, _ := c["length"].(float64)
			lenUnit := nestedMapName(c, "length_unit")
			if lenUnit == "" {
				lenUnit, _ = c["length_unit"].(string)
			}
			cType, _ := c["type"].(string)
			if cType == "" {
				cType = nestedMapName(c, "type")
			}
			comments, _ := c["comments"].(string)
			out.Cables = append(out.Cables, NetBoxExportedCable{
				ID:         int(idF),
				ADevice:    aDev,
				AInterface: aIface,
				BDevice:    bDev,
				BInterface: bIface,
				Type:       cType,
				Status:     nestedMapName(c, "status"),
				Label:      label,
				Color:      color,
				Length:     lengthF,
				LengthUnit: lenUnit,
				Comments:   comments,
			})
		}
	}

	if prefixes, pErr := client.listAllResults(ctx, "/api/ipam/prefixes/"); pErr == nil {
		for _, p := range prefixes {
			if filterLower != "" {
				pSite := nestedMapName(p, "site")
				if pSite != "" && strings.ToLower(pSite) != filterLower {
					continue
				}
			}
			if pfx, _ := p["prefix"].(string); pfx != "" {
				out.Prefixes = append(out.Prefixes, pfx)
			}
		}
	}

	if vlans, vErr := client.listAllResults(ctx, "/api/ipam/vlans/"); vErr == nil {
		for _, v := range vlans {
			if filterLower != "" {
				vSite := nestedMapName(v, "site")
				if vSite != "" && strings.ToLower(vSite) != filterLower {
					continue
				}
			}
			if vidF, ok := v["vid"].(float64); ok && vidF > 0 {
				out.VLANs = append(out.VLANs, int(vidF))
			}
		}
	}

	return out
}

// ExportMultiDcInventories fans out concurrently across all enabled NetBox sources.
func (m *NetBoxManager) ExportMultiDcInventories(
	ctx context.Context,
	sources []TopologyNetBoxSourcePayload,
	tokens map[string]string,
	clientBuilder func(TopologyNetBoxSourcePayload) (*http.Client, error),
) *MultiDcNetBoxSnapshot {
	snap := &MultiDcNetBoxSnapshot{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Sources:   make([]MultiDcNetBoxSourceSnapshot, len(sources)),
	}
	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s TopologyNetBoxSourcePayload) {
			defer wg.Done()
			start := time.Now()
			sCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()

			var hc *http.Client
			var err error
			if clientBuilder != nil && !s.IsLocal && strings.TrimSpace(s.APIURL) != "" {
				hc, err = clientBuilder(s)
			}
			if err != nil {
				snap.Sources[idx] = MultiDcNetBoxSourceSnapshot{
					SourceID:   s.ID,
					Name:       s.Name,
					Datacenter: s.Datacenter,
					Color:      s.Color,
					IsLocal:    s.IsLocal,
					Inventory: &NetBoxInventorySnapshot{
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Endpoint:  s.APIURL,
						Error:     err.Error(),
						Sites:     []string{}, Racks: []NetBoxExportedRack{}, Devices: []NetBoxExportedDevice{},
						Interfaces: []NetBoxExportedInterface{}, Cables: []NetBoxExportedCable{}, Prefixes: []string{}, VLANs: []int{},
					},
				}
				return
			}
			client, cErr := m.resolveMultiDcClient(sCtx, s, tokens[s.ID], hc)
			if cErr != nil {
				snap.Sources[idx] = MultiDcNetBoxSourceSnapshot{
					SourceID:   s.ID,
					Name:       s.Name,
					Datacenter: s.Datacenter,
					Color:      s.Color,
					IsLocal:    s.IsLocal,
					Inventory: &NetBoxInventorySnapshot{
						Timestamp: time.Now().UTC().Format(time.RFC3339),
						Endpoint:  s.APIURL,
						Error:     cErr.Error(),
						Sites:     []string{}, Racks: []NetBoxExportedRack{}, Devices: []NetBoxExportedDevice{},
						Interfaces: []NetBoxExportedInterface{}, Cables: []NetBoxExportedCable{}, Prefixes: []string{}, VLANs: []int{},
					},
				}
				return
			}
			inv := m.exportInventoryWithClient(sCtx, client, s.SiteFilter)
			snap.Sources[idx] = MultiDcNetBoxSourceSnapshot{
				SourceID:   s.ID,
				Name:       s.Name,
				Datacenter: s.Datacenter,
				Color:      s.Color,
				IsLocal:    s.IsLocal,
				LatencyMs:  time.Since(start).Milliseconds(),
				Inventory:  inv,
			}
		}(i, src)
	}
	wg.Wait()
	return snap
}

// SyncMultiDcNetBoxSource runs a dry-run preview or bi-directional device/cable upsert
// against a single configured NetBox DC source.
func (m *NetBoxManager) SyncMultiDcNetBoxSource(
	ctx context.Context,
	src TopologyNetBoxSourcePayload,
	token string,
	httpClient *http.Client,
	req *NetBoxCablesSyncRequest,
) (*NetBoxCablesSyncResult, error) {
	if req == nil {
		req = &NetBoxCablesSyncRequest{}
	}
	client, err := m.resolveMultiDcClient(ctx, src, token, httpClient)
	if err != nil {
		return nil, err
	}

	res := &NetBoxCablesSyncResult{
		Success:   true,
		DryRun:    req.DryRun,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Endpoint:  client.baseURL,
		Conflicts: []NetBoxCableConflict{},
	}

	snapshot := m.exportInventoryWithClient(ctx, client, src.SiteFilter)
	if !snapshot.Available {
		res.Success = false
		res.Error = snapshot.Error
		return res, fmt.Errorf("%s", snapshot.Error)
	}

	existingDevIDs := map[string]int{}
	for _, d := range snapshot.Devices {
		if d.Name != "" {
			existingDevIDs[strings.ToLower(d.Name)] = d.ID
		}
	}
	existingIfaceIDs := map[string]int{}
	for _, ifc := range snapshot.Interfaces {
		if ifc.DeviceName != "" && ifc.Name != "" {
			existingIfaceIDs[strings.ToLower(ifc.DeviceName)+":"+strings.ToLower(ifc.Name)] = ifc.ID
		}
	}
	existingCables := map[string]NetBoxExportedCable{}
	for _, c := range snapshot.Cables {
		key := canonicalCableKey(c.ADevice, c.AInterface, c.BDevice, c.BInterface)
		existingCables[key] = c
	}

	if req.DryRun {
		seenDev := map[string]bool{}
		for _, d := range req.Devices {
			k := strings.ToLower(strings.TrimSpace(d.Name))
			if k == "" || seenDev[k] {
				continue
			}
			seenDev[k] = true
			if _, ok := existingDevIDs[k]; ok {
				res.Devices.Updated++
			} else {
				res.Devices.Created++
			}
		}
		for _, c := range req.Cables {
			if strings.TrimSpace(c.ADevice) == "" || strings.TrimSpace(c.AInterface) == "" ||
				strings.TrimSpace(c.BDevice) == "" || strings.TrimSpace(c.BInterface) == "" {
				continue
			}
			for _, pair := range [][2]string{{c.ADevice, c.AInterface}, {c.BDevice, c.BInterface}} {
				ifKey := strings.ToLower(strings.TrimSpace(pair[0])) + ":" + strings.ToLower(strings.TrimSpace(pair[1]))
				if _, ok := existingIfaceIDs[ifKey]; ok {
					res.Interfaces.Unchanged++
				} else {
					res.Interfaces.Created++
					existingIfaceIDs[ifKey] = -1
				}
			}
			cKey := canonicalCableKey(c.ADevice, c.AInterface, c.BDevice, c.BInterface)
			if ex, ok := existingCables[cKey]; ok {
				if c.Label != "" && ex.Label != "" && !strings.EqualFold(c.Label, ex.Label) {
					res.Conflicts = append(res.Conflicts, NetBoxCableConflict{
						Key:         cKey,
						Field:       "label",
						AxonwallVal: c.Label,
						NetBoxVal:   ex.Label,
						Resolution:  map[bool]string{true: "use-axonwall", false: "keep-netbox"}[req.OverwriteLabels],
					})
				}
				if req.OverwriteLabels {
					res.Cables.Updated++
				} else {
					res.Cables.Unchanged++
				}
			} else {
				res.Cables.Created++
			}
		}
		return res, nil
	}

	siteName := strings.TrimSpace(src.SiteFilter)
	if siteName == "" {
		siteName = strings.TrimSpace(src.Datacenter)
	}
	if siteName == "" {
		siteName = "Axonwall Appliance"
	}
	siteSlug := toNetBoxSlug(siteName)
	siteID, err := client.ensureObject(ctx, "/api/dcim/sites/", "slug", siteSlug, map[string]any{
		"name":   siteName,
		"slug":   siteSlug,
		"status": "active",
	}, nil)
	if err != nil {
		res.Success = false
		res.Error = fmt.Sprintf("failed syncing site: %v", err)
		return res, err
	}

	mfgID, err := client.ensureObject(ctx, "/api/dcim/manufacturers/", "slug", "axonwall-discovered", map[string]any{
		"name": "Axonwall Discovered",
		"slug": "axonwall-discovered",
	}, nil)
	if err != nil {
		res.Success = false
		res.Error = fmt.Sprintf("failed syncing manufacturer: %v", err)
		return res, err
	}
	defaultRoleID, err := client.ensureObject(ctx, "/api/dcim/device-roles/", "slug", "network-device", map[string]any{
		"name":    "Network Device",
		"slug":    "network-device",
		"color":   "38bdf8",
		"vm_role": false,
	}, nil)
	if err != nil {
		res.Success = false
		res.Error = fmt.Sprintf("failed syncing device role: %v", err)
		return res, err
	}
	typeID, err := client.ensureObject(ctx, "/api/dcim/device-types/", "slug", "discovered-network-hardware", map[string]any{
		"manufacturer": mfgID,
		"model":        "Discovered Network Hardware",
		"slug":         "discovered-network-hardware",
	}, nil)
	if err != nil {
		res.Success = false
		res.Error = fmt.Sprintf("failed syncing device type: %v", err)
		return res, err
	}

	ensureDevice := func(spec NetBoxUpsertDeviceSpec) (int, error) {
		name := strings.TrimSpace(spec.Name)
		if name == "" {
			return 0, fmt.Errorf("empty device name")
		}
		key := strings.ToLower(name)
		roleID := defaultRoleID
		if spec.Role != "" {
			rSlug := toNetBoxSlug(spec.Role)
			if rID, rErr := client.ensureObject(ctx, "/api/dcim/device-roles/", "slug", rSlug, map[string]any{
				"name":    spec.Role,
				"slug":    rSlug,
				"color":   "0ea5e9",
				"vm_role": false,
			}, nil); rErr == nil && rID > 0 {
				roleID = rID
			}
		}
		status := spec.Status
		if status == "" {
			status = "active"
		}
		payload := map[string]any{
			"name":        name,
			"role":        roleID,
			"device_type": typeID,
			"site":        siteID,
			"status":      status,
		}
		if spec.Comments != "" {
			payload["comments"] = spec.Comments
		}
		if id, ok := existingDevIDs[key]; ok && id > 0 {
			_, _, pErr := client.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/api/dcim/devices/%d/", id), payload)
			if pErr != nil {
				return 0, pErr
			}
			res.Devices.Updated++
			return id, nil
		}
		id, cErr := client.ensureObject(ctx, "/api/dcim/devices/", "name", name, payload, nil)
		if cErr != nil {
			return 0, cErr
		}
		existingDevIDs[key] = id
		res.Devices.Created++
		return id, nil
	}

	for _, d := range req.Devices {
		if _, dErr := ensureDevice(d); dErr != nil {
			res.Success = false
			res.Error = fmt.Sprintf("device %q sync failed: %v", d.Name, dErr)
			return res, dErr
		}
	}

	ensureIface := func(devName, ifName string) (int, error) {
		key := strings.ToLower(strings.TrimSpace(devName)) + ":" + strings.ToLower(strings.TrimSpace(ifName))
		if id, ok := existingIfaceIDs[key]; ok && id > 0 {
			res.Interfaces.Unchanged++
			return id, nil
		}
		devID, ok := existingDevIDs[strings.ToLower(strings.TrimSpace(devName))]
		if !ok || devID <= 0 {
			var err error
			devID, err = ensureDevice(NetBoxUpsertDeviceSpec{Name: devName})
			if err != nil {
				return 0, err
			}
		}
		ifType := "1000base-t"
		lowerIf := strings.ToLower(ifName)
		if strings.HasPrefix(lowerIf, "wg") || strings.HasPrefix(lowerIf, "tun") {
			ifType = "virtual"
		} else if strings.Contains(lowerIf, "sfp") {
			ifType = "10gbase-x-sfpp"
		}
		statusCode, created, cErr := client.doJSON(ctx, http.MethodPost, "/api/dcim/interfaces/", map[string]any{
			"device":  devID,
			"name":    ifName,
			"type":    ifType,
			"enabled": true,
		})
		if cErr != nil || statusCode >= 300 {
			return 0, fmt.Errorf("create interface %s:%s failed (HTTP %d): %v", devName, ifName, statusCode, cErr)
		}
		idF, _ := created["id"].(float64)
		id := int(idF)
		existingIfaceIDs[key] = id
		res.Interfaces.Created++
		return id, nil
	}

	for _, c := range req.Cables {
		if strings.TrimSpace(c.ADevice) == "" || strings.TrimSpace(c.AInterface) == "" ||
			strings.TrimSpace(c.BDevice) == "" || strings.TrimSpace(c.BInterface) == "" {
			continue
		}
		cKey := canonicalCableKey(c.ADevice, c.AInterface, c.BDevice, c.BInterface)
		if ex, ok := existingCables[cKey]; ok {
			if !req.OverwriteLabels {
				res.Cables.Unchanged++
				continue
			}
			patch := map[string]any{}
			if c.Label != "" {
				patch["label"] = c.Label
			}
			if c.Comments != "" {
				patch["comments"] = c.Comments
			}
			if len(patch) > 0 && ex.ID > 0 {
				_, _, pErr := client.doJSON(ctx, http.MethodPatch, fmt.Sprintf("/api/dcim/cables/%d/", ex.ID), patch)
				if pErr != nil {
					res.Success = false
					res.Error = fmt.Sprintf("cable %s update failed: %v", cKey, pErr)
					return res, pErr
				}
			}
			res.Cables.Updated++
			continue
		}
		aID, aErr := ensureIface(c.ADevice, c.AInterface)
		if aErr != nil {
			res.Success = false
			res.Error = aErr.Error()
			return res, aErr
		}
		bID, bErr := ensureIface(c.BDevice, c.BInterface)
		if bErr != nil {
			res.Success = false
			res.Error = bErr.Error()
			return res, bErr
		}
		cStatus := c.Status
		if cStatus == "" {
			cStatus = "connected"
		}
		payload := map[string]any{
			"a_terminations": []map[string]any{{"object_type": "dcim.interface", "object_id": aID}},
			"b_terminations": []map[string]any{{"object_type": "dcim.interface", "object_id": bID}},
			"status":         cStatus,
		}
		if c.Label != "" {
			payload["label"] = c.Label
		}
		if c.Type != "" {
			payload["type"] = c.Type
		}
		if c.Comments != "" {
			payload["comments"] = c.Comments
		}
		sc, _, pErr := client.doJSON(ctx, http.MethodPost, "/api/dcim/cables/", payload)
		if pErr != nil || sc >= 300 {
			res.Success = false
			res.Error = fmt.Sprintf("cable %s create failed (HTTP %d): %v", cKey, sc, pErr)
			return res, fmt.Errorf("%s", res.Error)
		}
		res.Cables.Created++
	}

	return res, nil
}

// =============================================================================
// D26: Bi-Directional Multi-DC NetBox Reconciliation
// =============================================================================

// NetBoxFieldAuthority defines the winning source-of-truth for a reconciled field.
type NetBoxFieldAuthority string

const (
	AuthorityNetBox  NetBoxFieldAuthority = "netbox-authoritative"
	AuthorityEluvixd NetBoxFieldAuthority = "eluvixd-authoritative"
)

// NetBoxAuthorityPolicy controls per-field conflict resolution during 2-way reconciliation.
type NetBoxAuthorityPolicy struct {
	Site     NetBoxFieldAuthority `json:"site,omitempty"`
	Rack     NetBoxFieldAuthority `json:"rack,omitempty"`
	Tags     NetBoxFieldAuthority `json:"tags,omitempty"`
	Prefix   NetBoxFieldAuthority `json:"prefix,omitempty"`
	IfaceUp  NetBoxFieldAuthority `json:"ifaceUp,omitempty"`
	IfaceMTU NetBoxFieldAuthority `json:"ifaceMtu,omitempty"`
	VrrpVIP  NetBoxFieldAuthority `json:"vrrpVip,omitempty"`
	HaState  NetBoxFieldAuthority `json:"haState,omitempty"`
}

// DefaultNetBoxAuthorityPolicy returns the D26 canonical per-field authority policy:
// NetBox owns site/rack/IPAM metadata; eluvixd owns live runtime interface/link/HA state.
func DefaultNetBoxAuthorityPolicy() NetBoxAuthorityPolicy {
	return NetBoxAuthorityPolicy{
		Site:     AuthorityNetBox,
		Rack:     AuthorityNetBox,
		Tags:     AuthorityNetBox,
		Prefix:   AuthorityNetBox,
		IfaceUp:  AuthorityEluvixd,
		IfaceMTU: AuthorityEluvixd,
		VrrpVIP:  AuthorityEluvixd,
		HaState:  AuthorityEluvixd,
	}
}

func (p NetBoxAuthorityPolicy) normalize() NetBoxAuthorityPolicy {
	def := DefaultNetBoxAuthorityPolicy()
	if p.Site == "" {
		p.Site = def.Site
	}
	if p.Rack == "" {
		p.Rack = def.Rack
	}
	if p.Tags == "" {
		p.Tags = def.Tags
	}
	if p.Prefix == "" {
		p.Prefix = def.Prefix
	}
	if p.IfaceUp == "" {
		p.IfaceUp = def.IfaceUp
	}
	if p.IfaceMTU == "" {
		p.IfaceMTU = def.IfaceMTU
	}
	if p.VrrpVIP == "" {
		p.VrrpVIP = def.VrrpVIP
	}
	if p.HaState == "" {
		p.HaState = def.HaState
	}
	return p
}

// ReconcileNodeState describes an eluvixd node's local runtime + metadata state for 2-way sync.
type ReconcileNodeState struct {
	Name       string                   `json:"name"`
	Site       string                   `json:"site,omitempty"`
	Rack       string                   `json:"rack,omitempty"`
	Role       string                   `json:"role,omitempty"`
	PrimaryIP  string                   `json:"primaryIp,omitempty"`
	Status     string                   `json:"status,omitempty"`
	Tags       []string                 `json:"tags,omitempty"`
	Interfaces []ReconcileInterfaceSpec `json:"interfaces,omitempty"`
}

// ReconcileInterfaceSpec describes a live runtime interface reported by eluvixd.
type ReconcileInterfaceSpec struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	MTU        int    `json:"mtu,omitempty"`
	MACAddress string `json:"macAddress,omitempty"`
}

// ReconcileVrrpVIP describes a VRRP virtual IP owned by a site/node.
type ReconcileVrrpVIP struct {
	Address string `json:"address"`
	VRID    int    `json:"vrid"`
	Site    string `json:"site,omitempty"`
	Master  string `json:"master,omitempty"`
	Role    string `json:"role,omitempty"`
}

// ReconcileLocalState represents eluvixd's authoritative desired/runtime snapshot for reconciliation.
type ReconcileLocalState struct {
	Sites    []string           `json:"sites,omitempty"`
	Nodes    []ReconcileNodeState `json:"nodes,omitempty"`
	Prefixes []string           `json:"prefixes,omitempty"`
	VrrpVIPs []ReconcileVrrpVIP `json:"vrrpVips,omitempty"`
}

// ReconcileRetryConfig configures bounded jittered exponential backoff for 429/5xx NetBox calls.
type ReconcileRetryConfig struct {
	MaxRetries int           `json:"maxRetries,omitempty"`
	BaseDelay  time.Duration `json:"baseDelay,omitempty"`
	MaxDelay   time.Duration `json:"maxDelay,omitempty"`
}

func (c ReconcileRetryConfig) normalize() ReconcileRetryConfig {
	if c.MaxRetries <= 0 {
		c.MaxRetries = 3
	}
	if c.BaseDelay <= 0 {
		c.BaseDelay = 25 * time.Millisecond
	}
	if c.MaxDelay <= 0 {
		c.MaxDelay = 2 * time.Second
	}
	return c
}

// ReconcileDiffEntry describes one idempotent change or conflict decision computed during reconciliation.
type ReconcileDiffEntry struct {
	Resource   string               `json:"resource"` // site, device, interface, prefix, vrrp_vip
	Key        string               `json:"key"`
	Field      string               `json:"field"`
	Action     string               `json:"action"` // create-netbox, update-netbox, pull-eluvixd, noop
	Authority  NetBoxFieldAuthority `json:"authority"`
	LocalVal   string               `json:"localVal,omitempty"`
	NetBoxVal  string               `json:"netboxVal,omitempty"`
	AppliedVal string               `json:"appliedVal,omitempty"`
}

// ReconcileSourceResult holds the reconciliation result for a single NetBox DC source.
type ReconcileSourceResult struct {
	SourceID          string               `json:"sourceId"`
	Name              string               `json:"name"`
	Datacenter        string               `json:"datacenter"`
	DryRun            bool                 `json:"dryRun"`
	Available         bool                 `json:"available"`
	RetriesPerformed  int                  `json:"retriesPerformed"`
	HTTPMutations     int                  `json:"httpMutations"`
	InboundPulls      []ReconcileDiffEntry `json:"inboundPulls"`
	OutboundPushes    []ReconcileDiffEntry `json:"outboundPushes"`
	Diff              []ReconcileDiffEntry `json:"diff"`
	Error             string               `json:"error,omitempty"`
}

// MultiDcReconcileReport aggregates 2-way reconciliation across multiple NetBox DC sources.
type MultiDcReconcileReport struct {
	Timestamp string                  `json:"timestamp"`
	DryRun    bool                    `json:"dryRun"`
	Policy    NetBoxAuthorityPolicy   `json:"policy"`
	Sources   []ReconcileSourceResult `json:"sources"`
}

// ReconcileMultiDcOptions controls ReconcileMultiDcNetBox execution.
type ReconcileMultiDcOptions struct {
	DryRun        bool
	Policy        NetBoxAuthorityPolicy
	Retry         ReconcileRetryConfig
	ClientBuilder func(TopologyNetBoxSourcePayload) (*http.Client, error)
}

func isRetryableNetBoxStatus(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || (statusCode >= 500 && statusCode <= 599)
}

// doJSONWithRetry executes a NetBox JSON request with bounded jittered exponential backoff on 429/5xx.
func (c *netBoxAPIClient) doJSONWithRetry(
	ctx context.Context,
	method, path string,
	body any,
	retryCfg ReconcileRetryConfig,
) (statusCode int, result map[string]any, retries int, err error) {
	cfg := retryCfg.normalize()
	for attempt := 0; attempt <= cfg.MaxRetries; attempt++ {
		statusCode, result, err = c.doJSON(ctx, method, path, body)
		retryable := isRetryableNetBoxStatus(statusCode)
		if !retryable && err != nil {
			errMsg := err.Error()
			if strings.Contains(errMsg, "HTTP 429") ||
				strings.Contains(errMsg, "HTTP 500") ||
				strings.Contains(errMsg, "HTTP 502") ||
				strings.Contains(errMsg, "HTTP 503") ||
				strings.Contains(errMsg, "HTTP 504") {
				retryable = true
			}
		}
		if !retryable || attempt == cfg.MaxRetries {
			return statusCode, result, retries, err
		}
		retries++
		exp := float64(cfg.BaseDelay) * math.Pow(2, float64(attempt))
		if exp > float64(cfg.MaxDelay) {
			exp = float64(cfg.MaxDelay)
		}
		// Add bounded jitter in [0.5, 1.0) of the computed backoff delay
		jitter := 0.5 + rand.Float64()*0.5
		wait := time.Duration(exp * jitter)
		select {
		case <-ctx.Done():
			return statusCode, nil, retries, ctx.Err()
		case <-time.After(wait):
		}
	}
	return statusCode, result, retries, err
}

func (c *netBoxAPIClient) listAllResultsWithRetry(
	ctx context.Context,
	endpoint string,
	retryCfg ReconcileRetryConfig,
) ([]map[string]any, int, error) {
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	sc, payload, retries, err := c.doJSONWithRetry(ctx, http.MethodGet, endpoint+sep+"limit=500", nil, retryCfg)
	if err != nil {
		return nil, retries, err
	}
	if sc >= 400 {
		return nil, retries, fmt.Errorf("HTTP %d", sc)
	}
	rawResults, ok := payload["results"].([]any)
	if !ok {
		return []map[string]any{}, retries, nil
	}
	out := make([]map[string]any, 0, len(rawResults))
	for _, item := range rawResults {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, retries, nil
}

// ReconcileMultiDcNetBox performs concurrent inbound pull + 2-way idempotent reconciliation
// across multiple NetBox DC sources with per-field authority policy, dry-run safety,
// and bounded jittered exponential backoff on 429/5xx responses.
func (m *NetBoxManager) ReconcileMultiDcNetBox(
	ctx context.Context,
	sources []TopologyNetBoxSourcePayload,
	tokens map[string]string,
	local ReconcileLocalState,
	opts ReconcileMultiDcOptions,
) *MultiDcReconcileReport {
	policy := opts.Policy.normalize()
	retryCfg := opts.Retry.normalize()

	report := &MultiDcReconcileReport{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		DryRun:    opts.DryRun,
		Policy:    policy,
		Sources:   make([]ReconcileSourceResult, len(sources)),
	}

	var wg sync.WaitGroup
	for i, src := range sources {
		wg.Add(1)
		go func(idx int, s TopologyNetBoxSourcePayload) {
			defer wg.Done()
			res := ReconcileSourceResult{
				SourceID:       s.ID,
				Name:           s.Name,
				Datacenter:     s.Datacenter,
				DryRun:         opts.DryRun,
				InboundPulls:   []ReconcileDiffEntry{},
				OutboundPushes: []ReconcileDiffEntry{},
				Diff:           []ReconcileDiffEntry{},
			}

			var hc *http.Client
			if opts.ClientBuilder != nil && !s.IsLocal && strings.TrimSpace(s.APIURL) != "" {
				var bErr error
				hc, bErr = opts.ClientBuilder(s)
				if bErr != nil {
					res.Error = bErr.Error()
					report.Sources[idx] = res
					return
				}
			}
			client, cErr := m.resolveMultiDcClient(ctx, s, tokens[s.ID], hc)
			if cErr != nil {
				res.Error = cErr.Error()
				report.Sources[idx] = res
				return
			}

			// Inbound pull with bounded jittered exponential backoff
			sitesRaw, rSites, err := client.listAllResultsWithRetry(ctx, "/api/dcim/sites/", retryCfg)
			res.RetriesPerformed += rSites
			if err != nil {
				res.Error = fmt.Sprintf("pull sites failed: %v", err)
				report.Sources[idx] = res
				return
			}
			res.Available = true

			devsRaw, rDevs, dErr := client.listAllResultsWithRetry(ctx, "/api/dcim/devices/", retryCfg)
			res.RetriesPerformed += rDevs
			if dErr != nil {
				res.Error = fmt.Sprintf("pull devices failed: %v", dErr)
				report.Sources[idx] = res
				return
			}
			ifacesRaw, rIfs, iErr := client.listAllResultsWithRetry(ctx, "/api/dcim/interfaces/", retryCfg)
			res.RetriesPerformed += rIfs
			if iErr != nil {
				res.Error = fmt.Sprintf("pull interfaces failed: %v", iErr)
				report.Sources[idx] = res
				return
			}
			prefixesRaw, rPfx, pErr := client.listAllResultsWithRetry(ctx, "/api/ipam/prefixes/", retryCfg)
			res.RetriesPerformed += rPfx
			if pErr != nil {
				res.Error = fmt.Sprintf("pull prefixes failed: %v", pErr)
				report.Sources[idx] = res
				return
			}
			ipsRaw, rIPs, ipErr := client.listAllResultsWithRetry(ctx, "/api/ipam/ip-addresses/", retryCfg)
			res.RetriesPerformed += rIPs
			if ipErr != nil {
				// Older NetBox fixtures may omit ip-addresses; treat as empty list.
				ipsRaw = []map[string]any{}
			}

			// Index pulled NetBox state
			nbSites := map[string]bool{}
			for _, sr := range sitesRaw {
				if name, _ := sr["name"].(string); name != "" {
					nbSites[strings.ToLower(name)] = true
				}
			}
			nbDevs := map[string]map[string]any{}
			for _, dr := range devsRaw {
				if name, _ := dr["name"].(string); name != "" {
					nbDevs[strings.ToLower(name)] = dr
				}
			}
			nbIfaces := map[string]map[string]any{}
			for _, ir := range ifacesRaw {
				devName := nestedMapName(ir, "device")
				ifName, _ := ir["name"].(string)
				if devName != "" && ifName != "" {
					nbIfaces[strings.ToLower(devName)+":"+strings.ToLower(ifName)] = ir
				}
			}
			nbPrefixes := map[string]bool{}
			for _, pr := range prefixesRaw {
				if pfx, _ := pr["prefix"].(string); pfx != "" {
					nbPrefixes[strings.ToLower(pfx)] = true
				}
			}
			nbIPs := map[string]map[string]any{}
			for _, ipr := range ipsRaw {
				if addr, _ := ipr["address"].(string); addr != "" {
					nbIPs[strings.ToLower(addr)] = ipr
				}
			}

			recordEntry := func(entry ReconcileDiffEntry) {
				res.Diff = append(res.Diff, entry)
				switch entry.Action {
				case "pull-eluvixd":
					res.InboundPulls = append(res.InboundPulls, entry)
				case "create-netbox", "update-netbox":
					res.OutboundPushes = append(res.OutboundPushes, entry)
				}
			}

			// 1. Sites reconciliation
			localSites := append([]string{}, local.Sites...)
			if len(localSites) == 0 && strings.TrimSpace(s.Datacenter) != "" {
				localSites = []string{s.Datacenter}
			}
			for _, siteName := range localSites {
				siteKey := strings.ToLower(strings.TrimSpace(siteName))
				if siteKey == "" {
					continue
				}
				if !nbSites[siteKey] {
					entry := ReconcileDiffEntry{
						Resource:   "site",
						Key:        siteName,
						Field:      "name",
						Action:     "create-netbox",
						Authority:  policy.Site,
						LocalVal:   siteName,
						AppliedVal: siteName,
					}
					recordEntry(entry)
					if !opts.DryRun {
						slug := toNetBoxSlug(siteName)
						if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPost, "/api/dcim/sites/", map[string]any{
							"name":   siteName,
							"slug":   slug,
							"status": "active",
						}, retryCfg); mErr == nil {
							res.HTTPMutations++
						}
					}
				}
			}

			// 2. Devices/Nodes reconciliation (site & rack -> netbox-authoritative; status/HA -> eluvixd-authoritative)
			for _, node := range local.Nodes {
				key := strings.ToLower(strings.TrimSpace(node.Name))
				if key == "" {
					continue
				}
				nbDev, exists := nbDevs[key]
				if !exists {
					entry := ReconcileDiffEntry{
						Resource:   "device",
						Key:        node.Name,
						Field:      "device",
						Action:     "create-netbox",
						Authority:  policy.HaState,
						LocalVal:   node.Name,
						AppliedVal: node.Name,
					}
					recordEntry(entry)
					if !opts.DryRun {
						payload := map[string]any{
							"name":   node.Name,
							"status": firstNonEmpty(node.Status, "active"),
						}
						if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPost, "/api/dcim/devices/", payload, retryCfg); mErr == nil {
							res.HTTPMutations++
						}
					}
					continue
				}

				devID := int(toFloat64(nbDev["id"]))
				// Compare site (default: netbox-authoritative)
				nbSite := nestedMapName(nbDev, "site")
				if node.Site != "" && nbSite != "" && !strings.EqualFold(node.Site, nbSite) {
					if policy.Site == AuthorityNetBox {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "site",
							Action:     "pull-eluvixd",
							Authority:  AuthorityNetBox,
							LocalVal:   node.Site,
							NetBoxVal:  nbSite,
							AppliedVal: nbSite,
						})
					} else {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "site",
							Action:     "update-netbox",
							Authority:  AuthorityEluvixd,
							LocalVal:   node.Site,
							NetBoxVal:  nbSite,
							AppliedVal: node.Site,
						})
					}
				}

				// Compare rack (default: netbox-authoritative)
				nbRack := nestedMapName(nbDev, "rack")
				if node.Rack != "" && nbRack != "" && !strings.EqualFold(node.Rack, nbRack) {
					if policy.Rack == AuthorityNetBox {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "rack",
							Action:     "pull-eluvixd",
							Authority:  AuthorityNetBox,
							LocalVal:   node.Rack,
							NetBoxVal:  nbRack,
							AppliedVal: nbRack,
						})
					} else {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "rack",
							Action:     "update-netbox",
							Authority:  AuthorityEluvixd,
							LocalVal:   node.Rack,
							NetBoxVal:  nbRack,
							AppliedVal: node.Rack,
						})
					}
				}

				// Compare runtime status (default: eluvixd-authoritative)
				nbStatus := nestedMapName(nbDev, "status")
				if node.Status != "" && nbStatus != "" && !strings.EqualFold(node.Status, nbStatus) {
					if policy.HaState == AuthorityEluvixd {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "status",
							Action:     "update-netbox",
							Authority:  AuthorityEluvixd,
							LocalVal:   node.Status,
							NetBoxVal:  nbStatus,
							AppliedVal: node.Status,
						})
						if !opts.DryRun && devID > 0 {
							if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPatch, fmt.Sprintf("/api/dcim/devices/%d/", devID), map[string]any{
								"status": node.Status,
							}, retryCfg); mErr == nil {
								res.HTTPMutations++
							}
						}
					} else {
						recordEntry(ReconcileDiffEntry{
							Resource:   "device",
							Key:        node.Name,
							Field:      "status",
							Action:     "pull-eluvixd",
							Authority:  AuthorityNetBox,
							LocalVal:   node.Status,
							NetBoxVal:  nbStatus,
							AppliedVal: nbStatus,
						})
					}
				}

				// 3. Interfaces reconciliation (enabled/mtu -> eluvixd-authoritative)
				for _, ifc := range node.Interfaces {
					ifKey := key + ":" + strings.ToLower(strings.TrimSpace(ifc.Name))
					nbIf, ifExists := nbIfaces[ifKey]
					if !ifExists {
						recordEntry(ReconcileDiffEntry{
							Resource:   "interface",
							Key:        node.Name + ":" + ifc.Name,
							Field:      "interface",
							Action:     "create-netbox",
							Authority:  policy.IfaceUp,
							LocalVal:   fmt.Sprintf("enabled=%v mtu=%d", ifc.Enabled, ifc.MTU),
							AppliedVal: fmt.Sprintf("enabled=%v mtu=%d", ifc.Enabled, ifc.MTU),
						})
						if !opts.DryRun && devID > 0 {
							if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPost, "/api/dcim/interfaces/", map[string]any{
								"device":  devID,
								"name":    ifc.Name,
								"type":    "1000base-t",
								"enabled": ifc.Enabled,
								"mtu":     ifc.MTU,
							}, retryCfg); mErr == nil {
								res.HTTPMutations++
							}
						}
						continue
					}
					ifID := int(toFloat64(nbIf["id"]))
					nbEnabled, _ := nbIf["enabled"].(bool)
					if nbEnabled != ifc.Enabled {
						action := "update-netbox"
						applied := fmt.Sprintf("%v", ifc.Enabled)
						if policy.IfaceUp == AuthorityNetBox {
							action = "pull-eluvixd"
							applied = fmt.Sprintf("%v", nbEnabled)
						}
						recordEntry(ReconcileDiffEntry{
							Resource:   "interface",
							Key:        node.Name + ":" + ifc.Name,
							Field:      "enabled",
							Action:     action,
							Authority:  policy.IfaceUp,
							LocalVal:   fmt.Sprintf("%v", ifc.Enabled),
							NetBoxVal:  fmt.Sprintf("%v", nbEnabled),
							AppliedVal: applied,
						})
						if !opts.DryRun && action == "update-netbox" && ifID > 0 {
							if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPatch, fmt.Sprintf("/api/dcim/interfaces/%d/", ifID), map[string]any{
								"enabled": ifc.Enabled,
							}, retryCfg); mErr == nil {
								res.HTTPMutations++
							}
						}
					}
				}
			}

			// 4. Prefixes reconciliation (default: netbox-authoritative)
			for _, pfx := range local.Prefixes {
				pTrim := strings.TrimSpace(pfx)
				if pTrim == "" {
					continue
				}
				if !nbPrefixes[strings.ToLower(pTrim)] {
					recordEntry(ReconcileDiffEntry{
						Resource:   "prefix",
						Key:        pTrim,
						Field:      "prefix",
						Action:     "create-netbox",
						Authority:  policy.Prefix,
						LocalVal:   pTrim,
						AppliedVal: pTrim,
					})
					if !opts.DryRun {
						if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPost, "/api/ipam/prefixes/", map[string]any{
							"prefix": pTrim,
							"status": "active",
						}, retryCfg); mErr == nil {
							res.HTTPMutations++
						}
					}
				}
			}

			// 5. VRRP VIPs reconciliation (default: eluvixd-authoritative)
			for _, vip := range local.VrrpVIPs {
				addrKey := strings.ToLower(strings.TrimSpace(vip.Address))
				if addrKey == "" {
					continue
				}
				_, exists := nbIPs[addrKey]
				if !exists {
					recordEntry(ReconcileDiffEntry{
						Resource:   "vrrp_vip",
						Key:        vip.Address,
						Field:      "address",
						Action:     "create-netbox",
						Authority:  policy.VrrpVIP,
						LocalVal:   fmt.Sprintf("%s (vrid=%d master=%s)", vip.Address, vip.VRID, vip.Master),
						AppliedVal: vip.Address,
					})
					if !opts.DryRun {
						if _, _, _, mErr := client.doJSONWithRetry(ctx, http.MethodPost, "/api/ipam/ip-addresses/", map[string]any{
							"address":     vip.Address,
							"role":        "vrrp",
							"status":      "active",
							"description": fmt.Sprintf("eluvixd vrid=%d master=%s", vip.VRID, vip.Master),
						}, retryCfg); mErr == nil {
							res.HTTPMutations++
						}
					}
				}
			}

			// Stable ordering for deterministic, idempotent diff output
			sort.Slice(res.Diff, func(a, b int) bool {
				ka := res.Diff[a].Resource + "|" + res.Diff[a].Key + "|" + res.Diff[a].Field
				kb := res.Diff[b].Resource + "|" + res.Diff[b].Key + "|" + res.Diff[b].Field
				return ka < kb
			})
			report.Sources[idx] = res
		}(i, src)
	}
	wg.Wait()
	return report
}

func toFloat64(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}
