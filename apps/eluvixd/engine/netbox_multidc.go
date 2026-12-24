package engine

import (
	"context"
	"fmt"
	"net/http"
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
