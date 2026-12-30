package engine

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	numericPoolIDRe   = regexp.MustCompile(`^[0-9]+$`)
	validByIdDeviceRe = regexp.MustCompile(`^/dev/disk/by-id/[A-Za-z0-9._:-]+$`)
)

// ZfsVdevNode represents one line inside a zpool status/import config tree.
type ZfsVdevNode struct {
	Name        string `json:"name"`
	Indent      int    `json:"indent"`
	State       string `json:"state"`
	ReadErrors  int64  `json:"readErrors"`
	WriteErrors int64  `json:"writeErrors"`
	CksumErrors int64  `json:"cksumErrors"`
}

// ZfsDetailedPool represents a live imported ZFS pool with status and properties.
type ZfsDetailedPool struct {
	Name          string        `json:"name"`
	GUID          string        `json:"guid"`
	SizeBytes     uint64        `json:"sizeBytes"`
	AllocBytes    uint64        `json:"allocBytes"`
	FreeBytes     uint64        `json:"freeBytes"`
	Checkpoint    string        `json:"checkpoint"`
	Fragmentation int           `json:"fragmentation"`
	CapacityPct   int           `json:"capacityPct"`
	Dedup         string        `json:"dedup"`
	Health        string        `json:"health"`
	AltRoot       string        `json:"altRoot"`
	Ashift        int           `json:"ashift"`
	Autotrim      string        `json:"autotrim"`
	Autoexpand    string        `json:"autoexpand"`
	Failmode      string        `json:"failmode"`
	ReadOnly      string        `json:"readOnly"`
	Topology      string        `json:"topology"`
	StatusText    string        `json:"statusText"`
	ActionText    string        `json:"actionText"`
	ScanLine      string        `json:"scanLine"`
	ErrorsLine    string        `json:"errorsLine"`
	Vdevs         []ZfsVdevNode `json:"vdevs"`
	RawStatus     string        `json:"rawStatus"`
}

// ZfsImportablePool represents an unimported ZFS pool discovered via zpool import.
type ZfsImportablePool struct {
	Name          string        `json:"name"`
	ID            string        `json:"id"`
	State         string        `json:"state"`
	Status        string        `json:"status"`
	Action        string        `json:"action"`
	RequiresForce bool          `json:"requiresForce"`
	Topology      string        `json:"topology"`
	Vdevs         []ZfsVdevNode `json:"vdevs"`
	RawConfig     string        `json:"rawConfig"`
}

// ZfsLiveDataset represents a live ZFS filesystem or zvol.
type ZfsLiveDataset struct {
	Name          string `json:"name"`
	Type          string `json:"type"`
	UsedBytes     uint64 `json:"usedBytes"`
	AvailBytes    uint64 `json:"availBytes"`
	ReferBytes    uint64 `json:"referBytes"`
	Mountpoint    string `json:"mountpoint"`
	Compression   string `json:"compression"`
	CompressRatio string `json:"compressRatio"`
	RecordSize    string `json:"recordSize"`
	VolSizeBytes  uint64 `json:"volSizeBytes"`
	QuotaBytes    uint64 `json:"quotaBytes"`
	ReadOnly      string `json:"readOnly"`
	Encryption    string `json:"encryption"`
	KeyStatus     string `json:"keyStatus"`
}

// ZfsManagementOverview is the unified response for GET /v1/zfs/overview.
type ZfsManagementOverview struct {
	ZfsInstalled    bool                `json:"zfsInstalled"`
	ActivePools     []ZfsDetailedPool   `json:"activePools"`
	ImportablePools []ZfsImportablePool `json:"importablePools"`
	Datasets        []ZfsLiveDataset    `json:"datasets"`
	Snapshots       []ZfsSnapshotInfo   `json:"snapshots"`
	Disks           []DiskInventoryItem `json:"disks"`
}

// ZfsImportRequest configures importing a discovered pool.
type ZfsImportRequest struct {
	PoolOrID string `json:"poolOrId"`
	NewName  string `json:"newName,omitempty"`
	Force    bool   `json:"force"`
	ReadOnly bool   `json:"readOnly"`
	UseById  bool   `json:"useById"`
	AltRoot  string `json:"altRoot,omitempty"`
}

// ZfsCreatePoolRequest configures direct zpool create execution.
type ZfsCreatePoolRequest struct {
	Name        string   `json:"name"`
	Topology    string   `json:"topology"`
	Disks       []string `json:"disks"`
	Ashift      int      `json:"ashift"`
	Autotrim    bool     `json:"autotrim"`
	Compression string   `json:"compression"`
	Force       bool     `json:"force"`
}

// ZfsCreateDatasetRequest configures direct zfs create execution.
type ZfsCreateDatasetRequest struct {
	Name        string `json:"name"`
	Type        string `json:"type"` // filesystem or volume
	Compression string `json:"compression,omitempty"`
	RecordSize  string `json:"recordSize,omitempty"`
	QuotaGb     int    `json:"quotaGb,omitempty"`
	VolSizeGb   int    `json:"volSizeGb,omitempty"`
	Mountpoint  string `json:"mountpoint,omitempty"`
}

func resolveZfsTool(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	if strings.Contains(os.Getenv("PATH"), "/usr/bin") {
		for _, dir := range []string{"/usr/sbin", "/sbin"} {
			cand := dir + "/" + name
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("%s is not installed on this system", name)
}

func inferTopologyFromVdevs(vdevs []ZfsVdevNode) string {
	for _, v := range vdevs {
		switch {
		case strings.HasPrefix(v.Name, "mirror"):
			return "mirror"
		case strings.HasPrefix(v.Name, "raidz3"):
			return "raidz3"
		case strings.HasPrefix(v.Name, "raidz2"):
			return "raidz2"
		case strings.HasPrefix(v.Name, "raidz1"), strings.HasPrefix(v.Name, "raidz"):
			return "raidz1"
		case strings.HasPrefix(v.Name, "draid"):
			return "draid"
		}
	}
	return "stripe"
}

func parseZpoolConfigLines(lines []string) []ZfsVdevNode {
	var nodes []ZfsVdevNode
	inConfig := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "config:") {
			inConfig = true
			continue
		}
		if !inConfig {
			continue
		}
		if trimmed == "" {
			if len(nodes) > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "NAME") || strings.HasPrefix(trimmed, "errors:") {
			if strings.HasPrefix(trimmed, "errors:") {
				break
			}
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		expanded := strings.ReplaceAll(raw, "\t", "        ")
		indent := len(expanded) - len(strings.TrimLeft(expanded, " "))
		node := ZfsVdevNode{
			Name:   fields[0],
			Indent: indent,
			State:  fields[1],
		}
		if len(fields) >= 5 {
			node.ReadErrors, _ = strconv.ParseInt(fields[2], 10, 64)
			node.WriteErrors, _ = strconv.ParseInt(fields[3], 10, 64)
			node.CksumErrors, _ = strconv.ParseInt(fields[4], 10, 64)
		}
		nodes = append(nodes, node)
	}
	return nodes
}

// ParseZpoolStatusOutput extracts structured status fields and vdev tree.
func ParseZpoolStatusOutput(out string, pool *ZfsDetailedPool) {
	pool.RawStatus = out
	lines := strings.Split(out, "\n")
	var currentField string
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(trimmed, "state:"):
			pool.Health = strings.TrimSpace(strings.TrimPrefix(trimmed, "state:"))
			currentField = ""
		case strings.HasPrefix(trimmed, "status:"):
			pool.StatusText = strings.TrimSpace(strings.TrimPrefix(trimmed, "status:"))
			currentField = "status"
		case strings.HasPrefix(trimmed, "action:"):
			pool.ActionText = strings.TrimSpace(strings.TrimPrefix(trimmed, "action:"))
			currentField = "action"
		case strings.HasPrefix(trimmed, "scan:"):
			pool.ScanLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "scan:"))
			currentField = "scan"
		case strings.HasPrefix(trimmed, "errors:"):
			pool.ErrorsLine = strings.TrimSpace(strings.TrimPrefix(trimmed, "errors:"))
			currentField = ""
		case strings.HasPrefix(trimmed, "config:") || strings.HasPrefix(trimmed, "see:"):
			currentField = ""
		case trimmed != "" && currentField != "":
			switch currentField {
			case "status":
				pool.StatusText += " " + trimmed
			case "action":
				pool.ActionText += " " + trimmed
			case "scan":
				pool.ScanLine += " " + trimmed
			}
		}
	}
	pool.Vdevs = parseZpoolConfigLines(lines)
	pool.Topology = inferTopologyFromVdevs(pool.Vdevs)
}

// ParseZpoolImportOutput parses `zpool import` discovery output into structured blocks.
func ParseZpoolImportOutput(out string) []ZfsImportablePool {
	var pools []ZfsImportablePool
	var cur *ZfsImportablePool
	var blockLines []string
	var curField string

	flush := func() {
		if cur == nil || cur.Name == "" {
			return
		}
		cur.Vdevs = parseZpoolConfigLines(blockLines)
		cur.Topology = inferTopologyFromVdevs(cur.Vdevs)
		cur.RawConfig = strings.TrimSpace(strings.Join(blockLines, "\n"))
		cur.RequiresForce = strings.Contains(cur.Action, "'-f'") ||
			strings.Contains(strings.ToLower(cur.Status), "another system")
		pools = append(pools, *cur)
	}

	for _, raw := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "pool:") {
			flush()
			cur = &ZfsImportablePool{
				Name:  strings.TrimSpace(strings.TrimPrefix(trimmed, "pool:")),
				Vdevs: []ZfsVdevNode{},
			}
			blockLines = []string{raw}
			curField = ""
			continue
		}
		if cur == nil {
			continue
		}
		blockLines = append(blockLines, raw)
		switch {
		case strings.HasPrefix(trimmed, "id:"):
			cur.ID = strings.TrimSpace(strings.TrimPrefix(trimmed, "id:"))
			curField = ""
		case strings.HasPrefix(trimmed, "state:"):
			cur.State = strings.TrimSpace(strings.TrimPrefix(trimmed, "state:"))
			curField = ""
		case strings.HasPrefix(trimmed, "status:"):
			cur.Status = strings.TrimSpace(strings.TrimPrefix(trimmed, "status:"))
			curField = "status"
		case strings.HasPrefix(trimmed, "action:"):
			cur.Action = strings.TrimSpace(strings.TrimPrefix(trimmed, "action:"))
			curField = "action"
		case strings.HasPrefix(trimmed, "config:") || strings.HasPrefix(trimmed, "see:") || trimmed == "":
			curField = ""
		case curField == "status":
			cur.Status += " " + trimmed
		case curField == "action":
			cur.Action += " " + trimmed
		}
	}
	flush()
	return pools
}

func readZpoolProps(zpoolBin, poolName string, dst *ZfsDetailedPool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, zpoolBin, "get", "-H", "-p", "-o", "property,value", "ashift,autotrim,autoexpand,failmode,readonly", poolName).Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "ashift":
			dst.Ashift, _ = strconv.Atoi(fields[1])
		case "autotrim":
			dst.Autotrim = fields[1]
		case "autoexpand":
			dst.Autoexpand = fields[1]
		case "failmode":
			dst.Failmode = fields[1]
		case "readonly":
			dst.ReadOnly = fields[1]
		}
	}
}

func listDetailedZfsPools(zpoolBin string) []ZfsDetailedPool {
	var pools []ZfsDetailedPool
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, zpoolBin, "list", "-H", "-p", "-o", "name,size,alloc,free,ckpoint,frag,cap,dedup,health,altroot,guid").Output()
	if err != nil {
		return pools
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 11 {
			continue
		}
		sizeB, _ := strconv.ParseUint(f[1], 10, 64)
		allocB, _ := strconv.ParseUint(f[2], 10, 64)
		freeB, _ := strconv.ParseUint(f[3], 10, 64)
		frag, _ := strconv.Atoi(strings.TrimSuffix(f[5], "%"))
		capPct, _ := strconv.Atoi(strings.TrimSuffix(f[6], "%"))
		p := ZfsDetailedPool{
			Name:          f[0],
			SizeBytes:     sizeB,
			AllocBytes:    allocB,
			FreeBytes:     freeB,
			Checkpoint:    f[4],
			Fragmentation: frag,
			CapacityPct:   capPct,
			Dedup:         f[7],
			Health:        f[8],
			AltRoot:       f[9],
			GUID:          f[10],
			Vdevs:         []ZfsVdevNode{},
		}
		readZpoolProps(zpoolBin, p.Name, &p)
		sCtx, sCancel := context.WithTimeout(context.Background(), 5*time.Second)
		stOut, _ := exec.CommandContext(sCtx, zpoolBin, "status", "-v", p.Name).CombinedOutput()
		sCancel()
		ParseZpoolStatusOutput(string(stOut), &p)
		pools = append(pools, p)
	}
	return pools
}

func listLiveZfsDatasets(zfsBin string) []ZfsLiveDataset {
	var datasets []ZfsLiveDataset
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, zfsBin, "list", "-H", "-p", "-t", "filesystem,volume", "-o", "name,type,used,avail,refer,mountpoint,compression,compressratio,recordsize,volsize,quota,readonly,encryption,keystatus").Output()
	if err != nil {
		return datasets
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 14 {
			continue
		}
		used, _ := strconv.ParseUint(f[2], 10, 64)
		avail, _ := strconv.ParseUint(f[3], 10, 64)
		refer, _ := strconv.ParseUint(f[4], 10, 64)
		volSize, _ := strconv.ParseUint(f[9], 10, 64)
		quota, _ := strconv.ParseUint(f[10], 10, 64)
		datasets = append(datasets, ZfsLiveDataset{
			Name:          f[0],
			Type:          f[1],
			UsedBytes:     used,
			AvailBytes:    avail,
			ReferBytes:    refer,
			Mountpoint:    f[5],
			Compression:   f[6],
			CompressRatio: f[7],
			RecordSize:    f[8],
			VolSizeBytes:  volSize,
			QuotaBytes:    quota,
			ReadOnly:      f[11],
			Encryption:    f[12],
			KeyStatus:     f[13],
		})
	}
	return datasets
}

// GetZfsManagementOverview collects live active pools, importable pools, datasets, snapshots, and disks.
func (m *NasManager) GetZfsManagementOverview() ZfsManagementOverview {
	overview := ZfsManagementOverview{
		ActivePools:     []ZfsDetailedPool{},
		ImportablePools: []ZfsImportablePool{},
		Datasets:        []ZfsLiveDataset{},
		Snapshots:       []ZfsSnapshotInfo{},
		Disks:           []DiskInventoryItem{},
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return overview
	}
	overview.ZfsInstalled = true
	overview.ActivePools = listDetailedZfsPools(zpoolBin)

	impCtx, impCancel := context.WithTimeout(context.Background(), 8*time.Second)
	impOut, _ := exec.CommandContext(impCtx, zpoolBin, "import").CombinedOutput()
	impCancel()
	overview.ImportablePools = ParseZpoolImportOutput(string(impOut))

	if zfsBin, zerr := resolveZfsTool("zfs"); zerr == nil {
		overview.Datasets = listLiveZfsDatasets(zfsBin)
	}
	if snaps := m.ListSnapshots(); snaps != nil {
		overview.Snapshots = snaps
	}
	if disks := m.DiscoverDisks(); disks != nil {
		overview.Disks = disks
	}
	return overview
}

func isValidZfsPoolTarget(poolOrID string) bool {
	return validZfsPath(poolOrID, false) || numericPoolIDRe.MatchString(poolOrID)
}

func isValidZfsDiskArg(dev string) bool {
	if strings.Contains(dev, "..") {
		return false
	}
	return validInstallZfsDevice(dev) || validByIdDeviceRe.MatchString(dev)
}

// ImportZfsPool imports a discovered ZFS pool by name or numeric pool ID.
func (m *NasManager) ImportZfsPool(req ZfsImportRequest) (string, error) {
	target := strings.TrimSpace(req.PoolOrID)
	if !isValidZfsPoolTarget(target) {
		return "", fmt.Errorf("invalid ZFS pool name or ID %q", req.PoolOrID)
	}
	newName := strings.TrimSpace(req.NewName)
	if newName != "" && !validZfsPath(newName, false) {
		return "", fmt.Errorf("invalid new pool name %q", req.NewName)
	}
	altRoot := strings.TrimSpace(req.AltRoot)
	if altRoot != "" {
		if !strings.HasPrefix(altRoot, "/mnt/") || !validZfsPath(strings.TrimPrefix(altRoot, "/mnt/"), false) {
			return "", fmt.Errorf("altRoot must match /mnt/<pool>")
		}
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return "", err
	}
	buildArgs := func(useById bool) []string {
		args := []string{"import"}
		if req.Force {
			args = append(args, "-f")
		}
		if req.ReadOnly {
			args = append(args, "-o", "readonly=on")
		}
		if useById {
			if st, serr := os.Stat("/dev/disk/by-id"); serr == nil && st.IsDir() {
				args = append(args, "-d", "/dev/disk/by-id")
			}
		}
		if altRoot != "" {
			args = append(args, "-R", altRoot)
		}
		args = append(args, target)
		if newName != "" {
			args = append(args, newName)
		}
		return args
	}

	args := buildArgs(req.UseById)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, zpoolBin, args...).CombinedOutput()
	if runErr != nil && req.UseById && strings.Contains(string(out), "no such pool") {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel2()
		args2 := buildArgs(false)
		out2, runErr2 := exec.CommandContext(ctx2, zpoolBin, args2...).CombinedOutput()
		if runErr2 != nil {
			return "", fmt.Errorf("zpool import failed: %s (%w)", strings.TrimSpace(string(out2)), runErr2)
		}
		return strings.TrimSpace(string(out2)), nil
	}
	if runErr != nil {
		return "", fmt.Errorf("zpool import failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return strings.TrimSpace(string(out)), nil
}

// ExportZfsPool exports a live ZFS pool (refusing the zroot boot pool).
func (m *NasManager) ExportZfsPool(pool string, force bool) (string, error) {
	p := strings.TrimSpace(pool)
	if !validZfsPath(p, false) {
		return "", fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	if p == "zroot" {
		return "", fmt.Errorf("refusing to export active boot pool zroot")
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return "", err
	}
	args := []string{"export"}
	if force {
		args = append(args, "-f")
	}
	args = append(args, p)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, zpoolBin, args...).CombinedOutput()
	if runErr != nil {
		return "", fmt.Errorf("zpool export failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return strings.TrimSpace(string(out)), nil
}

// ScrubZfsPoolAdvanced starts or stops a scrub on a live pool.
func (m *NasManager) ScrubZfsPoolAdvanced(pool string, stop bool) (string, error) {
	p := strings.TrimSpace(pool)
	if !validZfsPath(p, false) {
		return "", fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return "", err
	}
	args := []string{"scrub"}
	if stop {
		args = append(args, "-s")
	}
	args = append(args, p)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, zpoolBin, args...).CombinedOutput()
	if runErr != nil {
		return "", fmt.Errorf("zpool scrub failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return strings.TrimSpace(string(out)), nil
}

// ClearZfsPoolErrors clears transient device error counts on a pool.
func (m *NasManager) ClearZfsPoolErrors(pool string) (string, error) {
	p := strings.TrimSpace(pool)
	if !validZfsPath(p, false) {
		return "", fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, zpoolBin, "clear", p).CombinedOutput()
	if runErr != nil {
		return "", fmt.Errorf("zpool clear failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return strings.TrimSpace(string(out)), nil
}

// SetZfsPoolProperty updates an allowlisted zpool property.
func (m *NasManager) SetZfsPoolProperty(pool, prop, value string) error {
	p := strings.TrimSpace(pool)
	if !validZfsPath(p, false) {
		return fmt.Errorf("invalid ZFS pool name %q", pool)
	}
	allowed := map[string]map[string]bool{
		"autotrim":   {"on": true, "off": true},
		"autoexpand": {"on": true, "off": true},
		"failmode":   {"wait": true, "continue": true, "panic": true},
	}
	vals, ok := allowed[prop]
	if !ok || !vals[value] {
		return fmt.Errorf("unsupported zpool property %s=%s", prop, value)
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, runErr := exec.CommandContext(ctx, zpoolBin, "set", prop+"="+value, p).CombinedOutput(); runErr != nil {
		return fmt.Errorf("zpool set %s=%s %s failed: %s (%w)", prop, value, p, strings.TrimSpace(string(out)), runErr)
	}
	return nil
}

// CreateZfsPoolDirect creates a new OpenZFS pool directly on the host.
func (m *NasManager) CreateZfsPoolDirect(req ZfsCreatePoolRequest) (string, error) {
	name := strings.TrimSpace(req.Name)
	if !validZfsPath(name, false) {
		return "", fmt.Errorf("invalid ZFS pool name %q", req.Name)
	}
	topo := strings.ToLower(strings.TrimSpace(req.Topology))
	if topo == "" {
		topo = "mirror"
	}
	switch topo {
	case "stripe", "mirror", "raidz1", "raidz2", "raidz3":
	default:
		return "", fmt.Errorf("unsupported ZFS topology %q", req.Topology)
	}
	if len(req.Disks) == 0 {
		return "", fmt.Errorf("at least one disk is required")
	}
	for _, d := range req.Disks {
		if !isValidZfsDiskArg(d) {
			return "", fmt.Errorf("disallowed disk path %q", d)
		}
	}
	ashift := req.Ashift
	if ashift == 0 {
		ashift = 12
	}
	if ashift < 9 || ashift > 16 {
		return "", fmt.Errorf("invalid ashift %d (expected 9..16)", ashift)
	}
	comp := strings.ToLower(strings.TrimSpace(req.Compression))
	if comp == "" {
		comp = "lz4"
	}
	if comp != "lz4" && comp != "zstd" && comp != "off" {
		return "", fmt.Errorf("invalid compression %q (expected lz4, zstd, or off)", comp)
	}
	zpoolBin, err := resolveZfsTool("zpool")
	if err != nil {
		return "", err
	}
	autotrim := "off"
	if req.Autotrim {
		autotrim = "on"
	}
	args := []string{"create"}
	if req.Force {
		args = append(args, "-f")
	}
	args = append(args,
		"-o", fmt.Sprintf("ashift=%d", ashift),
		"-o", "autotrim="+autotrim,
		"-O", "compression="+comp,
		"-m", "/mnt/"+name,
		name,
	)
	if topo != "stripe" {
		args = append(args, topo)
	}
	args = append(args, req.Disks...)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, zpoolBin, args...).CombinedOutput()
	if runErr != nil {
		return "", fmt.Errorf("zpool create failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return strings.TrimSpace(string(out)), nil
}

// CreateZfsDatasetDirect creates a ZFS filesystem or zvol directly.
func (m *NasManager) CreateZfsDatasetDirect(req ZfsCreateDatasetRequest) error {
	name := strings.TrimSpace(req.Name)
	if !validZfsPath(name, true) || !strings.Contains(name, "/") {
		return fmt.Errorf("invalid dataset name %q (expected pool/dataset)", req.Name)
	}
	zfsBin, err := resolveZfsTool("zfs")
	if err != nil {
		return err
	}
	args := []string{"create"}
	if req.Compression != "" {
		if req.Compression != "lz4" && req.Compression != "zstd" && req.Compression != "off" {
			return fmt.Errorf("invalid compression %q", req.Compression)
		}
		args = append(args, "-o", "compression="+req.Compression)
	}
	if req.Type == "volume" {
		if req.VolSizeGb <= 0 {
			return fmt.Errorf("volSizeGb must be > 0 for zvol creation")
		}
		args = append(args, "-V", fmt.Sprintf("%dG", req.VolSizeGb))
	} else {
		if req.QuotaGb > 0 {
			args = append(args, "-o", fmt.Sprintf("quota=%dG", req.QuotaGb))
		}
		if req.RecordSize != "" {
			if !regexp.MustCompile(`^(4|8|16|32|64|128|256|512|1024)[KkMm]$|^1[Mm]$`).MatchString(req.RecordSize) {
				return fmt.Errorf("invalid recordsize %q", req.RecordSize)
			}
			args = append(args, "-o", "recordsize="+req.RecordSize)
		}
		if req.Mountpoint != "" {
			if !strings.HasPrefix(req.Mountpoint, "/mnt/") || strings.Contains(req.Mountpoint, "..") {
				return fmt.Errorf("mountpoint must reside under /mnt/")
			}
			args = append(args, "-o", "mountpoint="+req.Mountpoint)
		}
	}
	args = append(args, name)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, runErr := exec.CommandContext(ctx, zfsBin, args...).CombinedOutput(); runErr != nil {
		return fmt.Errorf("zfs create failed: %s (%w)", strings.TrimSpace(string(out)), runErr)
	}
	return nil
}

// DestroyZfsDatasetDirect destroys a non-protected ZFS dataset or zvol.
func (m *NasManager) DestroyZfsDatasetDirect(dataset string) error {
	ds := strings.TrimSpace(dataset)
	if !validZfsPath(ds, true) || !strings.Contains(ds, "/") {
		return fmt.Errorf("invalid dataset name %q (top-level pools cannot be destroyed here)", dataset)
	}
	protected := map[string]bool{
		"tank/containerd":    true,
		"tank/kubelet":       true,
		"tank/k3s-snapshots": true,
	}
	if ds == "zroot" || strings.HasPrefix(ds, "zroot/") || protected[ds] {
		return fmt.Errorf("refusing to destroy protected system dataset %q", ds)
	}
	zfsBin, err := resolveZfsTool("zfs")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if out, runErr := exec.CommandContext(ctx, zfsBin, "destroy", ds).CombinedOutput(); runErr != nil {
		return fmt.Errorf("zfs destroy %s failed: %s (%w)", ds, strings.TrimSpace(string(out)), runErr)
	}
	return nil
}
