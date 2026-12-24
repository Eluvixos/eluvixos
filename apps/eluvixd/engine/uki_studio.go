package engine

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var ukiBuildNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

var allowedUkiSKUs = map[string]string{
	"sku-vm-virtio":              "KVM / QEMU / Proxmox VirtIO Edge NGFW (x86_64)",
	"sku-x86-intel-n100-i226":    "Intel N100 / Atom + I225/I226 2.5G Appliance (x86_64)",
	"sku-x86-enterprise-10g-25g": "Intel Xeon / E810 / Mellanox ConnectX 10G/25G Edge (x86_64)",
	"sku-arm64-router":           "ARM64 / Cortex-A72+ Bare-Metal Router (aarch64)",
}

var allowedUkiFeatureNames = map[string]string{
	"nic-intel-all":    "Intel 1G/2.5G/10G/25G/100G NIC Drivers (e1000e, igb, igc, ixgbe, i40e, ice)",
	"nic-realtek":      "Realtek 1G/2.5G/5G Ethernet (r8169)",
	"nic-broadcom":     "Broadcom NetXtreme / Tigon3 (bnxt, tg3)",
	"nic-usb":          "USB-Ethernet Adapters (RTL8152/8156, ASIX, CDC)",
	"storage-nvme-sata": "NVMe & AHCI SATA Local Disks (ESP + cidata)",
	"storage-usb":      "USB Flash / Rescue Media & UAS",
	"ebpf-btf":         "eBPF Syscall, JIT Hardening, CO-RE BTF & XDP Sockets",
	"watchdog-hw":       "Hardware Watchdogs (iTCO_wdt, sp5100_tco, softdog)",
	"routing-vlan-bond": "VLAN 802.1Q, Linux Bridges, LACP Bonding & Multi-Table VRF",
	"threat-harvester":  "Opt-In eBPF Threat Harvester (TCX + Ringbuf)",
}

type UkiSkuInfo struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Arch        string `json:"arch"`
}

type UkiFeaturePackInfo struct {
	ID          string `json:"id"`
	Description string `json:"description"`
}

type UkiPluginContributionView struct {
	PluginID    string             `json:"pluginId"`
	Name        string             `json:"name"`
	Version     string             `json:"version"`
	Enabled     bool               `json:"enabled"`
	Description string             `json:"description,omitempty"`
	Kconfig     []string           `json:"kconfig,omitempty"`
	Binaries    []PluginEdgeUkiBinary `json:"binaries,omitempty"`
	Files       []PluginEdgeUkiFile   `json:"files,omitempty"`
	Services    []PluginEdgeUkiService `json:"services,omitempty"`
}

type UkiBuiltArtifact struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Filename        string   `json:"filename"`
	Kind            string   `json:"kind"` // "efi" | "initramfs" | "kconfig" | "manifest"
	SKU             string   `json:"sku,omitempty"`
	Arch            string   `json:"arch,omitempty"`
	SizeBytes       int64    `json:"sizeBytes"`
	SHA256          string   `json:"sha256,omitempty"`
	Features        []string `json:"features,omitempty"`
	EmbeddedPlugins []string `json:"embeddedPlugins,omitempty"`
	CreatedAt       string   `json:"createdAt"`
	Path            string   `json:"-"`
}

type UkiStudioCatalogState struct {
	ToolchainReady    bool                        `json:"toolchainReady"`
	BuilderScriptPath string                      `json:"builderScriptPath,omitempty"`
	MissingTools      []string                    `json:"missingTools,omitempty"`
	Skus              []UkiSkuInfo                `json:"skus"`
	Features          []UkiFeaturePackInfo        `json:"features"`
	Plugins           []UkiPluginContributionView `json:"plugins"`
	Artifacts         []UkiBuiltArtifact          `json:"artifacts"`
	TaskProgress      *KernelTaskProgress         `json:"taskProgress,omitempty"`
}

type UkiExtraBinaryInput struct {
	Name     string `json:"name"`
	HostPath string `json:"hostPath"`
	DestPath string `json:"destPath"`
	SHA256   string `json:"sha256,omitempty"`
}

type UkiExtraFileInput struct {
	DestPath string `json:"destPath"`
	HostPath string `json:"hostPath,omitempty"`
	Content  string `json:"content,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

type UkiBuildRequest struct {
	Name          string                 `json:"name"`
	SkuProfile    string                 `json:"skuProfile"`
	Mode          string                 `json:"mode"` // "initramfs-only" | "full-uki"
	Goamd64       string                 `json:"goamd64,omitempty"`
	KCFLAGS       string                 `json:"kcflags,omitempty"`
	Features      []string               `json:"features"`
	CustomKconfig []string               `json:"customKconfig"`
	PluginIDs     []string               `json:"pluginIds"`
	ExtraBinaries []UkiExtraBinaryInput  `json:"extraBinaries,omitempty"`
	ExtraFiles    []UkiExtraFileInput    `json:"extraFiles,omitempty"`
	ExtraServices []PluginEdgeUkiService `json:"extraServices,omitempty"`
	ExtraCmdline  string                 `json:"extraCmdline,omitempty"`
	HubURL        string                 `json:"hubUrl,omitempty"`
}

type ukiRecipeBinary struct {
	Name     string `json:"name"`
	HostPath string `json:"hostPath"`
	DestPath string `json:"destPath"`
	SHA256   string `json:"sha256,omitempty"`
	PluginID string `json:"pluginId,omitempty"`
}

type ukiRecipeFile struct {
	DestPath string `json:"destPath"`
	HostPath string `json:"hostPath,omitempty"`
	Content  string `json:"content,omitempty"`
	Mode     string `json:"mode,omitempty"`
	PluginID string `json:"pluginId,omitempty"`
}

type ukiCompiledRecipe struct {
	Name          string                 `json:"name"`
	SkuProfile    string                 `json:"skuProfile"`
	Mode          string                 `json:"mode"`
	Goamd64       string                 `json:"goamd64,omitempty"`
	KCFLAGS       string                 `json:"kcflags,omitempty"`
	Features      []string               `json:"features"`
	PluginIDs     []string               `json:"pluginIds"`
	PluginKconfig []string               `json:"pluginKconfig"`
	CustomKconfig []string               `json:"customKconfig"`
	Binaries      []ukiRecipeBinary      `json:"binaries"`
	Files         []ukiRecipeFile        `json:"files"`
	Services      []PluginEdgeUkiService `json:"services"`
	ExtraCmdline  string                 `json:"extraCmdline,omitempty"`
	HubURL        string                 `json:"hubUrl,omitempty"`
}

type UkiRecipePreview struct {
	Success    bool   `json:"success"`
	RecipeJSON string `json:"recipeJson"`
	CliCommand string `json:"cliCommand"`
	Kconfig    string `json:"kconfig"`
}

type UkiStudioManager struct {
	mu                     sync.RWMutex
	buildActive            atomic.Bool
	buildsDir              string
	uploadsDir             string
	pluginsBaseDir         string
	scriptCandidates       []string
	repoOutputDir          string
	listPluginDefsFn       func() []PluginDefinition
	isPluginEnabledFn      func(string) bool
	allowedHostPathRoots   []string
}

func NewUkiStudioManager() *UkiStudioManager {
	stateDir := "/var/lib/eluvixos"
	if _, err := os.Stat(stateDir); os.IsNotExist(err) {
		if _, legErr := os.Stat("/var/lib/axonwall"); legErr == nil {
			stateDir = "/var/lib/axonwall"
		}
	}
	if v := strings.TrimSpace(os.Getenv("ELUVIXOS_STATE_DIR")); v != "" {
		stateDir = v
	} else if v := strings.TrimSpace(os.Getenv("AXONWALL_STATE_DIR")); v != "" {
		stateDir = v
	}
	return &UkiStudioManager{
		buildsDir:      filepath.Join(stateDir, "edge-uki", "builds"),
		uploadsDir:     filepath.Join(stateDir, "edge-uki", "uploads"),
		pluginsBaseDir: filepath.Join(stateDir, "plugins"),
		scriptCandidates: []string{
			"/usr/share/eluvixos/edge-uki/build-edge-uki.sh",
			"/usr/share/axonwall/edge-uki/build-edge-uki.sh",
			"packaging/edge-uki/build-edge-uki.sh",
			"../../packaging/edge-uki/build-edge-uki.sh",
		},
		repoOutputDir: "packaging/edge-uki/output",
		allowedHostPathRoots: []string{
			filepath.Join(stateDir, "edge-uki", "uploads"),
			filepath.Join(stateDir, "plugins"),
			"/usr/local/bin",
			"/usr/bin",
		},
	}
}

func (m *UkiStudioManager) resolveBuilderScript() string {
	for _, cand := range m.scriptCandidates {
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			if abs, aErr := filepath.Abs(cand); aErr == nil {
				return abs
			}
			return cand
		}
	}
	return ""
}

func (m *UkiStudioManager) allPluginDefinitions() []PluginDefinition {
	if m.listPluginDefsFn != nil {
		return m.listPluginDefsFn()
	}
	return append(GetCorePluginDefinitions(), GetExtensionPluginDefinitions()...)
}

func (m *UkiStudioManager) validateAllowedHostSourcePath(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return "", fmt.Errorf("host source path %q must be an absolute path", rawPath)
	}
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("resolve host source path %q: %w", rawPath, err)
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("host source path %q must point to an existing regular file", rawPath)
	}
	for _, root := range m.allowedHostPathRoots {
		cleanRoot, rErr := filepath.EvalSymlinks(root)
		if rErr != nil {
			cleanRoot = filepath.Clean(root)
		}
		if resolved == cleanRoot || strings.HasPrefix(resolved, cleanRoot+string(filepath.Separator)) {
			return resolved, nil
		}
	}
	return "", fmt.Errorf("host source path %q is outside allowlisted UKI asset roots", rawPath)
}

func (m *UkiStudioManager) InspectCatalog(taskMgr *TaskManager, upid string) UkiStudioCatalogState {
	scriptPath := m.resolveBuilderScript()
	var missing []string
	if scriptPath == "" {
		missing = append(missing, "build-edge-uki.sh")
	}
	for _, tool := range []string{"go", "python3", "cpio", "gzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}

	skus := make([]UkiSkuInfo, 0, len(allowedUkiSKUs))
	for id, desc := range allowedUkiSKUs {
		arch := "amd64"
		if id == "sku-arm64-router" {
			arch = "arm64"
		}
		skus = append(skus, UkiSkuInfo{ID: id, Description: desc, Arch: arch})
	}
	sort.Slice(skus, func(i, j int) bool { return skus[i].ID < skus[j].ID })

	features := make([]UkiFeaturePackInfo, 0, len(allowedUkiFeatureNames))
	for id, desc := range allowedUkiFeatureNames {
		features = append(features, UkiFeaturePackInfo{ID: id, Description: desc})
	}
	sort.Slice(features, func(i, j int) bool { return features[i].ID < features[j].ID })

	var pluginViews []UkiPluginContributionView
	for _, def := range m.allPluginDefinitions() {
		if def.EdgeUki == nil {
			continue
		}
		enabled := def.DefaultEnabled
		if m.isPluginEnabledFn != nil {
			enabled = m.isPluginEnabledFn(def.ID)
		}
		pluginViews = append(pluginViews, UkiPluginContributionView{
			PluginID:    def.ID,
			Name:        def.Name,
			Version:     def.Version,
			Enabled:     enabled,
			Description: def.EdgeUki.Description,
			Kconfig:     append([]string(nil), def.EdgeUki.Kconfig...),
			Binaries:    append([]PluginEdgeUkiBinary(nil), def.EdgeUki.Binaries...),
			Files:       append([]PluginEdgeUkiFile(nil), def.EdgeUki.Files...),
			Services:    append([]PluginEdgeUkiService(nil), def.EdgeUki.Services...),
		})
	}
	sort.Slice(pluginViews, func(i, j int) bool { return pluginViews[i].PluginID < pluginViews[j].PluginID })

	artifacts := m.listArtifacts()
	var tp *KernelTaskProgress
	if taskMgr != nil && strings.TrimSpace(upid) != "" {
		if task, err := taskMgr.GetTask(upid); err == nil {
			tp = &KernelTaskProgress{
				Task:    task,
				LogTail: readLogTailLines(task.LogFile, 120),
			}
		}
	}

	return UkiStudioCatalogState{
		ToolchainReady:    scriptPath != "" && len(missing) == 0,
		BuilderScriptPath: scriptPath,
		MissingTools:      missing,
		Skus:              skus,
		Features:          features,
		Plugins:           pluginViews,
		Artifacts:         artifacts,
		TaskProgress:      tp,
	}
}

func (m *UkiStudioManager) listArtifacts() []UkiBuiltArtifact {
	var dirs []string
	if m.buildsDir != "" {
		dirs = append(dirs, m.buildsDir)
	}
	if m.repoOutputDir != "" {
		if m.repoOutputDir != m.buildsDir {
			dirs = append(dirs, m.repoOutputDir)
		}
		// Fallback relative path when running inside apps/eluvixd during dev
		alt := filepath.Join("..", "..", m.repoOutputDir)
		if alt != m.buildsDir {
			dirs = append(dirs, alt)
		}
	}

	seenPaths := make(map[string]bool)
	var out []UkiBuiltArtifact

	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			if ent.IsDir() {
				continue
			}
			fname := ent.Name()
			kind := ""
			baseName := ""
			switch {
			case strings.HasSuffix(fname, ".efi"):
				kind = "efi"
				baseName = strings.TrimSuffix(fname, ".efi")
			case strings.HasSuffix(fname, "-initramfs.cpio.gz"):
				kind = "initramfs"
				baseName = strings.TrimSuffix(fname, "-initramfs.cpio.gz")
			default:
				continue
			}
			fullPath, _ := filepath.Abs(filepath.Join(dir, fname))
			if seenPaths[fullPath] {
				continue
			}
			seenPaths[fullPath] = true
			info, err := ent.Info()
			if err != nil {
				continue
			}
			art := UkiBuiltArtifact{
				ID:        fname,
				Name:      baseName,
				Filename:  fname,
				Kind:      kind,
				SizeBytes: info.Size(),
				CreatedAt: info.ModTime().UTC().Format(time.RFC3339),
				Path:      fullPath,
			}
			// Read sidecar .sha256 if present
			if shaRaw, sErr := os.ReadFile(fullPath + ".sha256"); sErr == nil {
				fields := strings.Fields(string(shaRaw))
				if len(fields) > 0 && sha256HexPattern.MatchString(fields[0]) {
					art.SHA256 = strings.ToLower(fields[0])
				}
			}
			// Read sidecar .manifest.json metadata if present
			manifestPath := filepath.Join(filepath.Dir(fullPath), baseName+".manifest.json")
			if manRaw, mErr := os.ReadFile(manifestPath); mErr == nil {
				var man struct {
					SKU      string   `json:"sku"`
					Arch     string   `json:"arch"`
					Features []string `json:"features"`
					Plugins  []string `json:"plugins"`
				}
				if json.Unmarshal(manRaw, &man) == nil {
					art.SKU = man.SKU
					art.Arch = man.Arch
					art.Features = man.Features
					art.EmbeddedPlugins = man.Plugins
				}
			}
			out = append(out, art)
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind == "efi"
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out
}

// ResolveEfiArtifact resolves an `.efi` build by filename/ID or SKU and verifies its SHA-256 on disk.
func (m *UkiStudioManager) ResolveEfiArtifact(buildIDOrSKU string) (string, string, string, error) {
	target := strings.TrimSpace(buildIDOrSKU)
	arts := m.listArtifacts()
	for _, art := range arts {
		if art.Kind != "efi" {
			continue
		}
		if art.ID == target || art.Name == target || (target != "" && art.SKU == target && art.Name == "axonwall-edge-"+target) {
			sum, err := computeFileSHA256Hex(art.Path)
			if err != nil {
				return "", "", "", err
			}
			return art.Path, sum, art.Filename, nil
		}
	}
	return "", "", "", fmt.Errorf("UKI .efi artifact %q not found on Hub", buildIDOrSKU)
}

func computeFileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// CompileRecipe validates a UKI build specification and expands selected plugin contributions.
func (m *UkiStudioManager) CompileRecipe(req UkiBuildRequest) (ukiCompiledRecipe, UkiRecipePreview, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "custom-edge-uki"
	}
	if !ukiBuildNameRe.MatchString(name) {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid build name %q", req.Name)
	}
	sku := strings.TrimSpace(req.SkuProfile)
	if sku == "" {
		sku = "sku-vm-virtio"
	}
	if _, ok := allowedUkiSKUs[sku]; !ok {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("unknown SKU profile %q", sku)
	}
	mode := strings.TrimSpace(req.Mode)
	if mode == "" {
		mode = "initramfs-only"
	}
	if mode != "initramfs-only" && mode != "full-uki" {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid build mode %q (expected initramfs-only or full-uki)", req.Mode)
	}
	goamd64 := strings.TrimSpace(req.Goamd64)
	switch goamd64 {
	case "", "v1", "v2", "v3", "v4":
	default:
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid goamd64 %q", req.Goamd64)
	}
	if strings.ContainsAny(req.KCFLAGS, ";|&$`\n\r") {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid characters in kcflags")
	}
	if strings.ContainsAny(req.ExtraCmdline, "\n\r\x00\"`$") {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid characters in extraCmdline")
	}
	if strings.ContainsAny(req.HubURL, "\n\r\x00\"`$") {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid characters in hubUrl")
	}

	var cleanFeatures []string
	seenFeat := make(map[string]bool)
	for _, f := range req.Features {
		ft := strings.TrimSpace(f)
		if ft == "" {
			continue
		}
		if _, ok := allowedUkiFeatureNames[ft]; !ok {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("unknown UKI kernel feature %q", f)
		}
		if !seenFeat[ft] {
			seenFeat[ft] = true
			cleanFeatures = append(cleanFeatures, ft)
		}
	}

	var cleanCustomKconfig []string
	for _, kline := range req.CustomKconfig {
		trimmed := strings.TrimSpace(kline)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if err := validateUkiKconfigLine(trimmed); err != nil {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, err
		}
		cleanCustomKconfig = append(cleanCustomKconfig, trimmed)
	}

	defsByID := make(map[string]PluginDefinition)
	for _, def := range m.allPluginDefinitions() {
		defsByID[def.ID] = def
	}

	var (
		cleanPlugins  []string
		pluginKconfig []string
		bins          []ukiRecipeBinary
		files         []ukiRecipeFile
		services      []PluginEdgeUkiService
	)
	seenPlugins := make(map[string]bool)
	for _, pid := range req.PluginIDs {
		id := strings.TrimSpace(pid)
		if id == "" || seenPlugins[id] {
			continue
		}
		def, ok := defsByID[id]
		if !ok {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("unknown plugin %q", id)
		}
		if def.EdgeUki == nil {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("plugin %q does not declare an edgeUki contribution", id)
		}
		if err := validateEdgeUkiSpec(def.ID, def.EdgeUki); err != nil {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, err
		}
		seenPlugins[id] = true
		cleanPlugins = append(cleanPlugins, id)
		pluginKconfig = append(pluginKconfig, def.EdgeUki.Kconfig...)

		for _, pb := range def.EdgeUki.Binaries {
			hostPath := pb.HostPath
			if hostPath == "" && pb.FromBundledBinary != "" {
				// Look in installed plugin bin directories or system PATH
				for _, cand := range []string{
					filepath.Join(m.pluginsBaseDir, def.ID, "bin", pb.FromBundledBinary),
					filepath.Join("/usr/local/bin", pb.FromBundledBinary),
					filepath.Join("/usr/bin", pb.FromBundledBinary),
				} {
					if _, err := os.Stat(cand); err == nil {
						hostPath = cand
						break
					}
				}
			}
			if hostPath == "" {
				return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("plugin %q edgeUki binary %q not found on Hub host (install plugin %s first)", def.ID, pb.Name, def.ID)
			}
			safeHostPath, pErr := m.validateAllowedHostSourcePath(hostPath)
			if pErr != nil {
				return ukiCompiledRecipe{}, UkiRecipePreview{}, pErr
			}
			bins = append(bins, ukiRecipeBinary{
				Name:     pb.Name,
				HostPath: safeHostPath,
				DestPath: pb.DestPath,
				SHA256:   pb.SHA256,
				PluginID: def.ID,
			})
		}

		for _, pf := range def.EdgeUki.Files {
			rf := ukiRecipeFile{
				DestPath: pf.DestPath,
				Content:  pf.Content,
				Mode:     pf.Mode,
				PluginID: def.ID,
			}
			if pf.SourceRelPath != "" {
				cand := filepath.Join(m.pluginsBaseDir, def.ID, pf.SourceRelPath)
				safeHostPath, pErr := m.validateAllowedHostSourcePath(cand)
				if pErr != nil {
					return ukiCompiledRecipe{}, UkiRecipePreview{}, pErr
				}
				rf.HostPath = safeHostPath
			}
			files = append(files, rf)
		}

		services = append(services, def.EdgeUki.Services...)
	}

	for _, eb := range req.ExtraBinaries {
		if eb.Name == "" || strings.ContainsAny(eb.Name, `/\`) {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid extra binary name %q", eb.Name)
		}
		if !isSafeUkiDestPath(eb.DestPath, []string{"/usr/bin/", "/usr/libexec/axonwall/"}) {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid extra binary destPath %q", eb.DestPath)
		}
		if eb.SHA256 != "" && !sha256HexPattern.MatchString(eb.SHA256) {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid sha256 on extra binary %q", eb.Name)
		}
		safeHostPath, pErr := m.validateAllowedHostSourcePath(eb.HostPath)
		if pErr != nil {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, pErr
		}
		bins = append(bins, ukiRecipeBinary{
			Name:     eb.Name,
			HostPath: safeHostPath,
			DestPath: eb.DestPath,
			SHA256:   eb.SHA256,
		})
	}

	for _, ef := range req.ExtraFiles {
		if !isSafeUkiDestPath(ef.DestPath, []string{"/etc/", "/usr/share/"}) {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("invalid extra file destPath %q", ef.DestPath)
		}
		rf := ukiRecipeFile{
			DestPath: ef.DestPath,
			Content:  ef.Content,
			Mode:     ef.Mode,
		}
		if ef.HostPath != "" {
			safeHostPath, pErr := m.validateAllowedHostSourcePath(ef.HostPath)
			if pErr != nil {
				return ukiCompiledRecipe{}, UkiRecipePreview{}, pErr
			}
			rf.HostPath = safeHostPath
		} else if ef.Content == "" {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, fmt.Errorf("extra file %q requires content or hostPath", ef.DestPath)
		}
		files = append(files, rf)
	}

	for _, es := range req.ExtraServices {
		tmpSpec := &PluginEdgeUkiSpec{Services: []PluginEdgeUkiService{es}}
		if err := validateEdgeUkiSpec("custom", tmpSpec); err != nil {
			return ukiCompiledRecipe{}, UkiRecipePreview{}, err
		}
		services = append(services, es)
	}

	recipe := ukiCompiledRecipe{
		Name:          name,
		SkuProfile:    sku,
		Mode:          mode,
		Goamd64:       goamd64,
		KCFLAGS:       strings.TrimSpace(req.KCFLAGS),
		Features:      cleanFeatures,
		PluginIDs:     cleanPlugins,
		PluginKconfig: pluginKconfig,
		CustomKconfig: cleanCustomKconfig,
		Binaries:      bins,
		Files:         files,
		Services:      services,
		ExtraCmdline:  strings.TrimSpace(req.ExtraCmdline),
		HubURL:        strings.TrimSpace(req.HubURL),
	}

	recipeBytes, err := json.MarshalIndent(recipe, "", "  ")
	if err != nil {
		return ukiCompiledRecipe{}, UkiRecipePreview{}, err
	}

	var cliParts []string
	cliParts = append(cliParts, "packaging/edge-uki/build-edge-uki.sh", "--sku", sku, "--mode", mode, "--output-name", name)
	for _, f := range cleanFeatures {
		cliParts = append(cliParts, "--feature", f)
	}
	for _, k := range append(append([]string(nil), pluginKconfig...), cleanCustomKconfig...) {
		cliParts = append(cliParts, "--kconfig", k)
	}

	var kcfgPreview strings.Builder
	kcfgPreview.WriteString("# Preview Kconfig Additions for " + name + " (" + sku + ")\n")
	if len(cleanFeatures) > 0 {
		kcfgPreview.WriteString("# Features: " + strings.Join(cleanFeatures, ", ") + "\n")
	}
	for _, k := range pluginKconfig {
		kcfgPreview.WriteString(k + "\n")
	}
	for _, k := range cleanCustomKconfig {
		kcfgPreview.WriteString(k + "\n")
	}

	return recipe, UkiRecipePreview{
		Success:    true,
		RecipeJSON: string(recipeBytes),
		CliCommand: strings.Join(cliParts, " "),
		Kconfig:    kcfgPreview.String(),
	}, nil
}

func (m *UkiStudioManager) StartBuild(taskMgr *TaskManager, req UkiBuildRequest, user string) (string, string, error) {
	if taskMgr == nil {
		return "", "", fmt.Errorf("task manager unavailable")
	}
	recipe, _, err := m.CompileRecipe(req)
	if err != nil {
		return "", "", err
	}
	scriptPath := m.resolveBuilderScript()
	if scriptPath == "" {
		return "", "", fmt.Errorf("packaging/edge-uki/build-edge-uki.sh not found on host")
	}
	if !m.buildActive.CompareAndSwap(false, true) {
		return "", "", fmt.Errorf("an Edge UKI build is already running")
	}
	startedTask := false
	defer func() {
		if !startedTask {
			m.buildActive.Store(false)
		}
	}()

	if err := os.MkdirAll(m.buildsDir, 0o750); err != nil {
		return "", "", fmt.Errorf("mkdir %s: %w", m.buildsDir, err)
	}
	recipeFile := filepath.Join(m.buildsDir, fmt.Sprintf("%s.%d.recipe.json", recipe.Name, time.Now().Unix()))
	recipeBytes, _ := json.MarshalIndent(recipe, "", "  ")
	if err := os.WriteFile(recipeFile, recipeBytes, 0o600); err != nil {
		return "", "", fmt.Errorf("write recipe file: %w", err)
	}

	args := []string{
		scriptPath,
		"--mode", recipe.Mode,
		"--output-dir", m.buildsDir,
		"--output-name", recipe.Name,
		"--recipe-json", recipeFile,
	}

	buildID := fmt.Sprintf("ukibuild-%s-%s", recipe.Name, time.Now().UTC().Format("20060102-150405"))
	startedTask = true
	upid := taskMgr.StartTask("ukibuild", buildID, user, func(logfn func(format string, a ...any)) error {
		defer m.buildActive.Store(false)
		defer os.Remove(recipeFile)
		logfn("Starting modular UKI builder (%s): mode=%s sku=%s features=%v plugins=%v",
			buildID, recipe.Mode, recipe.SkuProfile, recipe.Features, recipe.PluginIDs)
		cmd := exec.Command("/bin/bash", args...)
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			return err
		}
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 64*1024), 1024*1024)
		for scanner.Scan() {
			logfn("%s", scanner.Text())
		}
		if sErr := scanner.Err(); sErr != nil {
			_ = cmd.Wait()
			return sErr
		}
		return cmd.Wait()
	})
	return upid, buildID, nil
}

func (m *UkiStudioManager) DeleteArtifact(id string) error {
	clean := filepath.Base(strings.TrimSpace(id))
	if clean == "" || clean != strings.TrimSpace(id) {
		return fmt.Errorf("invalid artifact id %q", id)
	}
	if !strings.HasSuffix(clean, ".efi") && !strings.HasSuffix(clean, "-initramfs.cpio.gz") {
		return fmt.Errorf("invalid artifact id %q", id)
	}
	for _, art := range m.listArtifacts() {
		if art.ID == clean {
			if !strings.HasPrefix(art.Path, filepath.Clean(m.buildsDir)+string(filepath.Separator)) {
				return fmt.Errorf("refusing to delete read-only packaged artifact %q", clean)
			}
			_ = os.Remove(art.Path + ".sha256")
			_ = os.Remove(filepath.Join(filepath.Dir(art.Path), art.Name+".manifest.json"))
			_ = os.Remove(filepath.Join(filepath.Dir(art.Path), art.Name+".kernel.config"))
			return os.Remove(art.Path)
		}
	}
	return fmt.Errorf("artifact %q not found", id)
}
