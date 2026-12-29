package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SmartAttribute represents a single row from smartctl -A output.
type SmartAttribute struct {
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Flag       string `json:"flag"`
	Value      int    `json:"value"`
	Worst      int    `json:"worst"`
	Thresh     int    `json:"thresh"`
	AttrType   string `json:"attrType"`
	Updated    string `json:"updated"`
	WhenFailed string `json:"whenFailed"`
	RawValue   string `json:"rawValue"`
	Critical   bool   `json:"critical"`
}

// SmartSelfTestEntry represents a row from smartctl -l selftest output.
type SmartSelfTestEntry struct {
	Num             int    `json:"num"`
	Description     string `json:"description"`
	Status          string `json:"status"`
	Remaining       string `json:"remaining"`
	LifetimeHours   string `json:"lifetimeHours"`
	LBAOfFirstError string `json:"lbaOfFirstError"`
}

// SmartDeviceReport carries full parsed SMART telemetry for one disk.
type SmartDeviceReport struct {
	Device              string               `json:"device"`
	Name                string               `json:"name"`
	SizeBytes           uint64               `json:"sizeBytes"`
	Rotational          bool                 `json:"rotational"`
	Transport           string               `json:"transport"`
	ModelFamily         string               `json:"modelFamily"`
	DeviceModel         string               `json:"deviceModel"`
	SerialNumber        string               `json:"serialNumber"`
	FirmwareVersion     string               `json:"firmwareVersion"`
	RotationRate        string               `json:"rotationRate"`
	CapacityText        string               `json:"capacityText"`
	Assessment          string               `json:"assessment"` // PASSED, FAILED, UNKNOWN
	SmartPassed         bool                 `json:"smartPassed"`
	SmartUnknown        bool                 `json:"smartUnknown"`
	TemperatureC        *int                 `json:"temperatureC,omitempty"`
	TempMinC            *int                 `json:"tempMinC,omitempty"`
	TempMaxC            *int                 `json:"tempMaxC,omitempty"`
	PowerOnHours        *int64               `json:"powerOnHours,omitempty"`
	PowerCycleCount     *int64               `json:"powerCycleCount,omitempty"`
	WearRemainingPct    *int                 `json:"wearRemainingPct,omitempty"`
	ReallocatedSectors  int64                `json:"reallocatedSectors"`
	PendingSectors      int64                `json:"pendingSectors"`
	UncorrectableErrors int64                `json:"uncorrectableErrors"`
	CRCErrors           int64                `json:"crcErrors"`
	Attributes          []SmartAttribute     `json:"attributes"`
	SelfTests           []SmartSelfTestEntry `json:"selfTests"`
	Warnings            []string             `json:"warnings"`
	RawOutput           string               `json:"rawOutput"`
}

// SmartFleetSummary aggregates smartctl telemetry across all host block devices.
type SmartFleetSummary struct {
	Installed       bool                `json:"installed"`
	SmartctlVersion string              `json:"smartctlVersion"`
	SmartdActive    bool                `json:"smartdActive"`
	SmartdState     string              `json:"smartdState"`
	CollectedAt     string              `json:"collectedAt"`
	TotalDrives     int                 `json:"totalDrives"`
	PassedCount     int                 `json:"passedCount"`
	WarningCount    int                 `json:"warningCount"`
	FailedCount     int                 `json:"failedCount"`
	Devices         []SmartDeviceReport `json:"devices"`
}

var (
	smartTempMinMaxRe = regexp.MustCompile(`(\d+)\s*\(Min/Max\s+(\d+)/(\d+)\)`)
	smartSelfTestRe   = regexp.MustCompile(`^#\s*(\d+)\s{2,}(.+?)\s{2,}(\S.*?\S|\S)\s{2,}(\d+%)\s+(\d+)\s+(.*)$`)
	smartFirstIntRe   = regexp.MustCompile(`^[0-9,]+`)
)

func resolveSmartctlBinary() (string, error) {
	if p, err := exec.LookPath("smartctl"); err == nil {
		return p, nil
	}
	if strings.Contains(os.Getenv("PATH"), "/usr/bin") {
		for _, cand := range []string{"/usr/sbin/smartctl", "/sbin/smartctl"} {
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("smartctl is not installed on this system")
}

func querySmartctlVersion(tool string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, tool, "--version").CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "smartctl ") {
			return line
		}
	}
	return ""
}

func querySmartdState() (bool, string) {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false, "unknown"
	}
	for _, unit := range []string{"smartmontools.service", "smartd.service"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		out, _ := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
		cancel()
		state := strings.TrimSpace(string(out))
		if state == "active" {
			return true, "active"
		}
		if state != "" && state != "unknown" {
			return false, state
		}
	}
	return false, "inactive"
}

type lsblkDiskRow struct {
	Name  string
	Path  string
	Size  uint64
	Model string
	Rota  bool
	Tran  string
}

func listPhysicalSmartDevices() []lsblkDiskRow {
	var rows []lsblkDiskRow
	out, err := exec.Command("lsblk", "-J", "-b", "-d", "-o", "NAME,PATH,SIZE,MODEL,ROTA,TRAN,TYPE").Output()
	if err != nil {
		return rows
	}
	var parsed struct {
		Blockdevices []struct {
			Name  string `json:"name"`
			Path  string `json:"path"`
			Size  any    `json:"size"`
			Model string `json:"model"`
			Rota  any    `json:"rota"`
			Tran  string `json:"tran"`
			Type  string `json:"type"`
		} `json:"blockdevices"`
	}
	if json.Unmarshal(out, &parsed) != nil {
		return rows
	}
	for _, d := range parsed.Blockdevices {
		if d.Type != "disk" || strings.HasPrefix(d.Name, "zd") || strings.HasPrefix(d.Name, "loop") || strings.HasPrefix(d.Name, "ram") || strings.HasPrefix(d.Name, "zram") {
			continue
		}
		devPath := d.Path
		if devPath == "" {
			devPath = "/dev/" + d.Name
		}
		var sz uint64
		switch v := d.Size.(type) {
		case float64:
			sz = uint64(v)
		case string:
			sz, _ = strconv.ParseUint(v, 10, 64)
		}
		rota := false
		switch v := d.Rota.(type) {
		case bool:
			rota = v
		case float64:
			rota = v != 0
		case string:
			rota = v == "1" || v == "true"
		}
		rows = append(rows, lsblkDiskRow{
			Name:  d.Name,
			Path:  devPath,
			Size:  sz,
			Model: strings.TrimSpace(d.Model),
			Rota:  rota,
			Tran:  strings.ToLower(strings.TrimSpace(d.Tran)),
		})
	}
	return rows
}

func runSmartctlInfo(tool, devPath, transport string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, tool, "-i", "-H", "-A", "-l", "selftest", devPath).CombinedOutput()
	text := string(out)
	if strings.Contains(text, "Unknown USB bridge") ||
		(!strings.Contains(text, "START OF INFORMATION SECTION") && transport == "usb") {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel2()
		out2, _ := exec.CommandContext(ctx2, tool, "-d", "sat", "-i", "-H", "-A", "-l", "selftest", devPath).CombinedOutput()
		if len(out2) > 0 {
			return string(out2)
		}
	}
	return text
}

func parseFirstInt64(raw string) (int64, bool) {
	m := smartFirstIntRe.FindString(strings.TrimSpace(raw))
	if m == "" {
		return 0, false
	}
	clean := strings.ReplaceAll(m, ",", "")
	v, err := strconv.ParseInt(clean, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isCriticalSmartAttr(id int, name, whenFailed string) bool {
	if whenFailed != "" && whenFailed != "-" {
		return true
	}
	switch id {
	case 5, 187, 188, 196, 197, 198, 199:
		return true
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "reallocated") || strings.Contains(lower, "pending") || strings.Contains(lower, "uncorrect")
}

func parseSmartAttributesAndNVMe(out string, rep *SmartDeviceReport) {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		parseSmartInfoLine(trimmed, rep)
		parseSmartNVMeLine(trimmed, rep)
		fields := strings.Fields(trimmed)
		if len(fields) < 10 {
			continue
		}
		id, err := strconv.Atoi(fields[0])
		if err != nil || id <= 0 || id > 255 {
			continue
		}
		val, errV := strconv.Atoi(fields[3])
		worst, errW := strconv.Atoi(fields[4])
		thresh, errT := strconv.Atoi(fields[5])
		if errV != nil || errW != nil || errT != nil {
			continue
		}
		rawVal := strings.Join(fields[9:], " ")
		attr := SmartAttribute{
			ID:         id,
			Name:       fields[1],
			Flag:       fields[2],
			Value:      val,
			Worst:      worst,
			Thresh:     thresh,
			AttrType:   fields[6],
			Updated:    fields[7],
			WhenFailed: fields[8],
			RawValue:   rawVal,
			Critical:   isCriticalSmartAttr(id, fields[1], fields[8]),
		}
		rep.Attributes = append(rep.Attributes, attr)
		applySmartAttributeMetrics(attr, rep)
	}
}

func parseSmartInfoLine(trimmed string, rep *SmartDeviceReport) {
	kv := strings.SplitN(trimmed, ":", 2)
	if len(kv) != 2 {
		return
	}
	key := strings.TrimSpace(kv[0])
	val := strings.TrimSpace(kv[1])
	switch key {
	case "Model Family":
		rep.ModelFamily = val
	case "Device Model", "Model Number":
		rep.DeviceModel = val
	case "Serial Number":
		rep.SerialNumber = val
	case "Firmware Version":
		rep.FirmwareVersion = val
	case "Rotation Rate":
		rep.RotationRate = val
	case "User Capacity", "Total NVM Capacity":
		rep.CapacityText = val
	}
}

func parseSmartNVMeLine(trimmed string, rep *SmartDeviceReport) {
	kv := strings.SplitN(trimmed, ":", 2)
	if len(kv) != 2 {
		return
	}
	key := strings.TrimSpace(kv[0])
	val := strings.TrimSpace(kv[1])
	switch key {
	case "Temperature":
		if n, ok := parseFirstInt64(val); ok {
			t := int(n)
			rep.TemperatureC = &t
		}
	case "Percentage Used":
		if n, ok := parseFirstInt64(strings.TrimSuffix(val, "%")); ok {
			rem := 100 - int(n)
			if rem < 0 {
				rem = 0
			}
			rep.WearRemainingPct = &rem
		}
	case "Power On Hours":
		if n, ok := parseFirstInt64(val); ok {
			rep.PowerOnHours = &n
		}
	case "Power Cycles":
		if n, ok := parseFirstInt64(val); ok {
			rep.PowerCycleCount = &n
		}
	case "Media and Data Integrity Errors":
		if n, ok := parseFirstInt64(val); ok {
			rep.UncorrectableErrors += n
		}
	}
}

func applySmartAttributeMetrics(attr SmartAttribute, rep *SmartDeviceReport) {
	rawInt, hasRaw := parseFirstInt64(attr.RawValue)
	switch attr.ID {
	case 5, 196:
		if hasRaw && rawInt > 0 {
			rep.ReallocatedSectors += rawInt
		}
	case 9:
		if hasRaw {
			rep.PowerOnHours = &rawInt
		}
	case 12:
		if hasRaw {
			rep.PowerCycleCount = &rawInt
		}
	case 197:
		if hasRaw && rawInt > 0 {
			rep.PendingSectors += rawInt
		}
	case 198:
		if hasRaw && rawInt > 0 {
			rep.UncorrectableErrors += rawInt
		}
	case 199:
		if hasRaw && rawInt > 0 {
			rep.CRCErrors += rawInt
		}
	case 190, 194:
		if m := smartTempMinMaxRe.FindStringSubmatch(attr.RawValue); len(m) == 4 {
			cur, _ := strconv.Atoi(m[1])
			mn, _ := strconv.Atoi(m[2])
			mx, _ := strconv.Atoi(m[3])
			rep.TemperatureC = &cur
			rep.TempMinC = &mn
			rep.TempMaxC = &mx
		} else if hasRaw && rep.TemperatureC == nil {
			t := int(rawInt)
			rep.TemperatureC = &t
		}
	case 202, 231, 177:
		if rep.WearRemainingPct == nil && attr.Value >= 0 && attr.Value <= 100 {
			rem := attr.Value
			rep.WearRemainingPct = &rem
		}
	}
}

func parseSmartSelfTests(out string) []SmartSelfTestEntry {
	var tests []SmartSelfTestEntry
	inLog := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "SMART Self-test log structure") {
			inLog = true
			continue
		}
		if !inLog {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := smartSelfTestRe.FindStringSubmatch(trimmed)
		if len(m) == 7 {
			num, _ := strconv.Atoi(m[1])
			tests = append(tests, SmartSelfTestEntry{
				Num:             num,
				Description:     strings.TrimSpace(m[2]),
				Status:          strings.TrimSpace(m[3]),
				Remaining:       strings.TrimSpace(m[4]),
				LifetimeHours:   strings.TrimSpace(m[5]),
				LBAOfFirstError: strings.TrimSpace(m[6]),
			})
		}
	}
	return tests
}

func buildSmartWarnings(rep *SmartDeviceReport) {
	if rep.Assessment == "FAILED" {
		rep.Warnings = append(rep.Warnings, "SMART overall-health assessment FAILED — replace drive immediately.")
	}
	if rep.ReallocatedSectors > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d reallocated sector(s) detected.", rep.ReallocatedSectors))
	}
	if rep.PendingSectors > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d pending sector(s) awaiting reallocation.", rep.PendingSectors))
	}
	if rep.UncorrectableErrors > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d uncorrectable/integrity error(s) detected.", rep.UncorrectableErrors))
	}
	if rep.CRCErrors > 0 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("%d UDMA CRC error(s) detected (check cable or USB bridge).", rep.CRCErrors))
	}
	if rep.TempMaxC != nil && *rep.TempMaxC >= 65 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("Historical peak temperature reached %d°C (recommend improving airflow).", *rep.TempMaxC))
	}
	if rep.WearRemainingPct != nil && *rep.WearRemainingPct <= 15 {
		rep.Warnings = append(rep.Warnings, fmt.Sprintf("SSD estimated lifetime remaining is %d%%.", *rep.WearRemainingPct))
	}
	for _, attr := range rep.Attributes {
		if attr.WhenFailed != "" && attr.WhenFailed != "-" {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("Attribute %d (%s) reports failure status: %s.", attr.ID, attr.Name, attr.WhenFailed))
		}
	}
}

// ParseSmartctlOutput parses combined smartctl -i -H -A -l selftest output.
func ParseSmartctlOutput(out string, devPath, name, transport string, sizeBytes uint64, rotational bool) SmartDeviceReport {
	rep := SmartDeviceReport{
		Device:     devPath,
		Name:       name,
		SizeBytes:  sizeBytes,
		Rotational: rotational,
		Transport:  transport,
		Attributes: []SmartAttribute{},
		SelfTests:  []SmartSelfTestEntry{},
		Warnings:   []string{},
		RawOutput:  out,
	}
	passed, known := parseSmartctlHealth(out)
	if !known {
		rep.Assessment = "UNKNOWN"
		rep.SmartUnknown = true
	} else if passed {
		rep.Assessment = "PASSED"
		rep.SmartPassed = true
	} else {
		rep.Assessment = "FAILED"
	}
	parseSmartAttributesAndNVMe(out, &rep)
	if rep.DeviceModel == "" && strings.TrimSpace(out) != "" {
		rep.DeviceModel = name
	}
	rep.SelfTests = parseSmartSelfTests(out)
	buildSmartWarnings(&rep)
	return rep
}

// CollectSmartFleetSummary queries smartctl across all physical host disks.
func CollectSmartFleetSummary() SmartFleetSummary {
	summary := SmartFleetSummary{
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
		Devices:     []SmartDeviceReport{},
	}
	tool, err := resolveSmartctlBinary()
	if err != nil {
		summary.SmartdState = "not-installed"
		return summary
	}
	summary.Installed = true
	summary.SmartctlVersion = querySmartctlVersion(tool)
	summary.SmartdActive, summary.SmartdState = querySmartdState()

	for _, disk := range listPhysicalSmartDevices() {
		raw := runSmartctlInfo(tool, disk.Path, disk.Tran)
		rep := ParseSmartctlOutput(raw, disk.Path, disk.Name, disk.Tran, disk.Size, disk.Rota)
		if rep.DeviceModel == disk.Name && disk.Model != "" {
			rep.DeviceModel = disk.Model
		}
		summary.Devices = append(summary.Devices, rep)
		summary.TotalDrives++
		switch {
		case rep.Assessment == "FAILED":
			summary.FailedCount++
		case len(rep.Warnings) > 0:
			summary.WarningCount++
		case rep.Assessment == "PASSED":
			summary.PassedCount++
		}
	}
	return summary
}

// RunSmartSelfTest launches or aborts a S.M.A.R.T. self-test via smartctl.
func RunSmartSelfTest(device, testType string) (string, error) {
	dev := strings.TrimSpace(device)
	if !validInstallZfsDevice(dev) {
		return "", fmt.Errorf("disallowed block device path %q", device)
	}
	mode := strings.ToLower(strings.TrimSpace(testType))
	if mode == "" {
		mode = "short"
	}
	var flagArgs []string
	switch mode {
	case "short", "long", "conveyance":
		flagArgs = []string{"-t", mode, dev}
	case "abort":
		flagArgs = []string{"-X", dev}
	default:
		return "", fmt.Errorf("invalid SMART test type %q (expected short, long, conveyance, or abort)", testType)
	}
	tool, err := resolveSmartctlBinary()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, runErr := exec.CommandContext(ctx, tool, flagArgs...).CombinedOutput()
	text := string(out)
	if runErr != nil && strings.Contains(text, "Unknown USB bridge") {
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel2()
		satArgs := append([]string{"-d", "sat"}, flagArgs...)
		out2, runErr2 := exec.CommandContext(ctx2, tool, satArgs...).CombinedOutput()
		if runErr2 == nil {
			return strings.TrimSpace(string(out2)), nil
		}
		return "", fmt.Errorf("smartctl -d sat %v failed: %s (%w)", flagArgs, strings.TrimSpace(string(out2)), runErr2)
	}
	if runErr != nil {
		return "", fmt.Errorf("smartctl %v failed: %s (%w)", flagArgs, strings.TrimSpace(text), runErr)
	}
	return strings.TrimSpace(text), nil
}
