package ebpf

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func TestThreatHarvesterUprobeAllowlistAndTidSchema(t *testing.T) {
	for _, elfFile := range []string{
		"threatharvester_x86_bpfel.o",
		"threatharvester_arm64_bpfel.o",
	} {
		spec, err := ebpf.LoadCollectionSpec(elfFile)
		if err != nil {
			t.Fatalf("ebpf.LoadCollectionSpec(%s) failed: %v", elfFile, err)
		}
		allowMap, ok := spec.Maps[ThreatHarvesterMapHarvesterUprobeAllowlist]
		if !ok {
			t.Fatalf("%s: missing expected map %q", elfFile, ThreatHarvesterMapHarvesterUprobeAllowlist)
		}
		if allowMap.Type != ebpf.Hash || allowMap.KeySize != 16 || allowMap.ValueSize != 1 {
			t.Fatalf("%s: unexpected %s map spec: type=%v keySize=%d valueSize=%d",
				elfFile, ThreatHarvesterMapHarvesterUprobeAllowlist, allowMap.Type, allowMap.KeySize, allowMap.ValueSize)
		}
		sockCgroupMap, ok := spec.Maps[ThreatHarvesterMapHarvesterSockCgroup]
		if !ok {
			t.Fatalf("%s: missing expected map %q", elfFile, ThreatHarvesterMapHarvesterSockCgroup)
		}
		if sockCgroupMap.Type != ebpf.LRUHash || sockCgroupMap.KeySize != 16 || sockCgroupMap.ValueSize != 16 {
			t.Fatalf("%s: unexpected %s map spec: type=%v keySize=%d valueSize=%d",
				elfFile, ThreatHarvesterMapHarvesterSockCgroup, sockCgroupMap.Type, sockCgroupMap.KeySize, sockCgroupMap.ValueSize)
		}
		if _, ok := spec.Programs[ThreatHarvesterProgUprobeHarvesterSslWrite]; !ok {
			t.Fatalf("%s: missing expected program %q", elfFile, ThreatHarvesterProgUprobeHarvesterSslWrite)
		}
	}

	embedded, err := LoadThreatHarvester()
	if err != nil {
		t.Fatalf("LoadThreatHarvester() failed: %v", err)
	}
	if _, ok := embedded.Maps[ThreatHarvesterMapHarvesterUprobeAllowlist]; !ok {
		t.Fatalf("embedded ThreatHarvester missing map %q", ThreatHarvesterMapHarvesterUprobeAllowlist)
	}
	if _, ok := embedded.Maps[ThreatHarvesterMapHarvesterSockCgroup]; !ok {
		t.Fatalf("embedded ThreatHarvester missing map %q", ThreatHarvesterMapHarvesterSockCgroup)
	}

	evType := reflect.TypeOf(ThreatHarvesterHarvesterRingEvent{})
	if _, ok := evType.FieldByName("Tid"); !ok {
		t.Fatalf("ThreatHarvesterHarvesterRingEvent missing Tid field")
	}
}

// verifyHelperLenMask walks backward up to 16 instructions before a helper call
// to distinguish compile-time constant length arguments from variable-length
// helper calls, and enforces an explicit power-of-two immediate AND mask on
// variable-length helper calls (defeating LLVM dead-mask elimination).
func verifyHelperLenMask(insns asm.Instructions, callIdx int, lenReg asm.Register) (isConst bool, hasMask bool, maskVal int64) {
	reg := lenReg
	for back := callIdx - 1; back >= 0 && callIdx-back <= 16; back-- {
		ins := insns[back]
		cls := ins.OpCode.Class()
		if cls.IsJump() && ins.OpCode.JumpOp() == asm.Call {
			return false, false, 0
		}
		if cls != asm.ALUClass && cls != asm.ALU64Class {
			continue
		}
		if ins.Dst != reg {
			continue
		}
		aluOp := ins.OpCode.ALUOp()
		srcType := ins.OpCode.Source()
		if aluOp == asm.And && srcType == asm.ImmSource {
			switch ins.Constant {
			// 0x1ff: harvester payload slice grew 256 -> 512
			// bytes so a ClientHello SNI survives capture.
			case 0x7, 0x1f, 0xff, 0x1ff:
				return false, true, ins.Constant
			}
		}
		if aluOp == asm.Mov {
			if srcType == asm.ImmSource {
				return true, false, 0
			}
			if srcType == asm.RegSource {
				reg = ins.Src
			}
		}
	}
	return false, false, 0
}

func TestThreatHarvesterBytecodeVariableLoadMasks(t *testing.T) {
	progs := []string{
		ThreatHarvesterProgTcHarvesterIngress,
		ThreatHarvesterProgTcHarvesterEgress,
		ThreatHarvesterProgUprobeHarvesterSslWrite,
	}

	for _, elfFile := range []string{
		"threatharvester_x86_bpfel.o",
		"threatharvester_arm64_bpfel.o",
	} {
		spec, err := ebpf.LoadCollectionSpec(elfFile)
		if err != nil {
			t.Fatalf("ebpf.LoadCollectionSpec(%s) failed: %v", elfFile, err)
		}

		varSkbLoadChecks := 0
		varProbeUserChecks := 0

		for _, progName := range progs {
			progSpec, ok := spec.Programs[progName]
			if !ok {
				t.Fatalf("%s: missing expected program %q", elfFile, progName)
			}
			insns := progSpec.Instructions
			for i, ins := range insns {
				if !ins.IsBuiltinCall() {
					continue
				}
				switch asm.BuiltinFunc(ins.Constant) {
				case asm.FnSkbLoadBytes:
					isConst, hasMask, _ := verifyHelperLenMask(insns, i, asm.R4)
					if !isConst {
						varSkbLoadChecks++
						if !hasMask {
							t.Errorf("%s %s insn %d: variable-length bpf_skb_load_bytes lacks explicit R4 & {0x7,0x1f,0xff,0x1ff} barrier mask",
								elfFile, progName, i)
						}
					}
				case asm.FnProbeReadUser:
					isConst, hasMask, _ := verifyHelperLenMask(insns, i, asm.R2)
					if !isConst {
						varProbeUserChecks++
						if !hasMask {
							t.Errorf("%s %s insn %d: variable-length bpf_probe_read_user lacks explicit R2 & {0x7,0x1f,0xff,0x1ff} barrier mask",
								elfFile, progName, i)
						}
					}
				}
			}
		}

		if varSkbLoadChecks == 0 {
			t.Errorf("%s: expected >= 1 variable-length FnSkbLoadBytes check, got 0 (audit would be vacuous)", elfFile)
		}
		if varProbeUserChecks == 0 {
			t.Errorf("%s: expected >= 1 variable-length FnProbeReadUser check, got 0 (audit would be vacuous)", elfFile)
		}
	}
}

func TestNoVariableOffsetStackAccess(t *testing.T) {
	elfFiles := []string{
		"threatharvester_x86_bpfel.o",
		"threatharvester_arm64_bpfel.o",
		"flowtracker_bpfel.o",
		"lsmguard_bpfel.o",
		"l7guard_bpfel.o",
	}
	for _, elfFile := range elfFiles {
		spec, err := ebpf.LoadCollectionSpec(elfFile)
		if err != nil {
			t.Fatalf("ebpf.LoadCollectionSpec(%s) failed: %v", elfFile, err)
		}
		for progName, progSpec := range spec.Programs {
			stackRegs := make(map[asm.Register]bool)
			for i, ins := range progSpec.Instructions {
				cls := ins.OpCode.Class()
				if cls.IsJump() {
					if ins.OpCode.JumpOp() == asm.Call {
						for r := asm.R0; r <= asm.R5; r++ {
							delete(stackRegs, r)
						}
					}
					continue
				}
				switch cls {
				case asm.ALU64Class:
					op := ins.OpCode.ALUOp()
					srcType := ins.OpCode.Source()
					if op == asm.Mov {
						if srcType == asm.RegSource && (ins.Src == asm.RFP || stackRegs[ins.Src]) {
							stackRegs[ins.Dst] = true
						} else {
							delete(stackRegs, ins.Dst)
						}
					} else if op == asm.Add || op == asm.Sub {
						if srcType == asm.RegSource && stackRegs[ins.Dst] {
							t.Errorf("%s %s insn %d: variable-offset register arithmetic on stack pointer %v (%s)",
								elfFile, progName, i, ins.Dst, ins.OpCode)
						}
					} else {
						delete(stackRegs, ins.Dst)
					}
				case asm.ALUClass:
					delete(stackRegs, ins.Dst)
				case asm.LdClass, asm.LdXClass:
					delete(stackRegs, ins.Dst)
				}
			}
		}
	}
}
