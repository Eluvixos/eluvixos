package ebpf

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

func assertNoBpfNegInCollectionSpec(t *testing.T, source string, spec *ebpf.CollectionSpec) {
	t.Helper()

	wantProgs := []string{
		LsmGuardProgCopyfailGuard,
		LsmGuardProgRestrictBpfLoad,
		LsmGuardProgBlockUringSqpoll,
		LsmGuardProgGuardBpfTokenCreate,
		LsmGuardProgAuditBpfTokenCmd,
	}
	for _, progName := range wantProgs {
		if _, ok := spec.Programs[progName]; !ok {
			t.Fatalf("%s: missing expected BPF-LSM program %q", source, progName)
		}
	}

	for progName, progSpec := range spec.Programs {
		if progSpec == nil {
			t.Fatalf("%s: nil ProgramSpec for %q", source, progName)
		}
		if len(progSpec.Instructions) == 0 {
			t.Fatalf("%s: program %q has 0 instructions", source, progName)
		}
		for idx, ins := range progSpec.Instructions {
			rawOp := byte(ins.OpCode & 0xff)
			isNeg32 := ins.OpCode.Class() == asm.ALUClass && rawOp == 0x84
			isNeg64 := ins.OpCode.Class() == asm.ALU64Class && rawOp == 0x87
			if ins.OpCode == 0x84 || ins.OpCode == 0x87 || isNeg32 || isNeg64 || ins.OpCode.ALUOp() == asm.Neg {
				t.Errorf("%s: program %q instruction %d uses forbidden BPF_NEG opcode 0x%02x (%v)",
					source, progName, idx, rawOp, ins)
			}
		}
	}
}

func TestLsmGuardBytecodeHasNoBpfNeg(t *testing.T) {
	fileSpec, err := ebpf.LoadCollectionSpec("lsmguard_bpfel.o")
	if err != nil {
		t.Fatalf("ebpf.LoadCollectionSpec(lsmguard_bpfel.o) failed: %v", err)
	}
	assertNoBpfNegInCollectionSpec(t, "lsmguard_bpfel.o", fileSpec)

	embeddedSpec, err := LoadLsmGuard()
	if err != nil {
		t.Fatalf("LoadLsmGuard() failed: %v", err)
	}
	assertNoBpfNegInCollectionSpec(t, "embedded LoadLsmGuard()", embeddedSpec)
}

func assertLsmReturnContractInSpec(t *testing.T, source string, spec *ebpf.CollectionSpec) {
	t.Helper()

	for progName, progSpec := range spec.Programs {
		if progSpec == nil || len(progSpec.Instructions) == 0 {
			t.Fatalf("%s: program %q invalid or empty", source, progName)
		}
		hasSignedClampJslt := false
		for idx, ins := range progSpec.Instructions {
			cls := ins.OpCode.Class()
			// Disallow any 32-bit ALU write into R0 (w0 = ...) which zero-extends upper 32 bits of LSM retval
			if cls == asm.ALUClass && ins.Dst == asm.R0 && ins.OpCode.ALUOp() != asm.Swap {
				t.Errorf("%s: program %q insn %d performs 32-bit ALU write into w0 (%v), risking upper-32 zero-ext exit rejection",
					source, progName, idx, ins)
			}
			// Require native -mcpu=v3 ALU64 signed less-than clamp against -4095 (-MAX_ERRNO)
			if cls == asm.JumpClass && ins.OpCode.JumpOp() == asm.JSLT && ins.Constant == -4095 {
				hasSignedClampJslt = true
			}
		}
		if !hasSignedClampJslt {
			t.Errorf("%s: program %q missing ALU64 JSLT -4095 clamp instruction (check -mcpu=v3 and clamp_lsm_ret)", source, progName)
		}
	}
}

func TestLsmGuardBytecodeReturnContract(t *testing.T) {
	fileSpec, err := ebpf.LoadCollectionSpec("lsmguard_bpfel.o")
	if err != nil {
		t.Fatalf("ebpf.LoadCollectionSpec(lsmguard_bpfel.o) failed: %v", err)
	}
	assertLsmReturnContractInSpec(t, "lsmguard_bpfel.o", fileSpec)

	embeddedSpec, err := LoadLsmGuard()
	if err != nil {
		t.Fatalf("LoadLsmGuard() failed: %v", err)
	}
	assertLsmReturnContractInSpec(t, "embedded LoadLsmGuard()", embeddedSpec)
}
