package patcher

import (
	"fmt"
)

// JumpType defines the type of jump instruction
type JumpType int

const (
	JumpUnconditional JumpType = iota // JMP / B
	JumpCall                          // CALL / BL
	JumpConditionalEQ                 // JE / BEQ
	JumpConditionalNE                 // JNE / BNE
)

// PatchJump patches a jump instruction at fromAddr to jump to toAddr
func (p *Patcher) PatchJump(fromAddr, toAddr uint64, jumpType JumpType) error {
	switch p.GetMachine() {
	case ArchX86:
		return p.patchJumpX86(fromAddr, toAddr, jumpType)
	case ArchX86_64:
		return p.patchJumpX86_64(fromAddr, toAddr, jumpType)
	case ArchARM32:
		return p.patchJumpARM32(fromAddr, toAddr, jumpType)
	case ArchARM64:
		return p.patchJumpARM64(fromAddr, toAddr, jumpType)
	default:
		return fmt.Errorf("unsupported architecture: %d", p.GetMachine())
	}
}

// PatchNOP patches bytes with NOP instructions
func (p *Patcher) PatchNOP(addr uint64, count int) error {
	switch p.GetMachine() {
	case ArchX86, ArchX86_64:
		return p.patchNOPX86(addr, count)
	case ArchARM32:
		return p.patchNOPARM32(addr, count)
	case ArchARM64:
		return p.patchNOPARM64(addr, count)
	default:
		return fmt.Errorf("unsupported architecture: %d", p.GetMachine())
	}
}

// PatchReturn patches a return instruction at the given address
func (p *Patcher) PatchReturn(addr uint64) error {
	switch p.GetMachine() {
	case ArchX86, ArchX86_64:
		return p.patchReturnX86(addr)
	case ArchARM32:
		return p.patchReturnARM32(addr)
	case ArchARM64:
		return p.patchReturnARM64(addr)
	default:
		return fmt.Errorf("unsupported architecture: %d", p.GetMachine())
	}
}

// PatchReturnValue patches code to return a specific value
func (p *Patcher) PatchReturnValue(addr uint64, value uint64) error {
	switch p.GetMachine() {
	case ArchX86:
		return p.patchReturnValueX86(addr, uint32(value))
	case ArchX86_64:
		return p.patchReturnValueX86_64(addr, value)
	case ArchARM32:
		return p.patchReturnValueARM32(addr, uint32(value))
	case ArchARM64:
		return p.patchReturnValueARM64(addr, value)
	default:
		return fmt.Errorf("unsupported architecture: %d", p.GetMachine())
	}
}

// =============================================================================
// x86 (32-bit) implementations
// =============================================================================

func (p *Patcher) patchJumpX86(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// Calculate relative offset (target - (current + instruction_size))
	// For JMP rel32: offset = target - (from + 5)
	// For CALL rel32: offset = target - (from + 5)
	rel := int32(toAddr) - int32(fromAddr) - 5

	var instr []byte
	switch jumpType {
	case JumpUnconditional:
		// JMP rel32: E9 xx xx xx xx
		instr = []byte{0xE9, 0, 0, 0, 0}
	case JumpCall:
		// CALL rel32: E8 xx xx xx xx
		instr = []byte{0xE8, 0, 0, 0, 0}
	case JumpConditionalEQ:
		// JE rel32: 0F 84 xx xx xx xx (6 bytes, adjust rel)
		rel = int32(toAddr) - int32(fromAddr) - 6
		instr = []byte{0x0F, 0x84, 0, 0, 0, 0}
		p.ByteOrder().PutUint32(instr[2:], uint32(rel))
		return p.WriteBytes(offset, instr)
	case JumpConditionalNE:
		// JNE rel32: 0F 85 xx xx xx xx
		rel = int32(toAddr) - int32(fromAddr) - 6
		instr = []byte{0x0F, 0x85, 0, 0, 0, 0}
		p.ByteOrder().PutUint32(instr[2:], uint32(rel))
		return p.WriteBytes(offset, instr)
	default:
		return fmt.Errorf("unsupported jump type: %d", jumpType)
	}

	p.ByteOrder().PutUint32(instr[1:], uint32(rel))
	return p.WriteBytes(offset, instr)
}

func (p *Patcher) patchNOPX86(addr uint64, count int) error {
	offset := p.VAddrToOffset(addr)
	nops := make([]byte, count)
	for i := range nops {
		nops[i] = 0x90 // NOP
	}
	return p.WriteBytes(offset, nops)
}

func (p *Patcher) patchReturnX86(addr uint64) error {
	offset := p.VAddrToOffset(addr)
	// RET: C3
	return p.WriteBytes(offset, []byte{0xC3})
}

func (p *Patcher) patchReturnValueX86(addr uint64, value uint32) error {
	offset := p.VAddrToOffset(addr)
	// MOV EAX, imm32: B8 xx xx xx xx
	// RET: C3
	instr := []byte{0xB8, 0, 0, 0, 0, 0xC3}
	p.ByteOrder().PutUint32(instr[1:], value)
	return p.WriteBytes(offset, instr)
}

// =============================================================================
// x86_64 (64-bit) implementations
// =============================================================================

func (p *Patcher) patchJumpX86_64(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// Check if offset fits in 32 bits
	rel := int64(toAddr) - int64(fromAddr) - 5
	if rel > 0x7FFFFFFF || rel < -0x80000000 {
		// Need absolute jump via register
		return p.patchJumpX86_64Absolute(fromAddr, toAddr, jumpType)
	}

	var instr []byte
	switch jumpType {
	case JumpUnconditional:
		instr = []byte{0xE9, 0, 0, 0, 0}
	case JumpCall:
		instr = []byte{0xE8, 0, 0, 0, 0}
	case JumpConditionalEQ:
		rel = int64(toAddr) - int64(fromAddr) - 6
		instr = []byte{0x0F, 0x84, 0, 0, 0, 0}
		p.ByteOrder().PutUint32(instr[2:], uint32(rel))
		return p.WriteBytes(offset, instr)
	case JumpConditionalNE:
		rel = int64(toAddr) - int64(fromAddr) - 6
		instr = []byte{0x0F, 0x85, 0, 0, 0, 0}
		p.ByteOrder().PutUint32(instr[2:], uint32(rel))
		return p.WriteBytes(offset, instr)
	default:
		return fmt.Errorf("unsupported jump type: %d", jumpType)
	}

	p.ByteOrder().PutUint32(instr[1:], uint32(rel))
	return p.WriteBytes(offset, instr)
}

func (p *Patcher) patchJumpX86_64Absolute(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// For far jumps, use: MOV RAX, imm64; JMP RAX (or CALL RAX)
	// This requires 12 bytes: 48 B8 xx xx xx xx xx xx xx xx FF E0 (or FF D0 for call)
	var instr []byte
	switch jumpType {
	case JumpUnconditional:
		// MOV RAX, imm64; JMP RAX
		instr = []byte{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0}
	case JumpCall:
		// MOV RAX, imm64; CALL RAX
		instr = []byte{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xD0}
	default:
		return fmt.Errorf("conditional jumps not supported for far addresses")
	}

	p.ByteOrder().PutUint64(instr[2:], toAddr)
	return p.WriteBytes(offset, instr)
}

func (p *Patcher) patchReturnValueX86_64(addr uint64, value uint64) error {
	offset := p.VAddrToOffset(addr)

	if value <= 0xFFFFFFFF {
		// MOV EAX, imm32 (zero-extends to RAX): B8 xx xx xx xx
		// RET: C3
		instr := []byte{0xB8, 0, 0, 0, 0, 0xC3}
		p.ByteOrder().PutUint32(instr[1:], uint32(value))
		return p.WriteBytes(offset, instr)
	}

	// MOV RAX, imm64: 48 B8 xx xx xx xx xx xx xx xx
	// RET: C3
	instr := []byte{0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xC3}
	p.ByteOrder().PutUint64(instr[2:], value)
	return p.WriteBytes(offset, instr)
}

// =============================================================================
// ARM32 implementations
// =============================================================================

func (p *Patcher) patchJumpARM32(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// ARM32 branch offset: (target - (PC + 8)) / 4
	// PC is current instruction address, ARM prefetches 2 instructions ahead
	rel := (int32(toAddr) - int32(fromAddr) - 8) / 4

	// Check if offset fits in 24 bits (signed)
	if rel > 0x7FFFFF || rel < -0x800000 {
		return fmt.Errorf("ARM32 branch offset out of range: %d", rel)
	}

	var instr uint32
	switch jumpType {
	case JumpUnconditional:
		// B imm24: EA xx xx xx (always condition = 0xE)
		instr = 0xEA000000 | (uint32(rel) & 0x00FFFFFF)
	case JumpCall:
		// BL imm24: EB xx xx xx
		instr = 0xEB000000 | (uint32(rel) & 0x00FFFFFF)
	case JumpConditionalEQ:
		// BEQ imm24: 0A xx xx xx
		instr = 0x0A000000 | (uint32(rel) & 0x00FFFFFF)
	case JumpConditionalNE:
		// BNE imm24: 1A xx xx xx
		instr = 0x1A000000 | (uint32(rel) & 0x00FFFFFF)
	default:
		return fmt.Errorf("unsupported jump type: %d", jumpType)
	}

	return p.WriteUint32(offset, instr)
}

func (p *Patcher) patchNOPARM32(addr uint64, count int) error {
	offset := p.VAddrToOffset(addr)
	// ARM NOP: MOV R0, R0 = E1A00000
	// Each NOP is 4 bytes
	for i := 0; i < count; i++ {
		if err := p.WriteUint32(offset+uint64(i*4), 0xE1A00000); err != nil {
			return err
		}
	}
	return nil
}

func (p *Patcher) patchReturnARM32(addr uint64) error {
	offset := p.VAddrToOffset(addr)
	// BX LR: E12FFF1E
	return p.WriteUint32(offset, 0xE12FFF1E)
}

func (p *Patcher) patchReturnValueARM32(addr uint64, value uint32) error {
	offset := p.VAddrToOffset(addr)

	if value <= 0xFF {
		// MOV R0, #imm8: E3A000xx
		// BX LR: E12FFF1E
		if err := p.WriteUint32(offset, 0xE3A00000|value); err != nil {
			return err
		}
		return p.WriteUint32(offset+4, 0xE12FFF1E)
	}

	// For larger values, need to use MOVW/MOVT or LDR
	// MOVW R0, #imm16: E30x0xxx (ARMv6T2+)
	// MOVT R0, #imm16: E34x0xxx
	// BX LR: E12FFF1E
	low := value & 0xFFFF
	high := (value >> 16) & 0xFFFF

	// MOVW encoding: E30X0XXX where X encodes imm16
	movw := uint32(0xE3000000) | ((low & 0xF000) << 4) | (low & 0xFFF)
	if err := p.WriteUint32(offset, movw); err != nil {
		return err
	}

	if high != 0 {
		// MOVT encoding: E34X0XXX
		movt := uint32(0xE3400000) | ((high & 0xF000) << 4) | (high & 0xFFF)
		if err := p.WriteUint32(offset+4, movt); err != nil {
			return err
		}
		return p.WriteUint32(offset+8, 0xE12FFF1E)
	}

	return p.WriteUint32(offset+4, 0xE12FFF1E)
}

// =============================================================================
// ARM64 (AArch64) implementations
// =============================================================================

func (p *Patcher) patchJumpARM64(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// ARM64 branch offset: (target - PC) / 4
	rel := (int64(toAddr) - int64(fromAddr)) / 4

	// Check if offset fits in 26 bits (signed) for B/BL
	if rel > 0x1FFFFFF || rel < -0x2000000 {
		return p.patchJumpARM64Far(fromAddr, toAddr, jumpType)
	}

	var instr uint32
	switch jumpType {
	case JumpUnconditional:
		// B imm26: 14 xx xx xx
		instr = 0x14000000 | (uint32(rel) & 0x03FFFFFF)
	case JumpCall:
		// BL imm26: 94 xx xx xx
		instr = 0x94000000 | (uint32(rel) & 0x03FFFFFF)
	case JumpConditionalEQ:
		// B.EQ imm19: 54 xx xx x0 (cond = 0)
		if rel > 0x3FFFF || rel < -0x40000 {
			return fmt.Errorf("ARM64 conditional branch offset out of range")
		}
		instr = 0x54000000 | ((uint32(rel) & 0x7FFFF) << 5) | 0x0
	case JumpConditionalNE:
		// B.NE imm19: 54 xx xx x1 (cond = 1)
		if rel > 0x3FFFF || rel < -0x40000 {
			return fmt.Errorf("ARM64 conditional branch offset out of range")
		}
		instr = 0x54000000 | ((uint32(rel) & 0x7FFFF) << 5) | 0x1
	default:
		return fmt.Errorf("unsupported jump type: %d", jumpType)
	}

	return p.WriteUint32(offset, instr)
}

func (p *Patcher) patchJumpARM64Far(fromAddr, toAddr uint64, jumpType JumpType) error {
	offset := p.VAddrToOffset(fromAddr)

	// For far jumps, load address into X16 and branch
	// LDR X16, [PC, #8]: 58000050
	// BR X16: D61F0200 (or BLR X16: D63F0200)
	// .quad toAddr

	var brInstr uint32
	switch jumpType {
	case JumpUnconditional:
		brInstr = 0xD61F0200 // BR X16
	case JumpCall:
		brInstr = 0xD63F0200 // BLR X16
	default:
		return fmt.Errorf("conditional far jumps not supported on ARM64")
	}

	// LDR X16, [PC, #8] - loads from PC+8 (the .quad after BR)
	if err := p.WriteUint32(offset, 0x58000050); err != nil {
		return err
	}
	if err := p.WriteUint32(offset+4, brInstr); err != nil {
		return err
	}
	return p.WriteUint64(offset+8, toAddr)
}

func (p *Patcher) patchNOPARM64(addr uint64, count int) error {
	offset := p.VAddrToOffset(addr)
	// ARM64 NOP: D503201F
	for i := 0; i < count; i++ {
		if err := p.WriteUint32(offset+uint64(i*4), 0xD503201F); err != nil {
			return err
		}
	}
	return nil
}

func (p *Patcher) patchReturnARM64(addr uint64) error {
	offset := p.VAddrToOffset(addr)
	// RET: D65F03C0
	return p.WriteUint32(offset, 0xD65F03C0)
}

func (p *Patcher) patchReturnValueARM64(addr uint64, value uint64) error {
	offset := p.VAddrToOffset(addr)

	if value <= 0xFFFF {
		// MOVZ X0, #imm16: D2800000 | (imm16 << 5)
		// RET: D65F03C0
		movz := uint32(0xD2800000) | (uint32(value) << 5)
		if err := p.WriteUint32(offset, movz); err != nil {
			return err
		}
		return p.WriteUint32(offset+4, 0xD65F03C0)
	}

	// For larger values, use MOVZ + MOVK sequence
	// MOVZ X0, #(value & 0xFFFF), LSL #0
	// MOVK X0, #((value >> 16) & 0xFFFF), LSL #16
	// MOVK X0, #((value >> 32) & 0xFFFF), LSL #32 (if needed)
	// MOVK X0, #((value >> 48) & 0xFFFF), LSL #48 (if needed)
	// RET

	pos := offset

	// MOVZ for bits 0-15
	movz := uint32(0xD2800000) | (uint32(value&0xFFFF) << 5)
	if err := p.WriteUint32(pos, movz); err != nil {
		return err
	}
	pos += 4

	// MOVK for bits 16-31 if non-zero
	if (value>>16)&0xFFFF != 0 {
		movk := uint32(0xF2A00000) | (uint32((value>>16)&0xFFFF) << 5)
		if err := p.WriteUint32(pos, movk); err != nil {
			return err
		}
		pos += 4
	}

	// MOVK for bits 32-47 if non-zero
	if (value>>32)&0xFFFF != 0 {
		movk := uint32(0xF2C00000) | (uint32((value>>32)&0xFFFF) << 5)
		if err := p.WriteUint32(pos, movk); err != nil {
			return err
		}
		pos += 4
	}

	// MOVK for bits 48-63 if non-zero
	if (value>>48)&0xFFFF != 0 {
		movk := uint32(0xF2E00000) | (uint32((value>>48)&0xFFFF) << 5)
		if err := p.WriteUint32(pos, movk); err != nil {
			return err
		}
		pos += 4
	}

	return p.WriteUint32(pos, 0xD65F03C0) // RET
}
