package patcher

import (
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// PLTEntry represents a PLT entry
type PLTEntry struct {
	Index      int
	Address    uint64  // PLT entry address
	GOTOffset  uint64  // Corresponding GOT entry address
	SymbolName string  // Associated symbol name (if known)
	SymbolIdx  int     // Symbol index in dynsym
}

// GOTEntry represents a GOT entry
type GOTEntry struct {
	Index   int
	Address uint64 // GOT entry address
	Value   uint64 // Current value in GOT
}

// GetGOTEntry reads a GOT entry by index
func (p *Patcher) GetGOTEntry(index int) (*GOTEntry, error) {
	d := p.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return nil, fmt.Errorf("no GOT found")
	}

	gotOffset := p.VAddrToOffset(d.PltGot)
	var entrySize uint64 = 4
	if p.Is64Bit() {
		entrySize = 8
	}

	entryOffset := gotOffset + uint64(index)*entrySize
	if entryOffset+entrySize > uint64(len(p.data)) {
		return nil, fmt.Errorf("GOT index out of bounds")
	}

	var value uint64
	if p.Is64Bit() {
		value = p.ByteOrder().Uint64(p.data[entryOffset:])
	} else {
		value = uint64(p.ByteOrder().Uint32(p.data[entryOffset:]))
	}

	return &GOTEntry{
		Index:   index,
		Address: d.PltGot + uint64(index)*entrySize,
		Value:   value,
	}, nil
}

// SetGOTEntry modifies a GOT entry value
func (p *Patcher) SetGOTEntry(index int, value uint64) error {
	d := p.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return fmt.Errorf("no GOT found")
	}

	gotOffset := p.VAddrToOffset(d.PltGot)
	var entrySize uint64 = 4
	if p.Is64Bit() {
		entrySize = 8
	}

	entryOffset := gotOffset + uint64(index)*entrySize
	if entryOffset+entrySize > uint64(len(p.data)) {
		return fmt.Errorf("GOT index out of bounds")
	}

	if p.Is64Bit() {
		return p.WriteUint64(entryOffset, value)
	}
	return p.WriteUint32(entryOffset, uint32(value))
}

// GetPLTEntrySize returns the size of a PLT entry for the current architecture
func (p *Patcher) GetPLTEntrySize() int {
	switch p.GetMachine() {
	case elf.EM_386:
		return 16
	case elf.EM_X86_64:
		return 16
	case elf.EM_ARM:
		return 12
	case elf.EM_AARCH64:
		return 16
	default:
		return 16
	}
}

// GetPLTInfo calculates PLT information
func (p *Patcher) GetPLTInfo() (pltAddr, pltSize uint64, numEntries int, err error) {
	d := p.elf.DynInfo
	if d == nil {
		return 0, 0, 0, fmt.Errorf("no dynamic info")
	}

	// Calculate number of entries from JMPREL
	if d.PltRelSize == 0 {
		return 0, 0, 0, fmt.Errorf("no PLT relocations")
	}

	var relEntSize uint64 = 8
	if p.Is64Bit() {
		if d.PltRelType == elf.DT_RELA {
			relEntSize = 24
		} else {
			relEntSize = 16
		}
	}

	numEntries = int(d.PltRelSize / relEntSize)
	pltEntrySize := uint64(p.GetPLTEntrySize())

	// PLT has a header entry + actual entries
	pltSize = (uint64(numEntries) + 1) * pltEntrySize

	// Find PLT address from first executable segment
	// PLT is typically at the start of the executable segment
	if p.Is64Bit() {
		for _, phdr := range p.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				pltAddr = phdr.P_vaddr
				break
			}
		}
	} else {
		for _, phdr := range p.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				pltAddr = uint64(phdr.P_vaddr)
				break
			}
		}
	}

	return pltAddr, pltSize, numEntries, nil
}

// GetPLTEntries returns information about all PLT entries
func (p *Patcher) GetPLTEntries() ([]*PLTEntry, error) {
	pltAddr, _, numEntries, err := p.GetPLTInfo()
	if err != nil {
		return nil, err
	}

	pltEntrySize := uint64(p.GetPLTEntrySize())
	var entries []*PLTEntry

	// Skip PLT[0] (resolver stub)
	for i := 1; i <= numEntries; i++ {
		entry := &PLTEntry{
			Index:   i,
			Address: pltAddr + uint64(i)*pltEntrySize,
		}

		// Try to get associated symbol from relocations
		symName, symIdx := p.getPLTSymbol(i - 1) // Relocation index is 0-based
		entry.SymbolName = symName
		entry.SymbolIdx = symIdx

		// Get GOT offset from PLT entry
		entry.GOTOffset = p.getPLTGOTOffset(entry.Address)

		entries = append(entries, entry)
	}

	return entries, nil
}

// getPLTSymbol gets the symbol associated with a PLT entry via relocations
func (p *Patcher) getPLTSymbol(relIndex int) (string, int) {
	d := p.elf.DynInfo
	if d == nil || d.JmpRel == 0 {
		return "", -1
	}

	jmpRelOffset := p.VAddrToOffset(d.JmpRel)

	if p.Is64Bit() {
		var relEntSize uint64 = 24 // Elf64_Rela
		if d.PltRelType == elf.DT_REL {
			relEntSize = 16
		}

		offset := jmpRelOffset + uint64(relIndex)*relEntSize
		if offset+relEntSize > uint64(len(p.data)) {
			return "", -1
		}

		info := p.ByteOrder().Uint64(p.data[offset+8:])
		symIdx := int(info >> 32)

		// Get symbol name
		sym, err := p.GetSymbol(symIdx)
		if err != nil {
			return "", symIdx
		}
		return sym.Name, symIdx
	} else {
		var relEntSize uint64 = 8 // Elf32_Rel
		if d.PltRelType == elf.DT_RELA {
			relEntSize = 12
		}

		offset := jmpRelOffset + uint64(relIndex)*relEntSize
		if offset+relEntSize > uint64(len(p.data)) {
			return "", -1
		}

		info := p.ByteOrder().Uint32(p.data[offset+4:])
		symIdx := int(info >> 8)

		sym, err := p.GetSymbol(symIdx)
		if err != nil {
			return "", symIdx
		}
		return sym.Name, symIdx
	}
}

// getPLTGOTOffset extracts the GOT address referenced by a PLT entry
func (p *Patcher) getPLTGOTOffset(pltAddr uint64) uint64 {
	offset := p.VAddrToOffset(pltAddr)
	if offset >= uint64(len(p.data)) {
		return 0
	}

	switch p.GetMachine() {
	case elf.EM_X86_64:
		// PLT entry: jmp *GOT(%rip)
		// FF 25 xx xx xx xx  - indirect jump through RIP-relative address
		if offset+6 > uint64(len(p.data)) {
			return 0
		}
		if p.data[offset] == 0xFF && p.data[offset+1] == 0x25 {
			rel := int32(p.ByteOrder().Uint32(p.data[offset+2:]))
			// RIP-relative: GOT = PLT + 6 + rel
			return uint64(int64(pltAddr) + 6 + int64(rel))
		}

	case elf.EM_386:
		// PLT entry: jmp *GOT
		// FF 25 xx xx xx xx - indirect jump through absolute address
		if offset+6 > uint64(len(p.data)) {
			return 0
		}
		if p.data[offset] == 0xFF && p.data[offset+1] == 0x25 {
			return uint64(p.ByteOrder().Uint32(p.data[offset+2:]))
		}

	case elf.EM_ARM:
		// ARM PLT: LDR PC, [PC, #offset]
		// Typical pattern: add ip, pc, #X; add ip, ip, #Y; ldr pc, [ip, #Z]!
		// This is complex - simplified version
		return 0

	case elf.EM_AARCH64:
		// ARM64 PLT uses ADRP + LDR sequence
		return 0
	}

	return 0
}

// RedirectPLT modifies a PLT entry to jump to a different address
func (p *Patcher) RedirectPLT(pltIndex int, targetAddr uint64) error {
	pltAddr, _, numEntries, err := p.GetPLTInfo()
	if err != nil {
		return err
	}

	if pltIndex < 1 || pltIndex > numEntries {
		return fmt.Errorf("PLT index out of range: %d (1-%d)", pltIndex, numEntries)
	}

	pltEntrySize := uint64(p.GetPLTEntrySize())
	entryAddr := pltAddr + uint64(pltIndex)*pltEntrySize

	// Replace PLT entry with a direct jump to target
	return p.PatchJump(entryAddr, targetAddr, JumpUnconditional)
}

// RedirectGOT modifies a GOT entry to point to a different address
func (p *Patcher) RedirectGOT(gotIndex int, targetAddr uint64) error {
	return p.SetGOTEntry(gotIndex, targetAddr)
}

// FindPLTBySymbol finds a PLT entry by symbol name
func (p *Patcher) FindPLTBySymbol(name string) (*PLTEntry, error) {
	entries, err := p.GetPLTEntries()
	if err != nil {
		return nil, err
	}

	for _, entry := range entries {
		if entry.SymbolName == name {
			return entry, nil
		}
	}

	return nil, fmt.Errorf("PLT entry not found for symbol: %s", name)
}

// HookFunction redirects calls to a function to another address
// This modifies the GOT entry for lazy binding
func (p *Patcher) HookFunction(symbolName string, hookAddr uint64) error {
	entry, err := p.FindPLTBySymbol(symbolName)
	if err != nil {
		return err
	}

	if entry.GOTOffset == 0 {
		// Fallback: modify PLT directly
		return p.RedirectPLT(entry.Index, hookAddr)
	}

	// Calculate GOT index from offset
	d := p.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return fmt.Errorf("no GOT found")
	}

	var entrySize uint64 = 4
	if p.Is64Bit() {
		entrySize = 8
	}

	gotIndex := int((entry.GOTOffset - d.PltGot) / entrySize)
	return p.SetGOTEntry(gotIndex, hookAddr)
}
