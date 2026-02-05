package analyzer

import (
	"github.com/example/elfixer/pkg/elf"
)

// analyzeGOTPLT performs GOT and PLT analysis
func (a *Analyzer) analyzeGOTPLT() {
	a.analyzeGOT()
	a.analyzePLT()
	a.checkGOTIntegrity()
}

// analyzeGOT analyzes the Global Offset Table
func (a *Analyzer) analyzeGOT() {
	d := a.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return
	}

	a.result.GOTPLT.GOTAddress = d.PltGot

	// Calculate GOT size
	// GOT size can be estimated from number of relocations
	gotSize := a.estimateGOTSize()
	a.result.GOTPLT.GOTSize = gotSize

	// Count resolved vs unresolved entries
	a.countGOTEntries()
}

// estimateGOTSize estimates the size of the GOT
func (a *Analyzer) estimateGOTSize() uint64 {
	d := a.elf.DynInfo
	if d == nil {
		return 0
	}

	// Count relocations that target GOT
	var entrySize uint64 = 4
	if a.elf.Is64Bit {
		entrySize = 8
	}

	// Number of PLT relocations + some reserved entries
	pltRelCount := uint64(0)
	if d.PltRelSize > 0 {
		relEntSize := d.RelEnt
		if relEntSize == 0 {
			if a.elf.Is64Bit {
				relEntSize = 24 // sizeof(Elf64_Rela)
			} else {
				relEntSize = 8 // sizeof(Elf32_Rel)
			}
		}
		pltRelCount = d.PltRelSize / relEntSize
	}

	// GOT typically has 3 reserved entries + PLT entries
	return (3 + pltRelCount) * entrySize
}

// countGOTEntries counts resolved and unresolved GOT entries
func (a *Analyzer) countGOTEntries() {
	d := a.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return
	}

	gotOffset := a.elf.VAddrToOffset(d.PltGot)
	if gotOffset >= uint64(len(a.elf.Data)) {
		return
	}

	order := a.elf.ByteOrder()
	var entrySize uint64 = 4
	if a.elf.Is64Bit {
		entrySize = 8
	}

	gotSize := a.result.GOTPLT.GOTSize
	if gotSize == 0 {
		gotSize = 256 * entrySize // Default check size
	}

	resolved := 0
	unresolved := 0

	// Get PLT address range for comparison
	pltStart, pltEnd := a.getPLTRange()

	numEntries := gotSize / entrySize
	for i := uint64(0); i < numEntries; i++ {
		entryOffset := gotOffset + i*entrySize
		if entryOffset+entrySize > uint64(len(a.elf.Data)) {
			break
		}

		var value uint64
		if a.elf.Is64Bit {
			value = order.Uint64(a.elf.Data[entryOffset:])
		} else {
			value = uint64(order.Uint32(a.elf.Data[entryOffset:]))
		}

		// Skip NULL entries
		if value == 0 {
			continue
		}

		// Check if entry points to PLT (unresolved) or elsewhere (resolved)
		if pltStart != 0 && value >= pltStart && value < pltEnd {
			unresolved++
		} else if value >= a.elf.MinLoad && value < a.elf.MaxLoad {
			resolved++
		}
	}

	a.result.GOTPLT.ResolvedEntries = resolved
	a.result.GOTPLT.UnresolvedCount = unresolved
}

// analyzePLT analyzes the Procedure Linkage Table
func (a *Analyzer) analyzePLT() {
	d := a.elf.DynInfo
	if d == nil || d.JmpRel == 0 {
		return
	}

	// Estimate PLT location and size
	pltStart, pltEnd := a.getPLTRange()
	if pltStart != 0 {
		a.result.GOTPLT.PLTAddress = pltStart
		a.result.GOTPLT.PLTSize = pltEnd - pltStart
	}
}

// getPLTRange returns the estimated PLT address range
func (a *Analyzer) getPLTRange() (uint64, uint64) {
	d := a.elf.DynInfo
	if d == nil {
		return 0, 0
	}

	// PLT is typically in the first executable segment
	// and comes after .init section

	// Find first executable segment
	var textStart uint64
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				textStart = phdr.P_vaddr
				break
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				textStart = uint64(phdr.P_vaddr)
				break
			}
		}
	}

	if textStart == 0 {
		return 0, 0
	}

	// PLT entry size varies by architecture
	var pltEntrySize uint64
	switch a.elf.Machine {
	case elf.EM_386:
		pltEntrySize = 16
	case elf.EM_X86_64:
		pltEntrySize = 16
	case elf.EM_ARM:
		pltEntrySize = 12
	case elf.EM_AARCH64:
		pltEntrySize = 16
	default:
		pltEntrySize = 16
	}

	// Calculate number of PLT entries from JmpRel
	if d.PltRelSize > 0 && d.RelEnt > 0 {
		numEntries := d.PltRelSize / d.RelEnt
		// PLT header is usually one entry
		pltSize := (numEntries + 1) * pltEntrySize

		// PLT is usually near the start of text segment
		// This is a rough estimate
		pltStart := textStart
		return pltStart, pltStart + pltSize
	}

	return 0, 0
}

// checkGOTIntegrity checks for GOT anomalies
func (a *Analyzer) checkGOTIntegrity() {
	d := a.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return
	}

	gotOffset := a.elf.VAddrToOffset(d.PltGot)
	if gotOffset >= uint64(len(a.elf.Data)) {
		return
	}

	order := a.elf.ByteOrder()
	var entrySize uint64 = 4
	if a.elf.Is64Bit {
		entrySize = 8
	}

	gotSize := a.result.GOTPLT.GOTSize
	if gotSize == 0 {
		gotSize = 64 * entrySize // Check first 64 entries
	}

	numEntries := gotSize / entrySize

	for i := uint64(0); i < numEntries; i++ {
		entryOffset := gotOffset + i*entrySize
		if entryOffset+entrySize > uint64(len(a.elf.Data)) {
			break
		}

		var value uint64
		if a.elf.Is64Bit {
			value = order.Uint64(a.elf.Data[entryOffset:])
		} else {
			value = uint64(order.Uint32(a.elf.Data[entryOffset:]))
		}

		// Skip reasonable values
		if value == 0 {
			continue
		}

		// Check for anomalies
		anomaly := a.checkGOTEntryAnomaly(i, d.PltGot+i*entrySize, value)
		if anomaly != nil {
			a.result.GOTPLT.AnomalousGOT = append(a.result.GOTPLT.AnomalousGOT, *anomaly)
		}
	}

	if len(a.result.GOTPLT.AnomalousGOT) > 0 {
		a.addWarning("Found %d anomalous GOT entries", len(a.result.GOTPLT.AnomalousGOT))
	}
}

// checkGOTEntryAnomaly checks if a GOT entry is anomalous
func (a *Analyzer) checkGOTEntryAnomaly(index, address, value uint64) *GOTAnomaly {
	// Check if value points outside all loaded segments
	outsideSegments := true
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD {
				segStart := phdr.P_vaddr
				segEnd := phdr.P_vaddr + phdr.P_memsz
				if value >= segStart && value < segEnd {
					outsideSegments = false
					break
				}
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD {
				segStart := uint64(phdr.P_vaddr)
				segEnd := uint64(phdr.P_vaddr + phdr.P_memsz)
				if value >= segStart && value < segEnd {
					outsideSegments = false
					break
				}
			}
		}
	}

	// Skip first 3 entries (reserved) and allow external references
	if index >= 3 && outsideSegments {
		// Could be external library reference (normal for unresolved)
		// Only flag if the value looks truly suspicious

		// Check if it looks like a valid address (not garbage)
		if a.elf.Is64Bit {
			// 64-bit addresses usually have high bits set for kernel or low for user
			if value > 0x0000FFFFFFFFFFFF && value < 0xFFFF000000000000 {
				return &GOTAnomaly{
					Index:       int(index),
					Address:     address,
					Value:       value,
					Expected:    0,
					Description: "GOT entry has suspicious value (neither kernel nor user space address)",
				}
			}
		} else {
			// 32-bit: check for obviously invalid addresses
			if value > 0xF0000000 && value < 0xFFFFFFFF {
				// Could be legitimate, but flag if in kernel range
				return &GOTAnomaly{
					Index:       int(index),
					Address:     address,
					Value:       value,
					Expected:    0,
					Description: "GOT entry points to kernel space (possibly hooked)",
				}
			}
		}
	}

	return nil
}
