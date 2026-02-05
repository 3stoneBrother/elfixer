package fixer

import (
	"encoding/binary"
	"fmt"
	"sort"

	"github.com/example/elfixer/pkg/elf"
)

// FixOptions contains options for the fix operation
type FixOptions struct {
	// DumpBase is the memory base address for dump files (0 if not a dump)
	DumpBase uint64

	// Verbose enables verbose output
	Verbose bool

	// Debug enables debug output
	Debug bool

	// FixRelocations enables relocation fixing
	FixRelocations bool

	// FixSymbols enables symbol table fixing
	FixSymbols bool
}

// DefaultOptions returns default fix options
func DefaultOptions() *FixOptions {
	return &FixOptions{
		DumpBase:       0,
		Verbose:        false,
		Debug:          false,
		FixRelocations: true,
		FixSymbols:     true,
	}
}

// Fixer handles ELF file fixing
type Fixer struct {
	elf     *elf.ELFFile
	opts    *FixOptions

	// Computed values
	bias    uint64  // Load bias to subtract from addresses

	// Generated sections
	sections []elf.SectionInfo
	shstrtab []byte

	// Warnings collected during fixing
	Warnings []string
}

// NewFixer creates a new Fixer
func NewFixer(e *elf.ELFFile, opts *FixOptions) *Fixer {
	if opts == nil {
		opts = DefaultOptions()
	}
	return &Fixer{
		elf:  e,
		opts: opts,
	}
}

// Fix performs the complete fix operation
func (f *Fixer) Fix() ([]byte, error) {
	// Calculate bias
	f.calculateBias()

	// Fix program headers (for memory dumps)
	if f.opts.DumpBase != 0 {
		f.fixProgramHeaders()
	}

	// Validate and fix alignment
	f.validateAndFixAlignment()

	// Fix dynamic section pointers
	f.fixDynamicPointers()

	// Parse hash table for symbol count
	if err := f.elf.ParseHashTable(); err != nil {
		f.addWarning("failed to parse hash table: %v", err)
	}

	// Rebuild section headers
	if err := f.rebuildSectionHeaders(); err != nil {
		return nil, fmt.Errorf("failed to rebuild section headers: %w", err)
	}

	// Fix relocations
	if f.opts.FixRelocations && f.opts.DumpBase != 0 {
		f.fixRelocations()
	}

	// Fix symbols
	if f.opts.FixSymbols {
		f.fixSymbols()
	}

	// Generate output
	return f.generateOutput()
}

// calculateBias calculates the load bias
func (f *Fixer) calculateBias() {
	// For memory dumps, bias is the first PT_LOAD's p_vaddr
	// For normal files, bias is typically 0
	if f.opts.DumpBase != 0 {
		f.bias = f.opts.DumpBase
	} else if len(f.elf.LoadSegments) > 0 {
		f.bias = f.elf.LoadSegments[0].VAddr
	}

	if f.opts.Verbose {
		fmt.Printf("[*] Load bias: 0x%x\n", f.bias)
	}
}

// fixProgramHeaders fixes program headers for memory dumps
func (f *Fixer) fixProgramHeaders() {
	if f.elf.Is64Bit {
		for i := range f.elf.Phdrs64 {
			phdr := &f.elf.Phdrs64[i]
			// Fix addresses
			phdr.P_vaddr -= f.bias
			phdr.P_paddr = phdr.P_vaddr
			// For memory dumps, offset = vaddr
			phdr.P_offset = phdr.P_vaddr
			// File size = memory size for dumps
			phdr.P_filesz = phdr.P_memsz
		}
	} else {
		for i := range f.elf.Phdrs32 {
			phdr := &f.elf.Phdrs32[i]
			phdr.P_vaddr -= uint32(f.bias)
			phdr.P_paddr = phdr.P_vaddr
			phdr.P_offset = phdr.P_vaddr
			phdr.P_filesz = phdr.P_memsz
		}
	}

	// Recalculate load info after fixing
	f.elf.LoadBias = 0
	f.elf.MinLoad = 0
	if len(f.elf.LoadSegments) > 0 {
		for i := range f.elf.LoadSegments {
			f.elf.LoadSegments[i].VAddr -= f.bias
			f.elf.LoadSegments[i].Offset = f.elf.LoadSegments[i].VAddr
		}
	}

	if f.opts.Verbose {
		fmt.Printf("[*] Fixed %d program headers\n", f.elf.GetPhdrCount())
	}
}

// validateAndFixAlignment validates and fixes program header alignment
func (f *Fixer) validateAndFixAlignment() {
	if f.elf.Is64Bit {
		for i := range f.elf.Phdrs64 {
			phdr := &f.elf.Phdrs64[i]
			if phdr.P_type == elf.PT_LOAD && phdr.P_align > 0 {
				// Check if offset and vaddr have same alignment
				offsetAlign := phdr.P_offset % phdr.P_align
				vaddrAlign := phdr.P_vaddr % phdr.P_align
				if offsetAlign != vaddrAlign {
					f.addWarning("PT_LOAD[%d] alignment mismatch: offset=0x%x, vaddr=0x%x, align=0x%x",
						i, phdr.P_offset, phdr.P_vaddr, phdr.P_align)
					// For dumps, prefer keeping vaddr alignment
					if f.opts.DumpBase != 0 {
						// Adjust offset to match vaddr alignment
						phdr.P_offset = (phdr.P_offset &^ (phdr.P_align - 1)) | vaddrAlign
					}
				}
			}
		}
	} else {
		for i := range f.elf.Phdrs32 {
			phdr := &f.elf.Phdrs32[i]
			if phdr.P_type == elf.PT_LOAD && phdr.P_align > 0 {
				offsetAlign := phdr.P_offset % phdr.P_align
				vaddrAlign := phdr.P_vaddr % phdr.P_align
				if offsetAlign != vaddrAlign {
					f.addWarning("PT_LOAD[%d] alignment mismatch: offset=0x%x, vaddr=0x%x, align=0x%x",
						i, phdr.P_offset, phdr.P_vaddr, phdr.P_align)
					if f.opts.DumpBase != 0 {
						phdr.P_offset = (phdr.P_offset &^ (phdr.P_align - 1)) | vaddrAlign
					}
				}
			}
		}
	}
}

// fixDynamicPointers fixes pointers in dynamic section
func (f *Fixer) fixDynamicPointers() {
	if f.elf.DynInfo == nil {
		return
	}

	if f.bias == 0 {
		return
	}

	d := f.elf.DynInfo

	// Fix all pointer values
	if d.StrTab > f.bias {
		d.StrTab -= f.bias
	}
	if d.SymTab > f.bias {
		d.SymTab -= f.bias
	}
	if d.Hash > f.bias {
		d.Hash -= f.bias
	}
	if d.GnuHash > f.bias {
		d.GnuHash -= f.bias
	}
	if d.Rel > f.bias {
		d.Rel -= f.bias
	}
	if d.Rela > f.bias {
		d.Rela -= f.bias
	}
	if d.JmpRel > f.bias {
		d.JmpRel -= f.bias
	}
	if d.PltGot > f.bias {
		d.PltGot -= f.bias
	}
	if d.Init > f.bias {
		d.Init -= f.bias
	}
	if d.Fini > f.bias {
		d.Fini -= f.bias
	}
	if d.InitArray > f.bias {
		d.InitArray -= f.bias
	}
	if d.FiniArray > f.bias {
		d.FiniArray -= f.bias
	}
	if d.PreinitArray > f.bias {
		d.PreinitArray -= f.bias
	}

	// Also fix in raw dynamic entries
	if f.elf.Is64Bit {
		f.fixDynEntries64()
	} else {
		f.fixDynEntries32()
	}

	if f.opts.Verbose {
		fmt.Printf("[*] Fixed dynamic section pointers\n")
	}
}

func (f *Fixer) fixDynEntries64() {
	for i := range f.elf.Dyns64 {
		dyn := &f.elf.Dyns64[i]
		switch dyn.D_tag {
		case elf.DT_STRTAB, elf.DT_SYMTAB, elf.DT_HASH, elf.DT_GNU_HASH,
			elf.DT_REL, elf.DT_RELA, elf.DT_JMPREL, elf.DT_PLTGOT,
			elf.DT_INIT, elf.DT_FINI, elf.DT_INIT_ARRAY, elf.DT_FINI_ARRAY,
			elf.DT_PREINIT_ARRAY:
			if dyn.D_val > f.bias {
				dyn.D_val -= f.bias
			}
		}
	}
}

func (f *Fixer) fixDynEntries32() {
	for i := range f.elf.Dyns32 {
		dyn := &f.elf.Dyns32[i]
		switch dyn.D_tag {
		case elf.DT_STRTAB, elf.DT_SYMTAB, elf.DT_HASH, elf.DT_GNU_HASH,
			elf.DT_REL, elf.DT_RELA, elf.DT_JMPREL, elf.DT_PLTGOT,
			elf.DT_INIT, elf.DT_FINI, elf.DT_INIT_ARRAY, elf.DT_FINI_ARRAY,
			elf.DT_PREINIT_ARRAY:
			if dyn.D_val > uint32(f.bias) {
				dyn.D_val -= uint32(f.bias)
			}
		}
	}
}

// rebuildSectionHeaders rebuilds section headers from dynamic info
func (f *Fixer) rebuildSectionHeaders() error {
	f.sections = nil
	f.shstrtab = []byte{0} // Start with null byte

	// Check if DynInfo is valid and has useful data
	if f.elf.DynInfo == nil || !f.hasDynInfoData() {
		// Fallback: rebuild from program headers only
		if f.opts.Verbose {
			fmt.Printf("[*] DynInfo empty or invalid, using program header fallback\n")
		}
		return f.rebuildFromProgramHeaders()
	}

	d := f.elf.DynInfo

	// Helper to add section name to shstrtab
	addName := func(name string) uint32 {
		offset := uint32(len(f.shstrtab))
		f.shstrtab = append(f.shstrtab, []byte(name)...)
		f.shstrtab = append(f.shstrtab, 0)
		return offset
	}

	// Helper to convert virtual address to file offset
	toOffset := func(vaddr uint64) uint64 {
		return f.elf.VAddrToOffset(vaddr)
	}

	// NULL section (index 0)
	f.sections = append(f.sections, elf.SectionInfo{})

	var align uint64 = 4
	if f.elf.Is64Bit {
		align = 8
	}

	// .dynsym
	if d.SymTab != 0 {
		entsize := uint64(16)
		if f.elf.Is64Bit {
			entsize = 24
		}
		sec := elf.SectionInfo{
			Name:      elf.SecNameDynSym,
			Type:      elf.SHT_DYNSYM,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.SymTab,
			Offset:    toOffset(d.SymTab),
			Size:      0, // Calculated later
			Link:      0, // Link to .dynstr, set later
			Info:      1,
			AddrAlign: align,
			EntSize:   entsize,
		}
		f.sections = append(f.sections, sec)
	}

	// .dynstr
	if d.StrTab != 0 && d.StrTabSize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameDynStr,
			Type:      elf.SHT_STRTAB,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.StrTab,
			Offset:    toOffset(d.StrTab),
			Size:      d.StrTabSize,
			AddrAlign: 1,
		}
		f.sections = append(f.sections, sec)
	}

	// .hash
	if d.Hash != 0 {
		hashSize := f.calculateHashSize(d.Hash)
		sec := elf.SectionInfo{
			Name:      elf.SecNameHash,
			Type:      elf.SHT_HASH,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.Hash,
			Offset:    toOffset(d.Hash),
			Size:      hashSize,
			Link:      0, // Link to .dynsym
			AddrAlign: align,
			EntSize:   4,
		}
		f.sections = append(f.sections, sec)
	}

	// .gnu.hash
	if d.GnuHash != 0 {
		// Parse and calculate GNU hash size
		if err := f.elf.ParseGnuHashTable(); err != nil {
			f.addWarning("failed to parse GNU hash: %v", err)
		}
		gnuHashSize := f.elf.CalculateGnuHashSize()
		if gnuHashSize == 0 {
			// Fallback: estimate size as gap to next known section
			gnuHashSize = 0x100 // default guess
		}
		sec := elf.SectionInfo{
			Name:      elf.SecNameGnuHash,
			Type:      elf.SHT_GNU_HASH,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.GnuHash,
			Offset:    toOffset(d.GnuHash),
			Size:      gnuHashSize,
			Link:      0,
			AddrAlign: align,
			EntSize:   0,
		}
		f.sections = append(f.sections, sec)
	}

	// .rel.dyn or .rela.dyn
	if d.Rel != 0 && d.RelSize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameRelDyn,
			Type:      elf.SHT_REL,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.Rel,
			Offset:    toOffset(d.Rel),
			Size:      d.RelSize,
			Link:      0,
			AddrAlign: align,
			EntSize:   d.RelEnt,
		}
		f.sections = append(f.sections, sec)
	} else if d.Rela != 0 && d.RelaSize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameRelaDyn,
			Type:      elf.SHT_RELA,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.Rela,
			Offset:    toOffset(d.Rela),
			Size:      d.RelaSize,
			Link:      0,
			AddrAlign: align,
			EntSize:   d.RelaEnt,
		}
		f.sections = append(f.sections, sec)
	}

	// .rel.plt or .rela.plt
	if d.JmpRel != 0 && d.PltRelSize != 0 {
		secType := uint32(elf.SHT_REL)
		secName := elf.SecNameRelPlt
		if d.PltRelType == elf.DT_RELA {
			secType = elf.SHT_RELA
			secName = elf.SecNameRelaPlt
		}

		entsize := d.RelEnt
		if d.PltRelType == elf.DT_RELA && d.RelaEnt != 0 {
			entsize = d.RelaEnt
		}
		if entsize == 0 {
			if f.elf.Is64Bit {
				if d.PltRelType == elf.DT_RELA {
					entsize = 24
				} else {
					entsize = 16
				}
			} else {
				if d.PltRelType == elf.DT_RELA {
					entsize = 12
				} else {
					entsize = 8
				}
			}
		}

		sec := elf.SectionInfo{
			Name:      secName,
			Type:      secType,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.JmpRel,
			Offset:    toOffset(d.JmpRel),
			Size:      d.PltRelSize,
			Link:      0,
			AddrAlign: align,
			EntSize:   entsize,
		}
		f.sections = append(f.sections, sec)
	}

	// .plt (follows .rel.plt)
	if d.JmpRel != 0 && d.PltRelSize != 0 {
		pltAddr := d.JmpRel + d.PltRelSize
		// Align to 4 or 16
		pltAlign := uint64(4)
		if f.elf.Is64Bit {
			pltAlign = 16
		}
		pltAddr = (pltAddr + pltAlign - 1) &^ (pltAlign - 1)

		// Calculate PLT size
		var relCount uint64
		if d.PltRelType == elf.DT_RELA {
			if d.RelaEnt != 0 {
				relCount = d.PltRelSize / d.RelaEnt
			} else {
				relCount = d.PltRelSize / 24
			}
		} else {
			if d.RelEnt != 0 {
				relCount = d.PltRelSize / d.RelEnt
			} else {
				if f.elf.Is64Bit {
					relCount = d.PltRelSize / 24
				} else {
					relCount = d.PltRelSize / 8
				}
			}
		}

		pltEntrySize := uint64(12)
		pltHeaderSize := uint64(20)
		if f.elf.Is64Bit {
			pltEntrySize = 16
			pltHeaderSize = 16
		}
		pltSize := pltHeaderSize + pltEntrySize*relCount

		sec := elf.SectionInfo{
			Name:      elf.SecNamePlt,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
			Addr:      pltAddr,
			Offset:    toOffset(pltAddr),
			Size:      pltSize,
			AddrAlign: pltAlign,
		}
		f.sections = append(f.sections, sec)
	}

	// .init_array
	if d.InitArray != 0 && d.InitArraySize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameInitArray,
			Type:      elf.SHT_INIT_ARRAY,
			Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
			Addr:      d.InitArray,
			Offset:    toOffset(d.InitArray),
			Size:      d.InitArraySize,
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .fini_array
	if d.FiniArray != 0 && d.FiniArraySize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameFiniArray,
			Type:      elf.SHT_FINI_ARRAY,
			Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
			Addr:      d.FiniArray,
			Offset:    toOffset(d.FiniArray),
			Size:      d.FiniArraySize,
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .preinit_array
	if d.PreinitArray != 0 && d.PreinitArraySize != 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNamePreinitArray,
			Type:      elf.SHT_PREINIT_ARRAY,
			Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
			Addr:      d.PreinitArray,
			Offset:    toOffset(d.PreinitArray),
			Size:      d.PreinitArraySize,
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .got (from DT_PLTGOT)
	if d.PltGot != 0 {
		gotSize := f.estimateGotSize()
		sec := elf.SectionInfo{
			Name:      elf.SecNameGot,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
			Addr:      d.PltGot,
			Offset:    toOffset(d.PltGot),
			Size:      gotSize,
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .text - find all executable code sections
	textSections := f.findAllTextSections()
	for _, sec := range textSections {
		sec.Offset = toOffset(sec.Addr)
		f.sections = append(f.sections, sec)
	}

	// .ARM.extab (ARM exception tables, referenced by .ARM.exidx)
	if extabAddr, extabSize, found := f.elf.GetArmExtab(); found {
		sec := elf.SectionInfo{
			Name:      elf.SecNameArmExtab,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC,
			Addr:      extabAddr,
			Offset:    toOffset(extabAddr),
			Size:      extabSize,
			AddrAlign: 4,
		}
		f.sections = append(f.sections, sec)
	}

	// .ARM.exidx (from PT_ARM_EXIDX)
	if exidxAddr, exidxSize, found := f.elf.GetArmExidx(); found {
		sec := elf.SectionInfo{
			Name:      elf.SecNameArmExidx,
			Type:      elf.SHT_ARM_EXIDX,
			Flags:     elf.SHF_ALLOC | elf.SHF_LINK_ORDER,
			Addr:      exidxAddr,
			Offset:    toOffset(exidxAddr),
			Size:      exidxSize,
			AddrAlign: 4,
			EntSize:   8, // Each entry is 8 bytes
		}
		f.sections = append(f.sections, sec)
	}

	// .init (from DT_INIT)
	if d.Init != 0 {
		initSize := f.estimateInitFiniSize(d.Init)
		sec := elf.SectionInfo{
			Name:      elf.SecNameInit,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
			Addr:      d.Init,
			Offset:    toOffset(d.Init),
			Size:      initSize,
			AddrAlign: 4,
		}
		f.sections = append(f.sections, sec)
	}

	// .fini (from DT_FINI)
	if d.Fini != 0 {
		finiSize := f.estimateInitFiniSize(d.Fini)
		sec := elf.SectionInfo{
			Name:      elf.SecNameFini,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
			Addr:      d.Fini,
			Offset:    toOffset(d.Fini),
			Size:      finiSize,
			AddrAlign: 4,
		}
		f.sections = append(f.sections, sec)
	}

	// .rodata, .data, .bss - reconstruct from load segments
	f.addDataSections(toOffset)

	// .gnu.version (DT_VERSYM)
	if d.VerSym != 0 {
		// Size = number of symbols * 2 bytes per version entry
		symCount := f.detectSymbolCount()
		if symCount == 0 {
			symCount = 100 // default estimate
		}
		sec := elf.SectionInfo{
			Name:      elf.SecNameGnuVersion,
			Type:      elf.SHT_GNU_VERSYM,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.VerSym,
			Offset:    toOffset(d.VerSym),
			Size:      symCount * 2,
			Link:      0, // Link to .dynsym
			AddrAlign: 2,
			EntSize:   2,
		}
		f.sections = append(f.sections, sec)
	}

	// .gnu.version_r (DT_VERNEED)
	if d.VerNeed != 0 && d.VerNeedNum > 0 {
		// Estimate size - each verneed entry is variable length
		// Rough estimate: 16 bytes header + 16 bytes per aux entry
		verNeedSize := f.calculateVerNeedSize(d.VerNeed, d.VerNeedNum)
		sec := elf.SectionInfo{
			Name:      elf.SecNameGnuVersionR,
			Type:      elf.SHT_GNU_VERNEED,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.VerNeed,
			Offset:    toOffset(d.VerNeed),
			Size:      verNeedSize,
			Link:      0, // Link to .dynstr
			Info:      uint32(d.VerNeedNum),
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .gnu.version_d (DT_VERDEF)
	if d.VerDef != 0 && d.VerDefNum > 0 {
		verDefSize := f.calculateVerDefSize(d.VerDef, d.VerDefNum)
		sec := elf.SectionInfo{
			Name:      elf.SecNameGnuVersionD,
			Type:      elf.SHT_GNU_VERDEF,
			Flags:     elf.SHF_ALLOC,
			Addr:      d.VerDef,
			Offset:    toOffset(d.VerDef),
			Size:      verDefSize,
			Link:      0, // Link to .dynstr
			Info:      uint32(d.VerDefNum),
			AddrAlign: align,
		}
		f.sections = append(f.sections, sec)
	}

	// .dynamic
	f.addDynamicSection()

	// Generate warnings for special conditions
	f.generateWarnings()

	// Sort sections by address (skip null section)
	if len(f.sections) > 1 {
		sort.Slice(f.sections[1:], func(i, j int) bool {
			return f.sections[1+i].Addr < f.sections[1+j].Addr
		})
	}

	// Calculate sizes based on next section
	f.calculateSectionSizes()

	// Build .shstrtab
	f.buildShStrTab(addName)

	// Fix section links
	f.fixSectionLinks()

	if f.opts.Verbose {
		fmt.Printf("[*] Rebuilt %d sections\n", len(f.sections))
	}

	return nil
}

// addDynamicSection adds the .dynamic section
func (f *Fixer) addDynamicSection() {
	// Find PT_DYNAMIC
	var dynAddr, dynSize uint64
	if f.elf.Is64Bit {
		for _, phdr := range f.elf.Phdrs64 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynAddr = phdr.P_vaddr
				dynSize = phdr.P_memsz
				break
			}
		}
	} else {
		for _, phdr := range f.elf.Phdrs32 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynAddr = uint64(phdr.P_vaddr)
				dynSize = uint64(phdr.P_memsz)
				break
			}
		}
	}

	if dynAddr == 0 {
		return
	}

	entsize := uint64(8)
	if f.elf.Is64Bit {
		entsize = 16
	}

	sec := elf.SectionInfo{
		Name:      elf.SecNameDynamic,
		Type:      elf.SHT_DYNAMIC,
		Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
		Addr:      dynAddr,
		Offset:    f.elf.VAddrToOffset(dynAddr),
		Size:      dynSize,
		Link:      0, // Link to .dynstr
		AddrAlign: uint64(4),
		EntSize:   entsize,
	}
	if f.elf.Is64Bit {
		sec.AddrAlign = 8
	}
	f.sections = append(f.sections, sec)
}

// calculateHashSize calculates the hash table size
func (f *Fixer) calculateHashSize(hashAddr uint64) uint64 {
	offset := f.elf.VAddrToOffset(hashAddr)
	if offset+8 > uint64(len(f.elf.Data)) {
		return 0
	}

	order := f.elf.ByteOrder()
	nbucket := order.Uint32(f.elf.Data[offset:])
	nchain := order.Uint32(f.elf.Data[offset+4:])

	// hash table size = (nbucket + nchain + 2) * 4
	return uint64((nbucket + nchain + 2) * 4)
}

// findTextSection finds the .text section address and size
// Returns the primary .text section (in the first executable segment)
func (f *Fixer) findTextSection() (addr, size uint64) {
	// Find the first (primary) executable load segment
	// This typically contains the main code (.text)
	var primaryExecSeg *elf.LoadSegment

	for i := range f.elf.LoadSegments {
		seg := &f.elf.LoadSegments[i]
		if seg.Flags&elf.PF_X != 0 {
			// Take the first executable segment as primary
			// (usually the one starting at low address with headers + code)
			if primaryExecSeg == nil || seg.VAddr < primaryExecSeg.VAddr {
				primaryExecSeg = seg
			}
		}
	}

	if primaryExecSeg == nil {
		return 0, 0
	}

	execStart := primaryExecSeg.VAddr
	execEnd := primaryExecSeg.VAddr + primaryExecSeg.FileSz

	// .text typically starts after .plt (which is after relocation tables)
	d := f.elf.DynInfo

	// Calculate PLT end address
	var pltEnd uint64
	if d != nil && d.JmpRel != 0 && d.PltRelSize != 0 {
		// PLT code section starts after .rela.plt data
		pltAddr := d.JmpRel + d.PltRelSize
		pltAlign := uint64(16)
		if !f.elf.Is64Bit {
			pltAlign = 4
		}
		pltAddr = (pltAddr + pltAlign - 1) &^ (pltAlign - 1)

		// Calculate PLT size based on relocation count
		var relCount uint64
		if d.PltRelType == elf.DT_RELA {
			if d.RelaEnt != 0 {
				relCount = d.PltRelSize / d.RelaEnt
			} else {
				relCount = d.PltRelSize / 24
			}
		} else {
			if d.RelEnt != 0 {
				relCount = d.PltRelSize / d.RelEnt
			} else {
				if f.elf.Is64Bit {
					relCount = d.PltRelSize / 24
				} else {
					relCount = d.PltRelSize / 8
				}
			}
		}

		pltEntrySize := uint64(16)
		pltHeaderSize := uint64(16)
		if !f.elf.Is64Bit {
			pltEntrySize = 12
			pltHeaderSize = 20
		}
		pltEnd = pltAddr + pltHeaderSize + pltEntrySize*relCount
		pltEnd = (pltEnd + 15) &^ 15 // Align to 16
	}

	// Determine text start
	textStart := pltEnd
	if textStart == 0 || textStart < execStart {
		// Fallback: use entry point or estimate
		var entry uint64
		if f.elf.Is64Bit {
			entry = f.elf.Ehdr64.E_entry
		} else {
			entry = uint64(f.elf.Ehdr32.E_entry)
		}

		if entry >= execStart && entry < execEnd {
			// Entry point is usually in .text, use it as reference
			// .text typically starts before entry, but we need a safe start point
			// Look for the first code after PLT or other known sections
			textStart = entry
			// Round down to page boundary for safety
			textStart = textStart &^ 0xFFF
			if textStart < execStart+0x1000 {
				textStart = execStart + 0x1000 // Skip first page (headers)
			}
		} else {
			// No good reference, skip first page (headers)
			textStart = execStart + 0x1000
		}
	}

	// Determine text end
	textEnd := execEnd

	// Check for sections that mark the end of .text
	// 1. GNU_EH_FRAME typically comes after .text
	if f.elf.Is64Bit {
		for _, phdr := range f.elf.Phdrs64 {
			if phdr.P_type == elf.PT_GNU_EH_FRAME {
				if phdr.P_vaddr > textStart && phdr.P_vaddr < textEnd {
					textEnd = phdr.P_vaddr
				}
				break
			}
		}
	} else {
		for _, phdr := range f.elf.Phdrs32 {
			if phdr.P_type == elf.PT_GNU_EH_FRAME {
				if uint64(phdr.P_vaddr) > textStart && uint64(phdr.P_vaddr) < textEnd {
					textEnd = uint64(phdr.P_vaddr)
				}
				break
			}
		}
	}

	// 2. ARM.exidx typically comes after .text on ARM
	if exidxAddr, _, found := f.elf.GetArmExidx(); found {
		if exidxAddr > textStart && exidxAddr < textEnd {
			textEnd = exidxAddr
		}
	}

	if textStart < textEnd {
		return textStart, textEnd - textStart
	}

	return 0, 0
}

// findAllTextSections finds all executable code sections from multiple LOAD segments
func (f *Fixer) findAllTextSections() []elf.SectionInfo {
	var sections []elf.SectionInfo

	// Get primary .text section
	textAddr, textSize := f.findTextSection()
	if textAddr != 0 && textSize != 0 {
		sections = append(sections, elf.SectionInfo{
			Name:      elf.SecNameText,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
			Addr:      textAddr,
			Offset:    f.elf.VAddrToOffset(textAddr),
			Size:      textSize,
			AddrAlign: 16,
		})
	}

	// Check for additional executable segments (e.g., unpacker code, trampolines)
	for _, seg := range f.elf.LoadSegments {
		if seg.Flags&elf.PF_X == 0 {
			continue
		}

		// Skip if this segment contains the primary .text
		if textAddr != 0 && seg.VAddr <= textAddr && textAddr < seg.VAddr+seg.FileSz {
			continue
		}

		// This is an additional executable segment
		// Check if it's the one with DT_INIT
		d := f.elf.DynInfo
		if d != nil && d.Init != 0 && d.Init >= seg.VAddr && d.Init < seg.VAddr+seg.FileSz {
			// This segment contains .init, will be handled separately
			continue
		}

		// Add as additional code section
		secName := ".text.extra"
		if len(sections) > 1 {
			secName = fmt.Sprintf(".text.%d", len(sections))
		}

		sections = append(sections, elf.SectionInfo{
			Name:      secName,
			Type:      elf.SHT_PROGBITS,
			Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
			Addr:      seg.VAddr,
			Offset:    seg.Offset,
			Size:      seg.FileSz,
			AddrAlign: 16,
		})
	}

	return sections
}

// calculateVerNeedSize calculates the size of .gnu.version_r section
func (f *Fixer) calculateVerNeedSize(addr uint64, count uint64) uint64 {
	offset := f.elf.VAddrToOffset(addr)
	order := f.elf.ByteOrder()

	// Walk through verneed entries
	totalSize := uint64(0)
	currentOffset := offset

	for i := uint64(0); i < count; i++ {
		if currentOffset+16 > uint64(len(f.elf.Data)) {
			break
		}

		// Elf_Verneed structure:
		// vn_version (2), vn_cnt (2), vn_file (4), vn_aux (4), vn_next (4)
		vnCnt := order.Uint16(f.elf.Data[currentOffset+2:])
		vnAux := order.Uint32(f.elf.Data[currentOffset+8:])
		vnNext := order.Uint32(f.elf.Data[currentOffset+12:])

		// Add verneed header size
		totalSize += 16

		// Walk through vernaux entries
		auxOffset := currentOffset + uint64(vnAux)
		for j := uint16(0); j < vnCnt; j++ {
			if auxOffset+16 > uint64(len(f.elf.Data)) {
				break
			}

			// Elf_Vernaux structure:
			// vna_hash (4), vna_flags (2), vna_other (2), vna_name (4), vna_next (4)
			vnaNext := order.Uint32(f.elf.Data[auxOffset+12:])
			totalSize += 16

			if vnaNext == 0 {
				break
			}
			auxOffset += uint64(vnaNext)
		}

		if vnNext == 0 {
			break
		}
		currentOffset += uint64(vnNext)
	}

	if totalSize == 0 {
		// Fallback estimate
		totalSize = count * 32
	}

	return totalSize
}

// estimateGotSize estimates the GOT section size
func (f *Fixer) estimateGotSize() uint64 {
	d := f.elf.DynInfo
	if d == nil {
		return 0
	}

	// GOT size estimation:
	// - 3 reserved entries at the start (GOT[0], GOT[1], GOT[2])
	// - One entry per PLT relocation
	// - Additional entries for GLOB_DAT relocations

	ptrSize := uint64(4)
	if f.elf.Is64Bit {
		ptrSize = 8
	}

	// Reserved entries
	gotEntries := uint64(3)

	// PLT entries
	if d.PltRelSize != 0 {
		relEntSize := d.RelEnt
		if d.PltRelType == elf.DT_RELA && d.RelaEnt != 0 {
			relEntSize = d.RelaEnt
		}
		if relEntSize == 0 {
			if f.elf.Is64Bit {
				relEntSize = 24
			} else {
				relEntSize = 8
			}
		}
		gotEntries += d.PltRelSize / relEntSize
	}

	// Estimate additional entries from .rel.dyn/.rela.dyn GLOB_DAT
	// This is a rough estimate - count all non-RELATIVE relocations
	if d.Rel != 0 && d.RelSize != 0 && d.RelEnt != 0 {
		gotEntries += d.RelSize / d.RelEnt / 4 // rough estimate
	}
	if d.Rela != 0 && d.RelaSize != 0 && d.RelaEnt != 0 {
		gotEntries += d.RelaSize / d.RelaEnt / 4 // rough estimate
	}

	return gotEntries * ptrSize
}

// generateWarnings generates warnings for special conditions
func (f *Fixer) generateWarnings() {
	d := f.elf.DynInfo
	if d == nil {
		return
	}

	// DT_INIT warning
	if d.Init != 0 {
		f.addWarning("DT_INIT detected at 0x%x - may contain anti-debug/unpacking code", d.Init)
	}

	// DT_TEXTREL warning
	if d.HasTextRel {
		f.addWarning("DT_TEXTREL detected - text relocations present (security concern)")
	}

	// Check for incomplete dump
	if f.opts.DumpBase != 0 {
		// Verify all load segments are present
		for i, seg := range f.elf.LoadSegments {
			if seg.Offset+seg.FileSz > uint64(len(f.elf.Data)) {
				f.addWarning("Load segment %d may be incomplete (expected 0x%x bytes, file has 0x%x)",
					i, seg.Offset+seg.FileSz, len(f.elf.Data))
			}
		}
	}

	// Check GOT position
	if d.PltGot != 0 {
		// GOT should typically be in a writable segment
		inWritable := false
		for _, seg := range f.elf.LoadSegments {
			if d.PltGot >= seg.VAddr && d.PltGot < seg.VAddr+seg.MemSz {
				if seg.Flags&elf.PF_W != 0 {
					inWritable = true
				}
				break
			}
		}
		if !inWritable {
			f.addWarning("GOT (0x%x) is not in a writable segment - unusual", d.PltGot)
		}
	}

	// Check for missing symbol count
	if d.SymTab != 0 && d.NChain == 0 && d.GnuHashSymCount == 0 {
		f.addWarning("Symbol count could not be determined from hash tables")
	}

	// ARM-specific checks
	if f.elf.Machine == elf.EM_ARM {
		if _, _, found := f.elf.GetArmExidx(); !found {
			f.addWarning("ARM binary without .ARM.exidx section")
		}
	}
}

// calculateSectionSizes calculates section sizes based on next section address
func (f *Fixer) calculateSectionSizes() {
	for i := 1; i < len(f.sections)-1; i++ {
		sec := &f.sections[i]
		nextSec := &f.sections[i+1]

		// If size is 0, calculate from next section
		if sec.Size == 0 && nextSec.Addr > sec.Addr {
			sec.Size = nextSec.Addr - sec.Addr
		}

		// If calculated size is larger than gap, use gap
		if sec.Size > nextSec.Addr-sec.Addr && nextSec.Addr > sec.Addr {
			sec.Size = nextSec.Addr - sec.Addr
		}
	}

	// Special handling for .dynsym size using hash table
	if f.elf.DynInfo != nil {
		symCount := uint64(0)
		// Prefer NChain from DT_HASH
		if f.elf.DynInfo.NChain > 0 {
			symCount = uint64(f.elf.DynInfo.NChain)
		} else if f.elf.DynInfo.GnuHashSymCount > 0 {
			// Fallback to GNU hash symbol count
			symCount = f.elf.DynInfo.GnuHashSymCount
		}

		if symCount > 0 {
			for i := range f.sections {
				if f.sections[i].Name == elf.SecNameDynSym {
					f.sections[i].Size = symCount * f.sections[i].EntSize
					break
				}
			}
		}
	}
}

// buildShStrTab builds the section string table
func (f *Fixer) buildShStrTab(addName func(string) uint32) {
	// Add all section names
	for i := range f.sections {
		if f.sections[i].Name != "" {
			// Store name offset temporarily
			addName(f.sections[i].Name)
		}
	}

	// Add .shstrtab itself
	addName(elf.SecNameShStrTab)
}

// fixSectionLinks fixes the sh_link fields
func (f *Fixer) fixSectionLinks() {
	// Find section indices
	var dynsymIdx, dynstrIdx uint32

	for i, sec := range f.sections {
		switch sec.Name {
		case elf.SecNameDynSym:
			dynsymIdx = uint32(i)
		case elf.SecNameDynStr:
			dynstrIdx = uint32(i)
		}
	}

	// Fix links
	for i := range f.sections {
		sec := &f.sections[i]
		switch sec.Name {
		case elf.SecNameDynSym:
			sec.Link = dynstrIdx
		case elf.SecNameHash, elf.SecNameGnuHash:
			sec.Link = dynsymIdx
		case elf.SecNameRelDyn, elf.SecNameRelaDyn, elf.SecNameRelPlt, elf.SecNameRelaPlt:
			sec.Link = dynsymIdx
		case elf.SecNameDynamic:
			sec.Link = dynstrIdx
		case elf.SecNameGnuVersion:
			sec.Link = dynsymIdx
		case elf.SecNameGnuVersionR, elf.SecNameGnuVersionD:
			sec.Link = dynstrIdx
		}
	}
}

// fixRelocations fixes relocations for memory dumps
func (f *Fixer) fixRelocations() {
	// Skip if DynInfo is invalid
	if !f.hasDynInfoData() {
		return
	}

	d := f.elf.DynInfo

	// Fix .rel.dyn
	if d.Rel != 0 && d.RelSize != 0 && d.RelEnt != 0 {
		f.fixRelSection(d.Rel, d.RelSize, d.RelEnt, false)
	}

	// Fix .rela.dyn
	if d.Rela != 0 && d.RelaSize != 0 && d.RelaEnt != 0 {
		f.fixRelSection(d.Rela, d.RelaSize, d.RelaEnt, true)
	}

	// Fix .rel.plt / .rela.plt
	if d.JmpRel != 0 && d.PltRelSize != 0 {
		isRela := d.PltRelType == elf.DT_RELA
		entSize := d.RelEnt
		if isRela && d.RelaEnt != 0 {
			entSize = d.RelaEnt
		}
		if entSize == 0 {
			if f.elf.Is64Bit {
				entSize = 24
			} else {
				entSize = 8
			}
			if isRela {
				if f.elf.Is64Bit {
					entSize = 24
				} else {
					entSize = 12
				}
			}
		}
		f.fixRelSection(d.JmpRel, d.PltRelSize, entSize, isRela)
	}

	if f.opts.Verbose {
		fmt.Printf("[*] Fixed relocations\n")
	}
}

// fixRelSection fixes a relocation section
func (f *Fixer) fixRelSection(addr, size, entSize uint64, isRela bool) {
	offset := f.elf.VAddrToOffset(addr)
	count := size / entSize
	order := f.elf.ByteOrder()

	for i := uint64(0); i < count; i++ {
		relOffset := offset + i*entSize
		if relOffset+entSize > uint64(len(f.elf.Data)) {
			break
		}

		if f.elf.Is64Bit {
			f.fixRel64(relOffset, order, isRela)
		} else {
			f.fixRel32(relOffset, order, isRela)
		}
	}
}

func (f *Fixer) fixRel64(offset uint64, order binary.ByteOrder, _ bool) {
	rOffset := order.Uint64(f.elf.Data[offset:])
	rInfo := order.Uint64(f.elf.Data[offset+8:])

	relType := elf.ELF64_R_TYPE(rInfo)

	// Fix r_offset
	newOffset := rOffset
	if rOffset > f.bias {
		newOffset = rOffset - f.bias
		order.PutUint64(f.elf.Data[offset:], newOffset)
	}

	// Fix target value based on relocation type
	switch relType {
	case elf.R_AARCH64_RELATIVE, elf.R_X86_64_RELATIVE:
		// RELATIVE: *target = base + addend (target contains the addend)
		targetOffset := f.elf.VAddrToOffset(newOffset)
		if targetOffset+8 <= uint64(len(f.elf.Data)) {
			val := order.Uint64(f.elf.Data[targetOffset:])
			if val > f.bias {
				order.PutUint64(f.elf.Data[targetOffset:], val-f.bias)
			}
		}

	case elf.R_AARCH64_GLOB_DAT, elf.R_X86_64_GLOB_DAT:
		// GLOB_DAT: *target = symbol_value
		// For memory dumps, the symbol value might need rebasing
		targetOffset := f.elf.VAddrToOffset(newOffset)
		if targetOffset+8 <= uint64(len(f.elf.Data)) {
			val := order.Uint64(f.elf.Data[targetOffset:])
			if val > f.bias && f.isInLoadRange(val) {
				order.PutUint64(f.elf.Data[targetOffset:], val-f.bias)
			}
		}

	case elf.R_AARCH64_JUMP_SLOT, elf.R_X86_64_JUMP_SLOT:
		// JUMP_SLOT: *target = symbol_value (PLT stub address initially)
		// For memory dumps, these might point to resolved addresses
		targetOffset := f.elf.VAddrToOffset(newOffset)
		if targetOffset+8 <= uint64(len(f.elf.Data)) {
			val := order.Uint64(f.elf.Data[targetOffset:])
			if val > f.bias && f.isInLoadRange(val) {
				order.PutUint64(f.elf.Data[targetOffset:], val-f.bias)
			}
		}
	}
}

func (f *Fixer) fixRel32(offset uint64, order binary.ByteOrder, _ bool) {
	rOffset := order.Uint32(f.elf.Data[offset:])
	rInfo := order.Uint32(f.elf.Data[offset+4:])

	relType := elf.ELF32_R_TYPE(rInfo)

	// Fix r_offset
	newOffset := rOffset
	if uint64(rOffset) > f.bias {
		newOffset = rOffset - uint32(f.bias)
		order.PutUint32(f.elf.Data[offset:], newOffset)
	}

	// Fix target value based on relocation type
	switch relType {
	case elf.R_ARM_RELATIVE, elf.R_386_RELATIVE:
		// RELATIVE: *target = base + addend
		targetOffset := f.elf.VAddrToOffset(uint64(newOffset))
		if targetOffset+4 <= uint64(len(f.elf.Data)) {
			val := order.Uint32(f.elf.Data[targetOffset:])
			if uint64(val) > f.bias {
				order.PutUint32(f.elf.Data[targetOffset:], val-uint32(f.bias))
			}
		}

	case elf.R_ARM_GLOB_DAT, elf.R_386_GLOB_DAT:
		// GLOB_DAT: *target = symbol_value
		targetOffset := f.elf.VAddrToOffset(uint64(newOffset))
		if targetOffset+4 <= uint64(len(f.elf.Data)) {
			val := order.Uint32(f.elf.Data[targetOffset:])
			if uint64(val) > f.bias && f.isInLoadRange(uint64(val)) {
				order.PutUint32(f.elf.Data[targetOffset:], val-uint32(f.bias))
			}
		}

	case elf.R_ARM_JUMP_SLOT, elf.R_386_JUMP_SLOT:
		// JUMP_SLOT: *target = symbol_value
		targetOffset := f.elf.VAddrToOffset(uint64(newOffset))
		if targetOffset+4 <= uint64(len(f.elf.Data)) {
			val := order.Uint32(f.elf.Data[targetOffset:])
			if uint64(val) > f.bias && f.isInLoadRange(uint64(val)) {
				order.PutUint32(f.elf.Data[targetOffset:], val-uint32(f.bias))
			}
		}
	}
}

// isInLoadRange checks if an address is within any load segment
func (f *Fixer) isInLoadRange(addr uint64) bool {
	for _, seg := range f.elf.LoadSegments {
		if addr >= seg.VAddr && addr < seg.VAddr+seg.MemSz {
			return true
		}
	}
	return false
}

// fixSymbols fixes symbol table entries
func (f *Fixer) fixSymbols() {
	// Skip if DynInfo is invalid
	if !f.hasDynInfoData() {
		return
	}

	d := f.elf.DynInfo
	if d.SymTab == 0 {
		return
	}

	symOffset := f.elf.VAddrToOffset(d.SymTab)
	order := f.elf.ByteOrder()

	// Sanity check: symOffset should be within file bounds
	if symOffset >= uint64(len(f.elf.Data)) {
		return
	}

	var symCount uint64
	if d.NChain > 0 && d.NChain < 1000000 {
		symCount = uint64(d.NChain)
	} else if d.GnuHashSymCount > 0 && d.GnuHashSymCount < 1000000 {
		symCount = d.GnuHashSymCount
	} else {
		// Try to detect symbol count
		symCount = f.detectSymbolCount()
	}

	// Additional sanity check
	if symCount > 100000 {
		if f.opts.Verbose {
			fmt.Printf("[!] Symbol count too large (%d), skipping symbol fix\n", symCount)
		}
		return
	}

	if f.elf.Is64Bit {
		entSize := uint64(24)
		for i := uint64(0); i < symCount; i++ {
			offset := symOffset + i*entSize
			if offset+entSize > uint64(len(f.elf.Data)) {
				break
			}

			// Fix st_value
			stValue := order.Uint64(f.elf.Data[offset+8:])
			if stValue > f.bias {
				order.PutUint64(f.elf.Data[offset+8:], stValue-f.bias)
			}

			// Fix st_info if invalid
			stInfo := f.elf.Data[offset+4]
			stType := elf.ELF_ST_TYPE(stInfo)
			if stType > elf.STT_TLS {
				// Invalid type, try to fix
				newType := f.guessSymbolType(stValue - f.bias)
				f.elf.Data[offset+4] = elf.ELF_ST_INFO(elf.ELF_ST_BIND(stInfo), newType)
			}
		}
	} else {
		entSize := uint64(16)
		for i := uint64(0); i < symCount; i++ {
			offset := symOffset + i*entSize
			if offset+entSize > uint64(len(f.elf.Data)) {
				break
			}

			// Fix st_value
			stValue := order.Uint32(f.elf.Data[offset+4:])
			if uint64(stValue) > f.bias {
				order.PutUint32(f.elf.Data[offset+4:], stValue-uint32(f.bias))
			}

			// Fix st_info if invalid
			stInfo := f.elf.Data[offset+12]
			stType := elf.ELF_ST_TYPE(stInfo)
			if stType > elf.STT_TLS {
				newType := f.guessSymbolType(uint64(stValue) - f.bias)
				f.elf.Data[offset+12] = elf.ELF_ST_INFO(elf.ELF_ST_BIND(stInfo), newType)
			}
		}
	}

	if f.opts.Verbose {
		fmt.Printf("[*] Fixed %d symbols\n", symCount)
	}
}

// detectSymbolCount tries to detect symbol count using multiple methods
func (f *Fixer) detectSymbolCount() uint64 {
	d := f.elf.DynInfo
	if d == nil {
		return 0
	}

	// Method 1: Use DT_HASH nchain
	if d.NChain > 0 {
		return uint64(d.NChain)
	}

	// Method 2: Use GNU hash symbol count
	if d.GnuHashSymCount > 0 {
		return d.GnuHashSymCount
	}

	// Method 3: MIPS-specific DT_MIPS_SYMTABNO
	if d.MipsSymTabNo > 0 {
		return d.MipsSymTabNo
	}

	// Method 4: Iterate through symbols and validate
	if d.SymTab == 0 || d.StrTab == 0 || d.StrTabSize == 0 {
		return 0
	}

	symOffset := f.elf.VAddrToOffset(d.SymTab)
	order := f.elf.ByteOrder()
	maxCount := uint64(10000) // Safety limit

	var entSize uint64 = 16
	if f.elf.Is64Bit {
		entSize = 24
	}

	var count uint64
	for count = 0; count < maxCount; count++ {
		offset := symOffset + count*entSize
		if offset+entSize > uint64(len(f.elf.Data)) {
			break
		}

		// Read st_name
		stName := order.Uint32(f.elf.Data[offset:])

		// Check if st_name is valid (within string table bounds)
		if uint64(stName) >= d.StrTabSize {
			break
		}

		// Additional validation: check if st_info has reasonable values
		var stInfo uint8
		if f.elf.Is64Bit {
			stInfo = f.elf.Data[offset+4]
		} else {
			stInfo = f.elf.Data[offset+12]
		}

		stType := elf.ELF_ST_TYPE(stInfo)
		stBind := elf.ELF_ST_BIND(stInfo)

		// Check for reasonable type and binding values
		if stType > elf.STT_TLS && stType < 10 { // Skip GNU-specific types
			// Could be invalid, but continue for now
		}
		if stBind > 2 && stBind < 10 { // Skip processor-specific bindings
			break
		}
	}

	if f.opts.Verbose && count > 0 {
		fmt.Printf("[*] Detected %d symbols by iteration\n", count)
	}

	return count
}

// guessSymbolType guesses symbol type from memory flags
func (f *Fixer) guessSymbolType(addr uint64) uint8 {
	for _, seg := range f.elf.LoadSegments {
		if addr >= seg.VAddr && addr < seg.VAddr+seg.MemSz {
			if seg.Flags&elf.PF_X != 0 {
				return elf.STT_FUNC
			}
			return elf.STT_OBJECT
		}
	}
	return elf.STT_NOTYPE
}

// generateOutput generates the final fixed ELF file
func (f *Fixer) generateOutput() ([]byte, error) {
	// Calculate output size - use actual data size
	loadSize := uint64(len(f.elf.Data))

	// For non-dump files, try to use MaxLoad if available and smaller
	if f.bias == 0 && f.elf.MaxLoad > f.elf.MinLoad {
		calculated := f.elf.MaxLoad - f.elf.MinLoad
		if calculated > 0 && calculated <= loadSize {
			loadSize = calculated
		}
	}

	// Add .shstrtab section
	shstrtabSec := elf.SectionInfo{
		Name:      elf.SecNameShStrTab,
		Type:      elf.SHT_STRTAB,
		Flags:     0,
		Addr:      loadSize,
		Offset:    loadSize,
		Size:      uint64(len(f.shstrtab)),
		AddrAlign: 1,
	}
	f.sections = append(f.sections, shstrtabSec)

	// Calculate final sizes
	shstrtabOffset := loadSize
	shdrOffset := shstrtabOffset + uint64(len(f.shstrtab))

	var shdrSize uint64
	if f.elf.Is64Bit {
		shdrSize = uint64(len(f.sections)) * 64 // sizeof(Elf64_Shdr)
	} else {
		shdrSize = uint64(len(f.sections)) * 40 // sizeof(Elf32_Shdr)
	}

	totalSize := shdrOffset + shdrSize

	// Build output
	output := make([]byte, totalSize)
	copy(output, f.elf.Data[:loadSize])

	// Write .shstrtab
	copy(output[shstrtabOffset:], f.shstrtab)

	// Build section name offsets
	nameOffsets := make(map[string]uint32)
	offset := uint32(0)
	for _, b := range f.shstrtab {
		if b == 0 {
			offset++
		}
	}
	// Re-scan to get actual offsets
	nameOffsets[""] = 0
	offset = 1
	for _, sec := range f.sections {
		if sec.Name != "" {
			nameOffsets[sec.Name] = offset
			offset += uint32(len(sec.Name)) + 1
		}
	}

	// Write section headers
	order := f.elf.ByteOrder()
	if f.elf.Is64Bit {
		f.writeShdrs64(output[shdrOffset:], order, nameOffsets, shstrtabOffset)
	} else {
		f.writeShdrs32(output[shdrOffset:], order, nameOffsets, shstrtabOffset)
	}

	// Update ELF header
	if f.elf.Is64Bit {
		f.updateEhdr64(output, order, shdrOffset, uint16(len(f.sections)))
	} else {
		f.updateEhdr32(output, order, uint32(shdrOffset), uint16(len(f.sections)))
	}

	// Write updated program headers
	f.writeProgramHeaders(output, order)

	// Write updated dynamic section
	f.writeDynamicSection(output, order)

	return output, nil
}

func (f *Fixer) writeShdrs64(buf []byte, order binary.ByteOrder, nameOffsets map[string]uint32, shstrtabOffset uint64) {
	for i, sec := range f.sections {
		offset := i * 64

		shName := nameOffsets[sec.Name]

		order.PutUint32(buf[offset:], shName)
		order.PutUint32(buf[offset+4:], sec.Type)
		order.PutUint64(buf[offset+8:], sec.Flags)
		order.PutUint64(buf[offset+16:], sec.Addr)

		shOffset := sec.Offset
		if sec.Name == elf.SecNameShStrTab {
			shOffset = shstrtabOffset
		}
		order.PutUint64(buf[offset+24:], shOffset)
		order.PutUint64(buf[offset+32:], sec.Size)
		order.PutUint32(buf[offset+40:], sec.Link)
		order.PutUint32(buf[offset+44:], sec.Info)
		order.PutUint64(buf[offset+48:], sec.AddrAlign)
		order.PutUint64(buf[offset+56:], sec.EntSize)
	}
}

func (f *Fixer) writeShdrs32(buf []byte, order binary.ByteOrder, nameOffsets map[string]uint32, shstrtabOffset uint64) {
	for i, sec := range f.sections {
		offset := i * 40

		shName := nameOffsets[sec.Name]

		order.PutUint32(buf[offset:], shName)
		order.PutUint32(buf[offset+4:], sec.Type)
		order.PutUint32(buf[offset+8:], uint32(sec.Flags))
		order.PutUint32(buf[offset+12:], uint32(sec.Addr))

		shOffset := sec.Offset
		if sec.Name == elf.SecNameShStrTab {
			shOffset = shstrtabOffset
		}
		order.PutUint32(buf[offset+16:], uint32(shOffset))
		order.PutUint32(buf[offset+20:], uint32(sec.Size))
		order.PutUint32(buf[offset+24:], sec.Link)
		order.PutUint32(buf[offset+28:], sec.Info)
		order.PutUint32(buf[offset+32:], uint32(sec.AddrAlign))
		order.PutUint32(buf[offset+36:], uint32(sec.EntSize))
	}
}

func (f *Fixer) updateEhdr64(buf []byte, order binary.ByteOrder, shoff uint64, shnum uint16) {
	// e_shoff at offset 0x28
	order.PutUint64(buf[0x28:], shoff)
	// e_shnum at offset 0x3C
	order.PutUint16(buf[0x3C:], shnum)
	// e_shstrndx at offset 0x3E
	order.PutUint16(buf[0x3E:], shnum-1)
	// e_shentsize at offset 0x3A
	order.PutUint16(buf[0x3A:], 64)
}

func (f *Fixer) updateEhdr32(buf []byte, order binary.ByteOrder, shoff uint32, shnum uint16) {
	// e_shoff at offset 0x20
	order.PutUint32(buf[0x20:], shoff)
	// e_shnum at offset 0x30
	order.PutUint16(buf[0x30:], shnum)
	// e_shstrndx at offset 0x32
	order.PutUint16(buf[0x32:], shnum-1)
	// e_shentsize at offset 0x2E
	order.PutUint16(buf[0x2E:], 40)
}

func (f *Fixer) writeProgramHeaders(buf []byte, order binary.ByteOrder) {
	if f.elf.Is64Bit {
		phoff := f.elf.Ehdr64.E_phoff
		phentsize := uint64(f.elf.Ehdr64.E_phentsize)
		if phentsize == 0 {
			phentsize = 56 // sizeof(Elf64_Phdr)
		}
		for i, phdr := range f.elf.Phdrs64 {
			offset := phoff + uint64(i)*phentsize
			order.PutUint32(buf[offset:], phdr.P_type)
			order.PutUint32(buf[offset+4:], phdr.P_flags)
			order.PutUint64(buf[offset+8:], phdr.P_offset)
			order.PutUint64(buf[offset+16:], phdr.P_vaddr)
			order.PutUint64(buf[offset+24:], phdr.P_paddr)
			order.PutUint64(buf[offset+32:], phdr.P_filesz)
			order.PutUint64(buf[offset+40:], phdr.P_memsz)
			order.PutUint64(buf[offset+48:], phdr.P_align)
		}
	} else {
		phoff := f.elf.Ehdr32.E_phoff
		phentsize := uint32(f.elf.Ehdr32.E_phentsize)
		if phentsize == 0 {
			phentsize = 32 // sizeof(Elf32_Phdr)
		}
		for i, phdr := range f.elf.Phdrs32 {
			offset := phoff + uint32(i)*phentsize
			order.PutUint32(buf[offset:], phdr.P_type)
			order.PutUint32(buf[offset+4:], phdr.P_offset)
			order.PutUint32(buf[offset+8:], phdr.P_vaddr)
			order.PutUint32(buf[offset+12:], phdr.P_paddr)
			order.PutUint32(buf[offset+16:], phdr.P_filesz)
			order.PutUint32(buf[offset+20:], phdr.P_memsz)
			order.PutUint32(buf[offset+24:], phdr.P_flags)
			order.PutUint32(buf[offset+28:], phdr.P_align)
		}
	}
}

func (f *Fixer) writeDynamicSection(buf []byte, order binary.ByteOrder) {
	// Find PT_DYNAMIC offset
	var dynOffset uint64
	if f.elf.Is64Bit {
		for _, phdr := range f.elf.Phdrs64 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = phdr.P_offset
				break
			}
		}
		for i, dyn := range f.elf.Dyns64 {
			offset := dynOffset + uint64(i)*16
			if offset+16 > uint64(len(buf)) {
				break
			}
			order.PutUint64(buf[offset:], uint64(dyn.D_tag))
			order.PutUint64(buf[offset+8:], dyn.D_val)
		}
	} else {
		for _, phdr := range f.elf.Phdrs32 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = uint64(phdr.P_offset)
				break
			}
		}
		for i, dyn := range f.elf.Dyns32 {
			offset := dynOffset + uint64(i)*8
			if offset+8 > uint64(len(buf)) {
				break
			}
			order.PutUint32(buf[offset:], uint32(dyn.D_tag))
			order.PutUint32(buf[offset+4:], dyn.D_val)
		}
	}
}

// addWarning adds a warning message
func (f *Fixer) addWarning(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	f.Warnings = append(f.Warnings, msg)
	if f.opts.Verbose {
		fmt.Printf("[!] Warning: %s\n", msg)
	}
}

// GetWarnings returns collected warnings
func (f *Fixer) GetWarnings() []string {
	return f.Warnings
}

// estimateInitFiniSize estimates the size of .init or .fini section
func (f *Fixer) estimateInitFiniSize(addr uint64) uint64 {
	// Try to detect the actual size by looking for the return instruction
	offset := f.elf.VAddrToOffset(addr)
	if offset < uint64(len(f.elf.Data)) {
		// Scan for typical function epilogue patterns
		maxScan := uint64(0x100) // Max scan distance
		if offset+maxScan > uint64(len(f.elf.Data)) {
			maxScan = uint64(len(f.elf.Data)) - offset
		}

		// Architecture-specific return instruction detection
		switch f.elf.Machine {
		case elf.EM_X86_64:
			// Look for ret (0xc3) or ret imm16 (0xc2)
			for i := uint64(0); i < maxScan; i++ {
				if f.elf.Data[offset+i] == 0xc3 {
					return i + 1
				}
			}
		case elf.EM_386:
			// Look for ret (0xc3) or ret imm16 (0xc2)
			for i := uint64(0); i < maxScan; i++ {
				if f.elf.Data[offset+i] == 0xc3 {
					return i + 1
				}
			}
		case elf.EM_ARM:
			// Look for bx lr (0xe12fff1e) or pop {..., pc}
			order := f.elf.ByteOrder()
			for i := uint64(0); i+4 <= maxScan; i += 4 {
				instr := order.Uint32(f.elf.Data[offset+i:])
				if instr == 0xe12fff1e { // bx lr
					return i + 4
				}
				// pop {..., pc} pattern: 0xe8bd8xxx
				if (instr & 0xffff8000) == 0xe8bd8000 {
					return i + 4
				}
			}
		case elf.EM_AARCH64:
			// Look for ret (0xd65f03c0)
			order := f.elf.ByteOrder()
			for i := uint64(0); i+4 <= maxScan; i += 4 {
				instr := order.Uint32(f.elf.Data[offset+i:])
				if instr == 0xd65f03c0 { // ret
					return i + 4
				}
			}
		}
	}

	// Fallback: Default size estimate based on architecture
	if f.elf.Is64Bit {
		return 0x1b // Typical x86_64 .init/.fini size
	}

	switch f.elf.Machine {
	case elf.EM_ARM:
		return 0x10 // Typical ARM .init/.fini size
	case elf.EM_386:
		return 0x18 // Typical x86 .init/.fini size
	default:
		return 0x20 // Conservative default
	}
}

// addDataSections adds .rodata, .data, and .bss sections from load segments
func (f *Fixer) addDataSections(toOffset func(uint64) uint64) {
	// Find RW data segment (where .data and .bss live)
	var rwStart, rwEnd, rwMemEnd uint64

	for _, seg := range f.elf.LoadSegments {
		if seg.Flags == (elf.PF_R | elf.PF_W) { // Read-write data
			if rwStart == 0 || seg.VAddr < rwStart {
				rwStart = seg.VAddr
			}
			end := seg.VAddr + seg.FileSz
			memEnd := seg.VAddr + seg.MemSz
			if end > rwEnd {
				rwEnd = end
			}
			if memEnd > rwMemEnd {
				rwMemEnd = memEnd
			}
		}
	}

	d := f.elf.DynInfo
	if d == nil || rwStart == 0 {
		return
	}

	// Collect known section addresses to exclude from .data
	knownSections := make(map[uint64]uint64) // addr -> end_addr

	// Add known sections from DynInfo
	if d.InitArray != 0 && d.InitArraySize != 0 {
		knownSections[d.InitArray] = d.InitArray + d.InitArraySize
	}
	if d.FiniArray != 0 && d.FiniArraySize != 0 {
		knownSections[d.FiniArray] = d.FiniArray + d.FiniArraySize
	}
	if d.PreinitArray != 0 && d.PreinitArraySize != 0 {
		knownSections[d.PreinitArray] = d.PreinitArray + d.PreinitArraySize
	}

	// .dynamic from PT_DYNAMIC
	if f.elf.Is64Bit {
		for _, phdr := range f.elf.Phdrs64 {
			if phdr.P_type == elf.PT_DYNAMIC {
				knownSections[phdr.P_vaddr] = phdr.P_vaddr + phdr.P_memsz
				break
			}
		}
	} else {
		for _, phdr := range f.elf.Phdrs32 {
			if phdr.P_type == elf.PT_DYNAMIC {
				knownSections[uint64(phdr.P_vaddr)] = uint64(phdr.P_vaddr + phdr.P_memsz)
				break
			}
		}
	}

	// .got
	if d.PltGot != 0 {
		gotSize := f.estimateGotSize()
		knownSections[d.PltGot] = d.PltGot + gotSize
	}

	// Find the end of all known sections
	var knownEnd uint64
	for _, endAddr := range knownSections {
		if endAddr > knownEnd {
			knownEnd = endAddr
		}
	}

	// .data starts after all known sections in the RW segment
	dataStart := knownEnd
	if dataStart < rwStart {
		dataStart = rwStart
	}

	// Align dataStart
	dataStart = (dataStart + 15) &^ 15

	// .data ends where file content ends
	dataEnd := rwEnd

	if dataStart < dataEnd {
		dataSize := dataEnd - dataStart
		if dataSize > 0 && dataSize < 0x100000 { // Sanity check
			sec := elf.SectionInfo{
				Name:      elf.SecNameData,
				Type:      elf.SHT_PROGBITS,
				Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
				Addr:      dataStart,
				Offset:    toOffset(dataStart),
				Size:      dataSize,
				AddrAlign: 16,
			}
			f.sections = append(f.sections, sec)
		}
	}

	// .bss section - uninitialized data (memsz > filesz)
	if rwMemEnd > rwEnd {
		bssStart := rwEnd
		bssSize := rwMemEnd - rwEnd
		if bssSize > 0 && bssSize < 0x1000000 { // Sanity check
			sec := elf.SectionInfo{
				Name:      elf.SecNameBss,
				Type:      elf.SHT_NOBITS,
				Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
				Addr:      bssStart,
				Offset:    toOffset(bssStart),
				Size:      bssSize,
				AddrAlign: 16,
			}
			f.sections = append(f.sections, sec)
		}
	}
}

// hasDynInfoData checks if DynInfo has meaningful and valid data
func (f *Fixer) hasDynInfoData() bool {
	d := f.elf.DynInfo
	if d == nil {
		return false
	}

	// Check if any essential fields are populated
	if d.StrTab == 0 && d.SymTab == 0 && d.Hash == 0 && d.GnuHash == 0 {
		return false
	}

	// Sanity checks: values should be within file bounds and reasonable
	fileSize := uint64(len(f.elf.Data))
	maxAddr := f.elf.MaxLoad
	if maxAddr == 0 {
		maxAddr = fileSize
	}

	// Check if addresses are within reasonable range
	if d.StrTab != 0 && d.StrTab > maxAddr*2 {
		return false
	}
	if d.SymTab != 0 && d.SymTab > maxAddr*2 {
		return false
	}

	// Check if sizes are reasonable (not larger than file)
	if d.StrTabSize > fileSize*2 {
		return false
	}

	// Check symbol count from hash tables
	// If NChain is set but absurdly large, data is likely corrupted
	if d.NChain > 0 && d.NChain > 1000000 {
		return false
	}
	if d.GnuHashSymCount > 0 && d.GnuHashSymCount > 1000000 {
		return false
	}

	// Check if StrTab + StrTabSize is within bounds
	if d.StrTab != 0 && d.StrTabSize != 0 {
		strOffset := f.elf.VAddrToOffset(d.StrTab)
		if strOffset+d.StrTabSize > fileSize*2 {
			return false
		}
	}

	return true
}

// rebuildFromProgramHeaders rebuilds section headers from program headers only
// This is a fallback for packed/corrupted ELFs where DynInfo is unavailable
func (f *Fixer) rebuildFromProgramHeaders() error {
	// Helper to add section name to shstrtab
	addName := func(name string) uint32 {
		offset := uint32(len(f.shstrtab))
		f.shstrtab = append(f.shstrtab, []byte(name)...)
		f.shstrtab = append(f.shstrtab, 0)
		return offset
	}

	// NULL section (index 0)
	f.sections = append(f.sections, elf.SectionInfo{})

	// Collect segments by type
	var dynamicAddr, dynamicSize uint64
	var loadSegs []elf.LoadSegment
	var noteAddr, noteSize uint64
	var exidxAddr, exidxSize uint64

	if f.elf.Is64Bit {
		for _, phdr := range f.elf.Phdrs64 {
			switch phdr.P_type {
			case elf.PT_DYNAMIC:
				dynamicAddr = phdr.P_vaddr
				dynamicSize = phdr.P_memsz
			case elf.PT_LOAD:
				loadSegs = append(loadSegs, elf.LoadSegment{
					Offset: phdr.P_offset,
					VAddr:  phdr.P_vaddr,
					FileSz: phdr.P_filesz,
					MemSz:  phdr.P_memsz,
					Flags:  phdr.P_flags,
					Align:  phdr.P_align,
				})
			case elf.PT_NOTE:
				noteAddr = phdr.P_vaddr
				noteSize = phdr.P_memsz
			case elf.PT_ARM_EXIDX:
				exidxAddr = phdr.P_vaddr
				exidxSize = phdr.P_memsz
			}
		}
	} else {
		for _, phdr := range f.elf.Phdrs32 {
			switch phdr.P_type {
			case elf.PT_DYNAMIC:
				dynamicAddr = uint64(phdr.P_vaddr)
				dynamicSize = uint64(phdr.P_memsz)
			case elf.PT_LOAD:
				loadSegs = append(loadSegs, elf.LoadSegment{
					Offset: uint64(phdr.P_offset),
					VAddr:  uint64(phdr.P_vaddr),
					FileSz: uint64(phdr.P_filesz),
					MemSz:  uint64(phdr.P_memsz),
					Flags:  phdr.P_flags,
					Align:  uint64(phdr.P_align),
				})
			case elf.PT_NOTE:
				noteAddr = uint64(phdr.P_vaddr)
				noteSize = uint64(phdr.P_memsz)
			case elf.PT_ARM_EXIDX:
				exidxAddr = uint64(phdr.P_vaddr)
				exidxSize = uint64(phdr.P_memsz)
			}
		}
	}

	// Sort load segments by address
	sort.Slice(loadSegs, func(i, j int) bool {
		return loadSegs[i].VAddr < loadSegs[j].VAddr
	})

	// Add .dynamic section
	if dynamicAddr != 0 {
		entsize := uint64(8)
		if f.elf.Is64Bit {
			entsize = 16
		}
		sec := elf.SectionInfo{
			Name:      elf.SecNameDynamic,
			Type:      elf.SHT_DYNAMIC,
			Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
			Addr:      dynamicAddr,
			Offset:    f.elf.VAddrToOffset(dynamicAddr),
			Size:      dynamicSize,
			AddrAlign: uint64(4),
			EntSize:   entsize,
		}
		if f.elf.Is64Bit {
			sec.AddrAlign = 8
		}
		f.sections = append(f.sections, sec)
	}

	// Add sections based on load segment flags
	for i, seg := range loadSegs {
		segName := fmt.Sprintf("seg%d", i)

		// Determine section type and name based on flags
		if seg.Flags&elf.PF_X != 0 {
			// Executable segment -> .text
			// Skip the ELF header and program headers area for first segment
			textStart := seg.VAddr
			textSize := seg.FileSz

			if i == 0 {
				// First executable segment typically contains headers + .text
				// Skip header area (conservative estimate)
				headerEnd := seg.VAddr + 0x1000 // Typical page size
				if headerEnd < seg.VAddr+seg.FileSz {
					textStart = headerEnd
					textSize = seg.VAddr + seg.FileSz - headerEnd
				}
			}

			// If there's ARM.exidx in this segment, adjust text end
			if exidxAddr != 0 && exidxAddr >= textStart && exidxAddr < seg.VAddr+seg.FileSz {
				textSize = exidxAddr - textStart
			}

			if textSize > 0 {
				sec := elf.SectionInfo{
					Name:      elf.SecNameText,
					Type:      elf.SHT_PROGBITS,
					Flags:     elf.SHF_ALLOC | elf.SHF_EXECINSTR,
					Addr:      textStart,
					Offset:    f.elf.VAddrToOffset(textStart),
					Size:      textSize,
					AddrAlign: 16,
				}
				f.sections = append(f.sections, sec)
			}
		} else if seg.Flags == (elf.PF_R | elf.PF_W) {
			// Read-write segment -> .data and possibly .bss
			dataStart := seg.VAddr
			dataSize := seg.FileSz

			// Exclude .dynamic if it's in this segment
			if dynamicAddr != 0 && dynamicAddr >= seg.VAddr && dynamicAddr < seg.VAddr+seg.FileSz {
				// .data is the part after .dynamic
				if dynamicAddr+dynamicSize < seg.VAddr+seg.FileSz {
					dataStart = dynamicAddr + dynamicSize
					dataSize = seg.VAddr + seg.FileSz - dataStart
				} else {
					// .dynamic covers the whole segment, skip .data
					dataSize = 0
				}
			}

			if dataSize > 0 {
				sec := elf.SectionInfo{
					Name:      elf.SecNameData,
					Type:      elf.SHT_PROGBITS,
					Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
					Addr:      dataStart,
					Offset:    f.elf.VAddrToOffset(dataStart),
					Size:      dataSize,
					AddrAlign: 16,
				}
				f.sections = append(f.sections, sec)
			}

			// .bss section - uninitialized data (memsz > filesz)
			if seg.MemSz > seg.FileSz {
				bssStart := seg.VAddr + seg.FileSz
				bssSize := seg.MemSz - seg.FileSz
				sec := elf.SectionInfo{
					Name:      elf.SecNameBss,
					Type:      elf.SHT_NOBITS,
					Flags:     elf.SHF_ALLOC | elf.SHF_WRITE,
					Addr:      bssStart,
					Offset:    f.elf.VAddrToOffset(bssStart),
					Size:      bssSize,
					AddrAlign: 16,
				}
				f.sections = append(f.sections, sec)
			}
		} else if seg.Flags == elf.PF_R {
			// Read-only segment -> .rodata (if not the first segment with ELF header)
			if i > 0 || seg.VAddr > 0x1000 {
				sec := elf.SectionInfo{
					Name:      elf.SecNameRodata,
					Type:      elf.SHT_PROGBITS,
					Flags:     elf.SHF_ALLOC,
					Addr:      seg.VAddr,
					Offset:    f.elf.VAddrToOffset(seg.VAddr),
					Size:      seg.FileSz,
					AddrAlign: 16,
				}
				f.sections = append(f.sections, sec)
			} else {
				// First read-only segment with headers, create a generic PROGBITS
				_ = segName // suppress unused warning
			}
		}
	}

	// Add .note section if present
	if noteAddr != 0 && noteSize > 0 {
		sec := elf.SectionInfo{
			Name:      ".note",
			Type:      elf.SHT_NOTE,
			Flags:     elf.SHF_ALLOC,
			Addr:      noteAddr,
			Offset:    f.elf.VAddrToOffset(noteAddr),
			Size:      noteSize,
			AddrAlign: 4,
		}
		f.sections = append(f.sections, sec)
	}

	// Add .ARM.exidx section if present
	if exidxAddr != 0 && exidxSize > 0 {
		sec := elf.SectionInfo{
			Name:      elf.SecNameArmExidx,
			Type:      elf.SHT_ARM_EXIDX,
			Flags:     elf.SHF_ALLOC | elf.SHF_LINK_ORDER,
			Addr:      exidxAddr,
			Offset:    f.elf.VAddrToOffset(exidxAddr),
			Size:      exidxSize,
			AddrAlign: 4,
			EntSize:   8,
		}
		f.sections = append(f.sections, sec)
	}

	// Sort sections by address (skip null section)
	if len(f.sections) > 1 {
		sort.Slice(f.sections[1:], func(i, j int) bool {
			return f.sections[1+i].Addr < f.sections[1+j].Addr
		})
	}

	// Build .shstrtab
	for _, sec := range f.sections {
		if sec.Name != "" {
			addName(sec.Name)
		}
	}
	addName(elf.SecNameShStrTab)

	if f.opts.Verbose {
		fmt.Printf("[*] Rebuilt %d sections from program headers\n", len(f.sections))
	}

	return nil
}

// calculateVerDefSize calculates the size of .gnu.version_d section
func (f *Fixer) calculateVerDefSize(addr uint64, count uint64) uint64 {
	offset := f.elf.VAddrToOffset(addr)
	order := f.elf.ByteOrder()

	// Walk through verdef entries
	totalSize := uint64(0)
	currentOffset := offset

	for i := uint64(0); i < count; i++ {
		if currentOffset+20 > uint64(len(f.elf.Data)) {
			break
		}

		// Elf_Verdef structure:
		// vd_version (2), vd_flags (2), vd_ndx (2), vd_cnt (2),
		// vd_hash (4), vd_aux (4), vd_next (4)
		vdCnt := order.Uint16(f.elf.Data[currentOffset+6:])
		vdAux := order.Uint32(f.elf.Data[currentOffset+12:])
		vdNext := order.Uint32(f.elf.Data[currentOffset+16:])

		// Add verdef header size
		totalSize += 20

		// Walk through verdaux entries
		auxOffset := currentOffset + uint64(vdAux)
		for j := uint16(0); j < vdCnt; j++ {
			if auxOffset+8 > uint64(len(f.elf.Data)) {
				break
			}

			// Elf_Verdaux structure:
			// vda_name (4), vda_next (4)
			vdaNext := order.Uint32(f.elf.Data[auxOffset+4:])
			totalSize += 8

			if vdaNext == 0 {
				break
			}
			auxOffset += uint64(vdaNext)
		}

		if vdNext == 0 {
			break
		}
		currentOffset += uint64(vdNext)
	}

	if totalSize == 0 {
		// Fallback estimate
		totalSize = count * 28
	}

	return totalSize
}
