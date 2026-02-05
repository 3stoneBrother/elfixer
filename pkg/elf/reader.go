package elf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
)

var (
	ErrInvalidMagic    = errors.New("invalid ELF magic")
	ErrInvalidClass    = errors.New("invalid ELF class")
	ErrInvalidEndian   = errors.New("invalid ELF endianness")
	ErrNoDynamicSection = errors.New("no dynamic section found")
	ErrNoLoadSegment   = errors.New("no load segment found")
)

// ReadFile reads an ELF file from disk
func ReadFile(path string) (*ELFFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}
	return Parse(data)
}

// Parse parses ELF data from bytes
func Parse(data []byte) (*ELFFile, error) {
	if len(data) < 16 {
		return nil, ErrInvalidMagic
	}

	// Check magic
	if !bytes.Equal(data[:4], ELFMagic) {
		return nil, ErrInvalidMagic
	}

	elf := &ELFFile{
		Data: data,
	}

	// Determine class (32/64 bit)
	switch data[4] {
	case ELFCLASS32:
		elf.Is64Bit = false
	case ELFCLASS64:
		elf.Is64Bit = true
	default:
		return nil, ErrInvalidClass
	}

	// Determine endianness
	switch data[5] {
	case ELFDATA2LSB:
		elf.IsLittleEndian = true
	case ELFDATA2MSB:
		elf.IsLittleEndian = false
	default:
		return nil, ErrInvalidEndian
	}

	// Parse headers
	if err := elf.parseHeaders(); err != nil {
		return nil, err
	}

	// Parse program headers
	if err := elf.parseProgramHeaders(); err != nil {
		return nil, err
	}

	// Parse section headers (may not exist in memory dumps)
	_ = elf.parseSectionHeaders()

	// Calculate load info
	elf.calculateLoadInfo()

	// Parse dynamic section
	if err := elf.parseDynamicSection(); err != nil {
		// Dynamic section might not exist, that's ok for some cases
		// Just log warning but don't fail
	}

	return elf, nil
}

// ByteOrder returns the byte order for this ELF
func (e *ELFFile) ByteOrder() binary.ByteOrder {
	if e.IsLittleEndian {
		return binary.LittleEndian
	}
	return binary.BigEndian
}

// parseHeaders parses the ELF header
func (e *ELFFile) parseHeaders() error {
	r := bytes.NewReader(e.Data)
	order := e.ByteOrder()

	if e.Is64Bit {
		e.Ehdr64 = &Elf64_Ehdr{}
		if err := binary.Read(r, order, e.Ehdr64); err != nil {
			return fmt.Errorf("failed to read ELF64 header: %w", err)
		}
		e.Machine = e.Ehdr64.E_machine
	} else {
		e.Ehdr32 = &Elf32_Ehdr{}
		if err := binary.Read(r, order, e.Ehdr32); err != nil {
			return fmt.Errorf("failed to read ELF32 header: %w", err)
		}
		e.Machine = e.Ehdr32.E_machine
	}

	return nil
}

// parseProgramHeaders parses all program headers
func (e *ELFFile) parseProgramHeaders() error {
	order := e.ByteOrder()

	if e.Is64Bit {
		phoff := e.Ehdr64.E_phoff
		phnum := e.Ehdr64.E_phnum
		phentsize := e.Ehdr64.E_phentsize

		if phnum == 0 {
			return nil
		}

		e.Phdrs64 = make([]Elf64_Phdr, phnum)
		for i := uint16(0); i < phnum; i++ {
			offset := phoff + uint64(i)*uint64(phentsize)
			if offset+uint64(phentsize) > uint64(len(e.Data)) {
				return fmt.Errorf("program header %d out of bounds", i)
			}
			r := bytes.NewReader(e.Data[offset:])
			if err := binary.Read(r, order, &e.Phdrs64[i]); err != nil {
				return fmt.Errorf("failed to read program header %d: %w", i, err)
			}
		}
	} else {
		phoff := e.Ehdr32.E_phoff
		phnum := e.Ehdr32.E_phnum
		phentsize := e.Ehdr32.E_phentsize

		if phnum == 0 {
			return nil
		}

		e.Phdrs32 = make([]Elf32_Phdr, phnum)
		for i := uint16(0); i < phnum; i++ {
			offset := phoff + uint32(i)*uint32(phentsize)
			if offset+uint32(phentsize) > uint32(len(e.Data)) {
				return fmt.Errorf("program header %d out of bounds", i)
			}
			r := bytes.NewReader(e.Data[offset:])
			if err := binary.Read(r, order, &e.Phdrs32[i]); err != nil {
				return fmt.Errorf("failed to read program header %d: %w", i, err)
			}
		}
	}

	return nil
}

// parseSectionHeaders parses all section headers
func (e *ELFFile) parseSectionHeaders() error {
	order := e.ByteOrder()

	if e.Is64Bit {
		shoff := e.Ehdr64.E_shoff
		shnum := e.Ehdr64.E_shnum
		shentsize := e.Ehdr64.E_shentsize

		if shnum == 0 || shoff == 0 {
			return nil
		}

		e.Shdrs64 = make([]Elf64_Shdr, shnum)
		for i := uint16(0); i < shnum; i++ {
			offset := shoff + uint64(i)*uint64(shentsize)
			if offset+uint64(shentsize) > uint64(len(e.Data)) {
				return fmt.Errorf("section header %d out of bounds", i)
			}
			r := bytes.NewReader(e.Data[offset:])
			if err := binary.Read(r, order, &e.Shdrs64[i]); err != nil {
				return fmt.Errorf("failed to read section header %d: %w", i, err)
			}
		}
	} else {
		shoff := e.Ehdr32.E_shoff
		shnum := e.Ehdr32.E_shnum
		shentsize := e.Ehdr32.E_shentsize

		if shnum == 0 || shoff == 0 {
			return nil
		}

		e.Shdrs32 = make([]Elf32_Shdr, shnum)
		for i := uint16(0); i < shnum; i++ {
			offset := shoff + uint32(i)*uint32(shentsize)
			if offset+uint32(shentsize) > uint32(len(e.Data)) {
				return fmt.Errorf("section header %d out of bounds", i)
			}
			r := bytes.NewReader(e.Data[offset:])
			if err := binary.Read(r, order, &e.Shdrs32[i]); err != nil {
				return fmt.Errorf("failed to read section header %d: %w", i, err)
			}
		}
	}

	return nil
}

// calculateLoadInfo calculates load bias and min/max load addresses
func (e *ELFFile) calculateLoadInfo() {
	e.MinLoad = ^uint64(0)
	e.MaxLoad = 0
	e.LoadSegments = nil

	if e.Is64Bit {
		for _, phdr := range e.Phdrs64 {
			if phdr.P_type == PT_LOAD {
				seg := LoadSegment{
					Offset: phdr.P_offset,
					VAddr:  phdr.P_vaddr,
					PAddr:  phdr.P_paddr,
					FileSz: phdr.P_filesz,
					MemSz:  phdr.P_memsz,
					Flags:  phdr.P_flags,
					Align:  phdr.P_align,
				}
				e.LoadSegments = append(e.LoadSegments, seg)

				if phdr.P_vaddr < e.MinLoad {
					e.MinLoad = phdr.P_vaddr
				}
				end := phdr.P_vaddr + phdr.P_memsz
				if end > e.MaxLoad {
					e.MaxLoad = end
				}
			}
		}
	} else {
		for _, phdr := range e.Phdrs32 {
			if phdr.P_type == PT_LOAD {
				seg := LoadSegment{
					Offset: uint64(phdr.P_offset),
					VAddr:  uint64(phdr.P_vaddr),
					PAddr:  uint64(phdr.P_paddr),
					FileSz: uint64(phdr.P_filesz),
					MemSz:  uint64(phdr.P_memsz),
					Flags:  phdr.P_flags,
					Align:  uint64(phdr.P_align),
				}
				e.LoadSegments = append(e.LoadSegments, seg)

				if uint64(phdr.P_vaddr) < e.MinLoad {
					e.MinLoad = uint64(phdr.P_vaddr)
				}
				end := uint64(phdr.P_vaddr) + uint64(phdr.P_memsz)
				if end > e.MaxLoad {
					e.MaxLoad = end
				}
			}
		}
	}

	// Load bias is typically the first load segment's vaddr
	if len(e.LoadSegments) > 0 {
		e.LoadBias = e.LoadSegments[0].VAddr
	}
}

// parseDynamicSection parses the dynamic section
func (e *ELFFile) parseDynamicSection() error {
	// Find PT_DYNAMIC
	var dynOffset, dynSize uint64

	if e.Is64Bit {
		for _, phdr := range e.Phdrs64 {
			if phdr.P_type == PT_DYNAMIC {
				dynOffset = phdr.P_offset
				dynSize = phdr.P_filesz
				break
			}
		}
	} else {
		for _, phdr := range e.Phdrs32 {
			if phdr.P_type == PT_DYNAMIC {
				dynOffset = uint64(phdr.P_offset)
				dynSize = uint64(phdr.P_filesz)
				break
			}
		}
	}

	if dynOffset == 0 || dynSize == 0 {
		return ErrNoDynamicSection
	}

	// Parse dynamic entries
	order := e.ByteOrder()
	e.DynInfo = &DynamicInfo{}

	if e.Is64Bit {
		entSize := uint64(16) // sizeof(Elf64_Dyn)
		count := dynSize / entSize
		e.Dyns64 = make([]Elf64_Dyn, 0, count)

		for i := uint64(0); i < count; i++ {
			offset := dynOffset + i*entSize
			if offset+entSize > uint64(len(e.Data)) {
				break
			}
			r := bytes.NewReader(e.Data[offset:])
			var dyn Elf64_Dyn
			if err := binary.Read(r, order, &dyn); err != nil {
				break
			}
			e.Dyns64 = append(e.Dyns64, dyn)
			if dyn.D_tag == DT_NULL {
				break
			}
			e.processDynEntry64(dyn)
		}
	} else {
		entSize := uint64(8) // sizeof(Elf32_Dyn)
		count := dynSize / entSize
		e.Dyns32 = make([]Elf32_Dyn, 0, count)

		for i := uint64(0); i < count; i++ {
			offset := dynOffset + i*entSize
			if offset+entSize > uint64(len(e.Data)) {
				break
			}
			r := bytes.NewReader(e.Data[offset:])
			var dyn Elf32_Dyn
			if err := binary.Read(r, order, &dyn); err != nil {
				break
			}
			e.Dyns32 = append(e.Dyns32, dyn)
			if dyn.D_tag == DT_NULL {
				break
			}
			e.processDynEntry32(dyn)
		}
	}

	return nil
}

// processDynEntry64 processes a 64-bit dynamic entry
func (e *ELFFile) processDynEntry64(dyn Elf64_Dyn) {
	d := e.DynInfo
	switch dyn.D_tag {
	case DT_STRTAB:
		d.StrTab = dyn.D_val
	case DT_STRSZ:
		d.StrTabSize = dyn.D_val
	case DT_SYMTAB:
		d.SymTab = dyn.D_val
	case DT_SYMENT:
		d.SymEnt = dyn.D_val
	case DT_HASH:
		d.Hash = dyn.D_val
	case DT_GNU_HASH:
		d.GnuHash = dyn.D_val
	case DT_REL:
		d.Rel = dyn.D_val
	case DT_RELSZ:
		d.RelSize = dyn.D_val
	case DT_RELENT:
		d.RelEnt = dyn.D_val
	case DT_RELA:
		d.Rela = dyn.D_val
	case DT_RELASZ:
		d.RelaSize = dyn.D_val
	case DT_RELAENT:
		d.RelaEnt = dyn.D_val
	case DT_JMPREL:
		d.JmpRel = dyn.D_val
	case DT_PLTRELSZ:
		d.PltRelSize = dyn.D_val
	case DT_PLTREL:
		d.PltRelType = dyn.D_val
	case DT_PLTGOT:
		d.PltGot = dyn.D_val
	case DT_INIT:
		d.Init = dyn.D_val
	case DT_FINI:
		d.Fini = dyn.D_val
	case DT_INIT_ARRAY:
		d.InitArray = dyn.D_val
	case DT_INIT_ARRAYSZ:
		d.InitArraySize = dyn.D_val
	case DT_FINI_ARRAY:
		d.FiniArray = dyn.D_val
	case DT_FINI_ARRAYSZ:
		d.FiniArraySize = dyn.D_val
	case DT_PREINIT_ARRAY:
		d.PreinitArray = dyn.D_val
	case DT_PREINIT_ARRAYSZ:
		d.PreinitArraySize = dyn.D_val
	case DT_FLAGS:
		d.Flags = dyn.D_val
		if d.Flags&DF_TEXTREL != 0 {
			d.HasTextRel = true
		}
		if d.Flags&DF_SYMBOLIC != 0 {
			d.HasSymbolic = true
		}
	case DT_FLAGS_1:
		d.Flags1 = dyn.D_val
		// DF_1_NOW = 0x1
		if d.Flags1&0x1 != 0 {
			d.BindNow = true
		}
	case DT_BIND_NOW:
		d.BindNow = true
	case DT_TEXTREL:
		d.HasTextRel = true
	case DT_SYMBOLIC:
		d.HasSymbolic = true
	case DT_RPATH:
		d.RPath = dyn.D_val
	case DT_RUNPATH:
		d.RunPath = dyn.D_val
	case DT_SONAME:
		d.SoName = dyn.D_val
	case DT_NEEDED:
		d.Needed = append(d.Needed, dyn.D_val)
	case DT_VERSYM:
		d.VerSym = dyn.D_val
	case DT_VERNEED:
		d.VerNeed = dyn.D_val
	case DT_VERNEEDNUM:
		d.VerNeedNum = dyn.D_val
	case DT_VERDEF:
		d.VerDef = dyn.D_val
	case DT_VERDEFNUM:
		d.VerDefNum = dyn.D_val
	case DT_MIPS_SYMTABNO:
		d.MipsSymTabNo = dyn.D_val
	case DT_MIPS_LOCAL_GOTNO:
		d.MipsLocalGotNo = dyn.D_val
	case DT_MIPS_GOTSYM:
		d.MipsGotsym = dyn.D_val
	}
}

// processDynEntry32 processes a 32-bit dynamic entry
func (e *ELFFile) processDynEntry32(dyn Elf32_Dyn) {
	d := e.DynInfo
	switch dyn.D_tag {
	case DT_STRTAB:
		d.StrTab = uint64(dyn.D_val)
	case DT_STRSZ:
		d.StrTabSize = uint64(dyn.D_val)
	case DT_SYMTAB:
		d.SymTab = uint64(dyn.D_val)
	case DT_SYMENT:
		d.SymEnt = uint64(dyn.D_val)
	case DT_HASH:
		d.Hash = uint64(dyn.D_val)
	case DT_GNU_HASH:
		d.GnuHash = uint64(dyn.D_val)
	case DT_REL:
		d.Rel = uint64(dyn.D_val)
	case DT_RELSZ:
		d.RelSize = uint64(dyn.D_val)
	case DT_RELENT:
		d.RelEnt = uint64(dyn.D_val)
	case DT_RELA:
		d.Rela = uint64(dyn.D_val)
	case DT_RELASZ:
		d.RelaSize = uint64(dyn.D_val)
	case DT_RELAENT:
		d.RelaEnt = uint64(dyn.D_val)
	case DT_JMPREL:
		d.JmpRel = uint64(dyn.D_val)
	case DT_PLTRELSZ:
		d.PltRelSize = uint64(dyn.D_val)
	case DT_PLTREL:
		d.PltRelType = uint64(dyn.D_val)
	case DT_PLTGOT:
		d.PltGot = uint64(dyn.D_val)
	case DT_INIT:
		d.Init = uint64(dyn.D_val)
	case DT_FINI:
		d.Fini = uint64(dyn.D_val)
	case DT_INIT_ARRAY:
		d.InitArray = uint64(dyn.D_val)
	case DT_INIT_ARRAYSZ:
		d.InitArraySize = uint64(dyn.D_val)
	case DT_FINI_ARRAY:
		d.FiniArray = uint64(dyn.D_val)
	case DT_FINI_ARRAYSZ:
		d.FiniArraySize = uint64(dyn.D_val)
	case DT_PREINIT_ARRAY:
		d.PreinitArray = uint64(dyn.D_val)
	case DT_PREINIT_ARRAYSZ:
		d.PreinitArraySize = uint64(dyn.D_val)
	case DT_FLAGS:
		d.Flags = uint64(dyn.D_val)
		if d.Flags&DF_TEXTREL != 0 {
			d.HasTextRel = true
		}
		if d.Flags&DF_SYMBOLIC != 0 {
			d.HasSymbolic = true
		}
	case DT_FLAGS_1:
		d.Flags1 = uint64(dyn.D_val)
		// DF_1_NOW = 0x1
		if d.Flags1&0x1 != 0 {
			d.BindNow = true
		}
	case DT_BIND_NOW:
		d.BindNow = true
	case DT_TEXTREL:
		d.HasTextRel = true
	case DT_SYMBOLIC:
		d.HasSymbolic = true
	case DT_RPATH:
		d.RPath = uint64(dyn.D_val)
	case DT_RUNPATH:
		d.RunPath = uint64(dyn.D_val)
	case DT_SONAME:
		d.SoName = uint64(dyn.D_val)
	case DT_NEEDED:
		d.Needed = append(d.Needed, uint64(dyn.D_val))
	case DT_VERSYM:
		d.VerSym = uint64(dyn.D_val)
	case DT_VERNEED:
		d.VerNeed = uint64(dyn.D_val)
	case DT_VERNEEDNUM:
		d.VerNeedNum = uint64(dyn.D_val)
	case DT_VERDEF:
		d.VerDef = uint64(dyn.D_val)
	case DT_VERDEFNUM:
		d.VerDefNum = uint64(dyn.D_val)
	case DT_MIPS_SYMTABNO:
		d.MipsSymTabNo = uint64(dyn.D_val)
	case DT_MIPS_LOCAL_GOTNO:
		d.MipsLocalGotNo = uint64(dyn.D_val)
	case DT_MIPS_GOTSYM:
		d.MipsGotsym = uint64(dyn.D_val)
	}
}

// ParseHashTable parses the hash table to get nbucket and nchain
func (e *ELFFile) ParseHashTable() error {
	if e.DynInfo == nil || e.DynInfo.Hash == 0 {
		return nil
	}

	offset := e.VAddrToOffset(e.DynInfo.Hash)
	if offset+8 > uint64(len(e.Data)) {
		return fmt.Errorf("hash table out of bounds")
	}

	order := e.ByteOrder()
	e.DynInfo.NBucket = order.Uint32(e.Data[offset:])
	e.DynInfo.NChain = order.Uint32(e.Data[offset+4:])

	return nil
}

// ParseGnuHashTable parses the GNU hash table and calculates symbol count
// GNU hash structure:
//   - nbuckets (4 bytes)
//   - symoffset (4 bytes) - first symbol in hash
//   - bloom_size (4 bytes)
//   - bloom_shift (4 bytes)
//   - bloom[bloom_size] (8 or 4 bytes each)
//   - buckets[nbuckets] (4 bytes each)
//   - chains[] (4 bytes each, ends when high bit set)
func (e *ELFFile) ParseGnuHashTable() error {
	if e.DynInfo == nil || e.DynInfo.GnuHash == 0 {
		return nil
	}

	offset := e.VAddrToOffset(e.DynInfo.GnuHash)
	if offset+16 > uint64(len(e.Data)) {
		return fmt.Errorf("gnu hash table out of bounds")
	}

	order := e.ByteOrder()
	nbuckets := order.Uint32(e.Data[offset:])
	symoffset := order.Uint32(e.Data[offset+4:])
	bloomSize := order.Uint32(e.Data[offset+8:])
	// bloomShift := order.Uint32(e.Data[offset+12:])

	// Calculate bloom filter size
	bloomEntrySize := uint64(8) // 64-bit
	if !e.Is64Bit {
		bloomEntrySize = 4 // 32-bit
	}

	// Skip header (16 bytes) + bloom filter
	bucketsOffset := offset + 16 + uint64(bloomSize)*bloomEntrySize
	if bucketsOffset+uint64(nbuckets)*4 > uint64(len(e.Data)) {
		return fmt.Errorf("gnu hash buckets out of bounds")
	}

	// Find the max bucket value to determine chain length
	maxBucket := uint32(0)
	for i := uint32(0); i < nbuckets; i++ {
		bucket := order.Uint32(e.Data[bucketsOffset+uint64(i)*4:])
		if bucket > maxBucket {
			maxBucket = bucket
		}
	}

	// If all buckets are 0, use symoffset as the count
	if maxBucket == 0 {
		e.DynInfo.GnuHashSymCount = uint64(symoffset)
		return nil
	}

	// Chains start after buckets
	chainsOffset := bucketsOffset + uint64(nbuckets)*4

	// Walk the chains starting from maxBucket to find the last symbol
	chainIdx := maxBucket - symoffset
	symCount := uint64(maxBucket)

	for {
		chainOffset := chainsOffset + uint64(chainIdx)*4
		if chainOffset+4 > uint64(len(e.Data)) {
			break
		}

		chain := order.Uint32(e.Data[chainOffset:])
		symCount++
		chainIdx++

		// High bit set means end of chain
		if chain&1 != 0 {
			break
		}
	}

	e.DynInfo.GnuHashSymCount = symCount
	e.DynInfo.GnuHashNBuckets = nbuckets
	e.DynInfo.GnuHashSymOffset = symoffset
	e.DynInfo.GnuHashBloomSize = bloomSize

	return nil
}

// CalculateGnuHashSize calculates the size of GNU hash section
func (e *ELFFile) CalculateGnuHashSize() uint64 {
	if e.DynInfo == nil || e.DynInfo.GnuHash == 0 {
		return 0
	}

	// Parse GNU hash if not already done
	if e.DynInfo.GnuHashNBuckets == 0 {
		if err := e.ParseGnuHashTable(); err != nil {
			return 0
		}
	}

	bloomEntrySize := uint64(8)
	if !e.Is64Bit {
		bloomEntrySize = 4
	}

	// Size = header + bloom + buckets + chains
	// header = 16 bytes
	// bloom = bloom_size * (8 or 4)
	// buckets = nbuckets * 4
	// chains = (symcount - symoffset) * 4
	headerSize := uint64(16)
	bloomSize := uint64(e.DynInfo.GnuHashBloomSize) * bloomEntrySize
	bucketsSize := uint64(e.DynInfo.GnuHashNBuckets) * 4
	chainsSize := uint64(0)
	if e.DynInfo.GnuHashSymCount > uint64(e.DynInfo.GnuHashSymOffset) {
		chainsSize = (e.DynInfo.GnuHashSymCount - uint64(e.DynInfo.GnuHashSymOffset)) * 4
	}

	return headerSize + bloomSize + bucketsSize + chainsSize
}

// GetArmExidx returns ARM exception index info from PT_ARM_EXIDX
func (e *ELFFile) GetArmExidx() (addr, size uint64, found bool) {
	if e.Is64Bit {
		for _, phdr := range e.Phdrs64 {
			if phdr.P_type == PT_ARM_EXIDX {
				return phdr.P_vaddr, phdr.P_memsz, true
			}
		}
	} else {
		for _, phdr := range e.Phdrs32 {
			if phdr.P_type == PT_ARM_EXIDX {
				return uint64(phdr.P_vaddr), uint64(phdr.P_memsz), true
			}
		}
	}
	return 0, 0, false
}

// GetGnuRelro returns GNU RELRO segment info
func (e *ELFFile) GetGnuRelro() (addr, size uint64, found bool) {
	if e.Is64Bit {
		for _, phdr := range e.Phdrs64 {
			if phdr.P_type == PT_GNU_RELRO {
				return phdr.P_vaddr, phdr.P_memsz, true
			}
		}
	} else {
		for _, phdr := range e.Phdrs32 {
			if phdr.P_type == PT_GNU_RELRO {
				return uint64(phdr.P_vaddr), uint64(phdr.P_memsz), true
			}
		}
	}
	return 0, 0, false
}

// GetArmExtab tries to find .ARM.extab section by scanning .ARM.exidx entries
// .ARM.extab is referenced by .ARM.exidx entries that point to exception handling data
func (e *ELFFile) GetArmExtab() (addr, size uint64, found bool) {
	exidxAddr, exidxSize, hasExidx := e.GetArmExidx()
	if !hasExidx || e.Machine != EM_ARM {
		return 0, 0, false
	}

	// Each .ARM.exidx entry is 8 bytes: offset (prel31) + handler (prel31 or inline)
	// If handler's bit 31 is 0, it's a prel31 offset to .ARM.extab
	offset := e.VAddrToOffset(exidxAddr)
	numEntries := exidxSize / 8
	order := e.ByteOrder()

	var minExtab, maxExtab uint64

	for i := uint64(0); i < numEntries; i++ {
		entryOff := offset + i*8
		if entryOff+8 > uint64(len(e.Data)) {
			break
		}

		// Second word: exception handling data
		handler := order.Uint32(e.Data[entryOff+4:])

		// If bit 31 is set, it's inline data (EXIDX_CANTUNWIND or inline unwinding)
		if handler&0x80000000 != 0 {
			continue
		}

		// If handler is 0, no data
		if handler == 0 {
			continue
		}

		// handler is prel31 offset from current entry to .ARM.extab
		// Sign extend the 31-bit value
		var signedOffset int32
		if handler&0x40000000 != 0 {
			signedOffset = int32(handler | 0x80000000)
		} else {
			signedOffset = int32(handler)
		}

		// Calculate absolute address
		entryAddr := exidxAddr + i*8 + 4 // Address of handler field
		extabAddr := uint64(int64(entryAddr) + int64(signedOffset))

		if extabAddr > 0 && extabAddr < exidxAddr { // extab is before exidx
			if minExtab == 0 || extabAddr < minExtab {
				minExtab = extabAddr
			}
			if extabAddr > maxExtab {
				maxExtab = extabAddr
			}
		}
	}

	if minExtab != 0 && maxExtab != 0 {
		// Estimate size: from first reference to start of .ARM.exidx
		// Add some margin for the last entry
		size = exidxAddr - minExtab
		return minExtab, size, true
	}

	return 0, 0, false
}

// GetSectionTypeName returns the name for a section type
func GetSectionTypeName(shType uint32) string {
	switch shType {
	case SHT_NULL:
		return "NULL"
	case SHT_PROGBITS:
		return "PROGBITS"
	case SHT_SYMTAB:
		return "SYMTAB"
	case SHT_STRTAB:
		return "STRTAB"
	case SHT_RELA:
		return "RELA"
	case SHT_HASH:
		return "HASH"
	case SHT_DYNAMIC:
		return "DYNAMIC"
	case SHT_NOTE:
		return "NOTE"
	case SHT_NOBITS:
		return "NOBITS"
	case SHT_REL:
		return "REL"
	case SHT_DYNSYM:
		return "DYNSYM"
	case SHT_INIT_ARRAY:
		return "INIT_ARRAY"
	case SHT_FINI_ARRAY:
		return "FINI_ARRAY"
	case SHT_PREINIT_ARRAY:
		return "PREINIT_ARRAY"
	case SHT_GNU_HASH:
		return "GNU_HASH"
	case SHT_GNU_VERDEF:
		return "VERDEF"
	case SHT_GNU_VERNEED:
		return "VERNEED"
	case SHT_GNU_VERSYM:
		return "VERSYM"
	case SHT_ARM_EXIDX:
		return "ARM_EXIDX"
	case SHT_ARM_ATTRIBUTES:
		return "ARM_ATTR"
	default:
		if shType >= SHT_LOPROC && shType <= SHT_HIPROC {
			return fmt.Sprintf("PROC_%x", shType)
		}
		return fmt.Sprintf("0x%x", shType)
	}
}

// GetProgramTypeName returns the name for a program header type
func GetProgramTypeName(pType uint32) string {
	switch pType {
	case PT_NULL:
		return "NULL"
	case PT_LOAD:
		return "LOAD"
	case PT_DYNAMIC:
		return "DYNAMIC"
	case PT_INTERP:
		return "INTERP"
	case PT_NOTE:
		return "NOTE"
	case PT_SHLIB:
		return "SHLIB"
	case PT_PHDR:
		return "PHDR"
	case PT_TLS:
		return "TLS"
	case PT_GNU_EH_FRAME:
		return "GNU_EH_FRAME"
	case PT_GNU_STACK:
		return "GNU_STACK"
	case PT_GNU_RELRO:
		return "GNU_RELRO"
	case PT_ARM_EXIDX:
		return "ARM_EXIDX"
	default:
		if pType >= PT_LOPROC && pType <= PT_HIPROC {
			return fmt.Sprintf("PROC_%x", pType)
		}
		return fmt.Sprintf("0x%x", pType)
	}
}

// GetMachineName returns the name for a machine type
func GetMachineName(machine uint16) string {
	switch machine {
	case EM_NONE:
		return "None"
	case EM_386:
		return "Intel 80386"
	case EM_ARM:
		return "ARM"
	case EM_X86_64:
		return "AMD x86-64"
	case EM_AARCH64:
		return "ARM AARCH64"
	case EM_MIPS:
		return "MIPS"
	default:
		return fmt.Sprintf("Unknown (0x%x)", machine)
	}
}

// VAddrToOffset converts a virtual address to file offset
func (e *ELFFile) VAddrToOffset(vaddr uint64) uint64 {
	for _, seg := range e.LoadSegments {
		if vaddr >= seg.VAddr && vaddr < seg.VAddr+seg.MemSz {
			return vaddr - seg.VAddr + seg.Offset
		}
	}
	// If not in any segment, assume offset == vaddr (memory dump case)
	return vaddr
}

// GetString reads a null-terminated string from strtab
func (e *ELFFile) GetString(offset uint64) string {
	if e.DynInfo == nil || e.DynInfo.StrTab == 0 {
		return ""
	}

	strTabOffset := e.VAddrToOffset(e.DynInfo.StrTab)
	start := strTabOffset + offset
	if start >= uint64(len(e.Data)) {
		return ""
	}

	end := start
	for end < uint64(len(e.Data)) && e.Data[end] != 0 {
		end++
	}

	return string(e.Data[start:end])
}

// HasSectionHeaders returns true if the ELF has section headers
func (e *ELFFile) HasSectionHeaders() bool {
	if e.Is64Bit {
		return len(e.Shdrs64) > 0
	}
	return len(e.Shdrs32) > 0
}

// GetPhdrCount returns the number of program headers
func (e *ELFFile) GetPhdrCount() int {
	if e.Is64Bit {
		return len(e.Phdrs64)
	}
	return len(e.Phdrs32)
}

// GetShdrCount returns the number of section headers
func (e *ELFFile) GetShdrCount() int {
	if e.Is64Bit {
		return len(e.Shdrs64)
	}
	return len(e.Shdrs32)
}

// WriteToFile writes the ELF data to a file
func (e *ELFFile) WriteToFile(path string) error {
	return os.WriteFile(path, e.Data, 0644)
}

// WriteTo writes the ELF data to a writer
func (e *ELFFile) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(e.Data)
	return int64(n), err
}
