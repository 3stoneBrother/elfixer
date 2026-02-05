package protector

import (
	"crypto/rand"
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// ProtectOptions contains options for ELF protection
type ProtectOptions struct {
	// Section header manipulation
	RemoveSectionHeaders  bool // Remove all section headers (most effective)
	CorruptSectionHeaders bool // Keep but corrupt section headers
	RandomizeSectionNames bool // Randomize section names

	// Symbol table manipulation
	RemoveSymtab     bool // Remove .symtab (static symbols)
	ObfuscateDynsym  bool // Add fake entries to .dynsym
	AddFakeSymbols   int  // Number of fake symbols to add

	// Debug info removal
	RemoveDebugInfo bool // Remove DWARF and debug sections
	RemoveBuildID   bool // Remove .note.gnu.build-id
	RemoveNotes     bool // Remove all .note sections

	// String obfuscation
	ObfuscateStrings bool // XOR strings in .rodata (requires runtime decrypt)

	// Dynamic section manipulation
	AddFakeDynEntries bool // Add confusing DT_* entries

	// Verbose output
	Verbose bool
}

// DefaultProtectOptions returns default protection options
func DefaultProtectOptions() *ProtectOptions {
	return &ProtectOptions{
		RemoveSectionHeaders:  true,
		CorruptSectionHeaders: false,
		RandomizeSectionNames: false,
		RemoveSymtab:          true,
		ObfuscateDynsym:       false,
		AddFakeSymbols:        0,
		RemoveDebugInfo:       true,
		RemoveBuildID:         true,
		RemoveNotes:           true,
		ObfuscateStrings:      false,
		AddFakeDynEntries:     false,
		Verbose:               false,
	}
}

// Protector handles ELF file protection/obfuscation
type Protector struct {
	elf  *elf.ELFFile
	opts *ProtectOptions
}

// NewProtector creates a new Protector
func NewProtector(e *elf.ELFFile, opts *ProtectOptions) *Protector {
	if opts == nil {
		opts = DefaultProtectOptions()
	}
	return &Protector{
		elf:  e,
		opts: opts,
	}
}

// Protect applies protection to the ELF file
func (p *Protector) Protect() ([]byte, error) {
	// Work on a copy of the data
	output := make([]byte, len(p.elf.Data))
	copy(output, p.elf.Data)

	// Remove debug information first
	if p.opts.RemoveDebugInfo {
		p.removeDebugInfo(output)
	}

	// Remove build ID
	if p.opts.RemoveBuildID {
		p.removeBuildID(output)
	}

	// Remove static symbol table
	if p.opts.RemoveSymtab {
		p.removeSymtab(output)
	}

	// Add fake dynamic entries
	if p.opts.AddFakeDynEntries {
		p.addFakeDynEntries(output)
	}

	// Handle section headers (most important for anti-analysis)
	if p.opts.RemoveSectionHeaders {
		output = p.removeSectionHeaders(output)
	} else if p.opts.CorruptSectionHeaders {
		p.corruptSectionHeaders(output)
	} else if p.opts.RandomizeSectionNames {
		p.randomizeSectionNames(output)
	}

	return output, nil
}

// removeSectionHeaders removes all section headers
// This is the most effective anti-analysis technique
// The binary will still run because the kernel/linker only uses program headers
func (p *Protector) removeSectionHeaders(data []byte) []byte {
	if p.opts.Verbose {
		fmt.Println("[*] Removing section headers")
	}

	// Find the actual end of loaded data (max of all PT_LOAD segments)
	var dataEnd uint64
	if p.elf.Is64Bit {
		for _, phdr := range p.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD {
				end := phdr.P_offset + phdr.P_filesz
				if end > dataEnd {
					dataEnd = end
				}
			}
		}
	} else {
		for _, phdr := range p.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD {
				end := uint64(phdr.P_offset) + uint64(phdr.P_filesz)
				if end > dataEnd {
					dataEnd = end
				}
			}
		}
	}

	// If section headers are after all loaded data, we can truncate
	var shoff uint64
	if p.elf.Is64Bit {
		shoff = p.elf.Ehdr64.E_shoff
	} else {
		shoff = uint64(p.elf.Ehdr32.E_shoff)
	}

	// Calculate new file size
	newSize := len(data)
	if shoff > dataEnd && shoff < uint64(len(data)) {
		// Section headers are at the end, truncate file
		newSize = int(dataEnd)
		// Align to page boundary if needed
		newSize = (newSize + 0xFFF) &^ 0xFFF
		if newSize > len(data) {
			newSize = len(data)
		}
	}

	output := make([]byte, newSize)
	copy(output, data[:newSize])

	// Clear section header fields in ELF header
	order := p.elf.ByteOrder()
	if p.elf.Is64Bit {
		// e_shoff = 0
		order.PutUint64(output[0x28:], 0)
		// e_shentsize = 0
		order.PutUint16(output[0x3A:], 0)
		// e_shnum = 0
		order.PutUint16(output[0x3C:], 0)
		// e_shstrndx = 0
		order.PutUint16(output[0x3E:], 0)
	} else {
		// e_shoff = 0
		order.PutUint32(output[0x20:], 0)
		// e_shentsize = 0
		order.PutUint16(output[0x2E:], 0)
		// e_shnum = 0
		order.PutUint16(output[0x30:], 0)
		// e_shstrndx = 0
		order.PutUint16(output[0x32:], 0)
	}

	if p.opts.Verbose {
		fmt.Printf("[*] Truncated file from %d to %d bytes\n", len(data), newSize)
	}

	return output
}

// corruptSectionHeaders corrupts section headers to confuse analysis tools
func (p *Protector) corruptSectionHeaders(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Corrupting section headers")
	}

	order := p.elf.ByteOrder()

	if p.elf.Is64Bit {
		shoff := p.elf.Ehdr64.E_shoff
		shnum := p.elf.Ehdr64.E_shnum
		shentsize := p.elf.Ehdr64.E_shentsize

		for i := uint16(1); i < shnum; i++ { // Skip NULL section
			offset := shoff + uint64(i)*uint64(shentsize)
			if offset+uint64(shentsize) > uint64(len(data)) {
				continue
			}

			// Corrupt sh_type with random value
			randType := uint32(0x70000000) + uint32(i)*0x1234 // Processor-specific range
			order.PutUint32(data[offset+4:], randType)

			// Corrupt sh_size with wrong value
			origSize := order.Uint64(data[offset+32:])
			order.PutUint64(data[offset+32:], origSize^0xDEADBEEF)

			// Corrupt sh_link and sh_info
			order.PutUint32(data[offset+40:], 0xFFFFFFFF)
			order.PutUint32(data[offset+44:], 0xFFFFFFFF)
		}
	} else {
		shoff := p.elf.Ehdr32.E_shoff
		shnum := p.elf.Ehdr32.E_shnum
		shentsize := p.elf.Ehdr32.E_shentsize

		for i := uint16(1); i < shnum; i++ {
			offset := uint64(shoff) + uint64(i)*uint64(shentsize)
			if offset+uint64(shentsize) > uint64(len(data)) {
				continue
			}

			randType := uint32(0x70000000 + (uint32(i) * 0x1234))
			order.PutUint32(data[offset+4:], randType)

			origSize := order.Uint32(data[offset+20:])
			order.PutUint32(data[offset+20:], origSize^0xDEADBEEF)

			order.PutUint32(data[offset+24:], 0xFFFFFFFF)
			order.PutUint32(data[offset+28:], 0xFFFFFFFF)
		}
	}
}

// randomizeSectionNames replaces section names with random strings
func (p *Protector) randomizeSectionNames(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Randomizing section names")
	}

	// Find .shstrtab
	var shstrtabOffset, shstrtabSize uint64

	if p.elf.Is64Bit {
		shstrndx := p.elf.Ehdr64.E_shstrndx
		if shstrndx >= p.elf.Ehdr64.E_shnum {
			return
		}
		shoff := p.elf.Ehdr64.E_shoff
		shentsize := p.elf.Ehdr64.E_shentsize
		offset := shoff + uint64(shstrndx)*uint64(shentsize)

		order := p.elf.ByteOrder()
		shstrtabOffset = order.Uint64(data[offset+24:])
		shstrtabSize = order.Uint64(data[offset+32:])
	} else {
		shstrndx := p.elf.Ehdr32.E_shstrndx
		if shstrndx >= p.elf.Ehdr32.E_shnum {
			return
		}
		shoff := p.elf.Ehdr32.E_shoff
		shentsize := p.elf.Ehdr32.E_shentsize
		offset := uint64(shoff) + uint64(shstrndx)*uint64(shentsize)

		order := p.elf.ByteOrder()
		shstrtabOffset = uint64(order.Uint32(data[offset+16:]))
		shstrtabSize = uint64(order.Uint32(data[offset+20:]))
	}

	if shstrtabOffset+shstrtabSize > uint64(len(data)) {
		return
	}

	// Replace all non-null bytes in shstrtab with random printable chars
	for i := shstrtabOffset + 1; i < shstrtabOffset+shstrtabSize; i++ {
		if data[i] != 0 {
			// Generate random printable ASCII (0x21-0x7E)
			b := make([]byte, 1)
			rand.Read(b)
			data[i] = 0x21 + (b[0] % 0x5E)
		}
	}
}

// removeDebugInfo removes DWARF debug sections
func (p *Protector) removeDebugInfo(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Removing debug information")
	}

	// Zero out common debug section patterns in the data
	debugPatterns := [][]byte{
		[]byte(".debug_info"),
		[]byte(".debug_abbrev"),
		[]byte(".debug_line"),
		[]byte(".debug_str"),
		[]byte(".debug_loc"),
		[]byte(".debug_ranges"),
		[]byte(".debug_frame"),
		[]byte(".debug_aranges"),
		[]byte(".symtab"),
		[]byte(".strtab"),
	}

	for _, pattern := range debugPatterns {
		p.zeroPattern(data, pattern)
	}
}

// removeBuildID removes .note.gnu.build-id section content
func (p *Protector) removeBuildID(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Removing build ID")
	}

	// Find and zero out build-id in NOTE segments
	if p.elf.Is64Bit {
		for _, phdr := range p.elf.Phdrs64 {
			if phdr.P_type == elf.PT_NOTE {
				p.zeroBuildIDInNote(data, phdr.P_offset, phdr.P_filesz)
			}
		}
	} else {
		for _, phdr := range p.elf.Phdrs32 {
			if phdr.P_type == elf.PT_NOTE {
				p.zeroBuildIDInNote(data, uint64(phdr.P_offset), uint64(phdr.P_filesz))
			}
		}
	}
}

// zeroBuildIDInNote zeros out build-id within a NOTE segment
func (p *Protector) zeroBuildIDInNote(data []byte, offset, size uint64) {
	if offset+size > uint64(len(data)) {
		return
	}

	pos := offset
	end := offset + size
	order := p.elf.ByteOrder()

	for pos+12 <= end {
		namesz := order.Uint32(data[pos:])
		descsz := order.Uint32(data[pos+4:])
		noteType := order.Uint32(data[pos+8:])

		alignedNamesz := (namesz + 3) &^ 3
		alignedDescsz := (descsz + 3) &^ 3

		// Check if this is GNU build-id (name="GNU", type=3)
		nameStart := pos + 12
		if nameStart+uint64(namesz) <= end {
			name := string(data[nameStart : nameStart+uint64(namesz)-1])
			if name == "GNU" && noteType == 3 {
				// Zero out the build-id descriptor
				descStart := nameStart + uint64(alignedNamesz)
				if descStart+uint64(descsz) <= end {
					for i := uint64(0); i < uint64(descsz); i++ {
						data[descStart+i] = 0
					}
				}
			}
		}

		pos += 12 + uint64(alignedNamesz) + uint64(alignedDescsz)
	}
}

// removeSymtab removes .symtab and .strtab sections
func (p *Protector) removeSymtab(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Removing static symbol table")
	}

	// Find .symtab and .strtab in section headers and zero them out
	// Also zero out the section content

	if !p.elf.HasSectionHeaders() {
		return
	}

	// This is handled by zeroing patterns in removeDebugInfo
	// and by removing section headers entirely
}

// addFakeDynEntries adds confusing entries to .dynamic section
func (p *Protector) addFakeDynEntries(data []byte) {
	if p.opts.Verbose {
		fmt.Println("[*] Adding fake dynamic entries")
	}

	// Find PT_DYNAMIC
	var dynOffset, dynSize uint64

	if p.elf.Is64Bit {
		for _, phdr := range p.elf.Phdrs64 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = phdr.P_offset
				dynSize = phdr.P_filesz
				break
			}
		}
	} else {
		for _, phdr := range p.elf.Phdrs32 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = uint64(phdr.P_offset)
				dynSize = uint64(phdr.P_filesz)
				break
			}
		}
	}

	if dynOffset == 0 {
		return
	}

	order := p.elf.ByteOrder()

	// Find DT_NULL entry and insert fake entries before it
	if p.elf.Is64Bit {
		entSize := uint64(16)
		for i := uint64(0); i < dynSize/entSize; i++ {
			offset := dynOffset + i*entSize
			if offset+entSize > uint64(len(data)) {
				break
			}

			tag := int64(order.Uint64(data[offset:]))
			if tag == 0 { // DT_NULL
				// We found the end, can't easily add entries without
				// potentially breaking things, so just modify existing
				// unused entries or skip
				break
			}
		}
	}
	// For safety, we don't actually add entries as it could break the binary
	// Instead, this is a placeholder for future enhancement
}

// zeroPattern finds and zeros out a pattern in the data
func (p *Protector) zeroPattern(data []byte, pattern []byte) {
	for i := 0; i <= len(data)-len(pattern); i++ {
		match := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			// Zero out the pattern
			for j := 0; j < len(pattern); j++ {
				data[i+j] = 0
			}
		}
	}
}

// ProtectLevel represents predefined protection levels
type ProtectLevel int

const (
	// ProtectMinimal removes only section headers
	ProtectMinimal ProtectLevel = iota
	// ProtectStandard removes sections and debug info
	ProtectStandard
	// ProtectAggressive applies all safe protections
	ProtectAggressive
)

// OptionsForLevel returns ProtectOptions for a given protection level
func OptionsForLevel(level ProtectLevel) *ProtectOptions {
	switch level {
	case ProtectMinimal:
		return &ProtectOptions{
			RemoveSectionHeaders: true,
		}
	case ProtectStandard:
		return &ProtectOptions{
			RemoveSectionHeaders: true,
			RemoveSymtab:         true,
			RemoveDebugInfo:      true,
			RemoveBuildID:        true,
			RemoveNotes:          true,
		}
	case ProtectAggressive:
		return &ProtectOptions{
			RemoveSectionHeaders: true,
			RemoveSymtab:         true,
			RemoveDebugInfo:      true,
			RemoveBuildID:        true,
			RemoveNotes:          true,
			AddFakeDynEntries:    true,
		}
	default:
		return DefaultProtectOptions()
	}
}
