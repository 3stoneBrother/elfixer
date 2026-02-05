package analyzer

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// DebugInfo contains debug information analysis results
type DebugInfo struct {
	// .note.gnu.build-id
	HasBuildID  bool   `json:"has_build_id"`
	BuildID     string `json:"build_id,omitempty"`
	BuildIDType string `json:"build_id_type,omitempty"` // sha1, md5, etc.

	// DT_DEBUG
	HasDTDebug  bool   `json:"has_dt_debug"`
	DTDebugAddr uint64 `json:"dt_debug_addr,omitempty"`

	// DWARF detection
	HasDWARF       bool     `json:"has_dwarf"`
	DWARFVersion   int      `json:"dwarf_version,omitempty"`
	DWARFSections  []string `json:"dwarf_sections,omitempty"`

	// Other debug info
	HasSymtab      bool   `json:"has_symtab"`
	HasDebugInfo   bool   `json:"has_debug_info"`
	Stripped       bool   `json:"stripped"`

	// GNU debuglink
	HasDebugLink   bool   `json:"has_debug_link"`
	DebugLinkFile  string `json:"debug_link_file,omitempty"`
	DebugLinkCRC   uint32 `json:"debug_link_crc,omitempty"`

	// GNU hash
	HasGnuHash     bool   `json:"has_gnu_hash"`
}

// DWARF section names
var dwarfSections = []string{
	".debug_info",
	".debug_abbrev",
	".debug_line",
	".debug_str",
	".debug_loc",
	".debug_ranges",
	".debug_frame",
	".debug_aranges",
	".debug_pubnames",
	".debug_pubtypes",
	".debug_types",
	".debug_macro",
	".debug_addr",
	".debug_line_str",
	".debug_loclists",
	".debug_rnglists",
	".debug_str_offsets",
}

// analyzeDebugInfo analyzes debug information
func (a *Analyzer) analyzeDebugInfo() *DebugInfo {
	info := &DebugInfo{}

	// Parse Build ID from NOTE segment
	a.parseBuildID(info)

	// Check DT_DEBUG
	a.checkDTDebug(info)

	// Detect DWARF sections
	a.detectDWARF(info)

	// Check for symbol table
	a.checkSymtab(info)

	// Check for GNU debuglink
	a.checkDebugLink(info)

	// Check for GNU hash
	a.checkGnuHash(info)

	// Determine if stripped
	info.Stripped = !info.HasSymtab && !info.HasDWARF && !info.HasDebugInfo

	return info
}

// parseBuildID parses .note.gnu.build-id
func (a *Analyzer) parseBuildID(info *DebugInfo) {
	// Find NOTE segments
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_NOTE {
				a.parseBuildIDFromNote(info, phdr.P_offset, phdr.P_filesz)
				if info.HasBuildID {
					return
				}
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_NOTE {
				a.parseBuildIDFromNote(info, uint64(phdr.P_offset), uint64(phdr.P_filesz))
				if info.HasBuildID {
					return
				}
			}
		}
	}
}

// parseBuildIDFromNote extracts build ID from a NOTE segment
func (a *Analyzer) parseBuildIDFromNote(info *DebugInfo, offset, size uint64) {
	if offset+size > uint64(len(a.elf.Data)) {
		return
	}

	data := a.elf.Data[offset : offset+size]
	pos := 0

	for pos+12 <= len(data) {
		var namesz, descsz, noteType uint32

		if a.elf.IsLittleEndian {
			namesz = binary.LittleEndian.Uint32(data[pos:])
			descsz = binary.LittleEndian.Uint32(data[pos+4:])
			noteType = binary.LittleEndian.Uint32(data[pos+8:])
		} else {
			namesz = binary.BigEndian.Uint32(data[pos:])
			descsz = binary.BigEndian.Uint32(data[pos+4:])
			noteType = binary.BigEndian.Uint32(data[pos+8:])
		}

		pos += 12

		if pos+int(namesz) > len(data) {
			break
		}
		name := string(bytes.TrimRight(data[pos:pos+int(namesz)], "\x00"))
		pos += int(align4(uint64(namesz)))

		if pos+int(descsz) > len(data) {
			break
		}
		desc := data[pos : pos+int(descsz)]
		pos += int(align4(uint64(descsz)))

		// NT_GNU_BUILD_ID = 3
		if name == "GNU" && noteType == 3 {
			info.HasBuildID = true
			info.BuildID = fmt.Sprintf("%x", desc)

			// Determine build ID type from length
			switch len(desc) {
			case 16:
				info.BuildIDType = "md5"
			case 20:
				info.BuildIDType = "sha1"
			case 32:
				info.BuildIDType = "sha256"
			default:
				info.BuildIDType = fmt.Sprintf("unknown(%d)", len(desc))
			}
			return
		}
	}
}

// checkDTDebug checks for DT_DEBUG in dynamic section
func (a *Analyzer) checkDTDebug(info *DebugInfo) {
	// Find PT_DYNAMIC segment to get dynamic section offset
	var dynOffset, dynSize uint64

	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = phdr.P_offset
				dynSize = phdr.P_filesz
				break
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_DYNAMIC {
				dynOffset = uint64(phdr.P_offset)
				dynSize = uint64(phdr.P_filesz)
				break
			}
		}
	}

	if dynOffset == 0 || dynOffset >= uint64(len(a.elf.Data)) {
		return
	}

	if a.elf.Is64Bit {
		// Elf64_Dyn is 16 bytes
		numEntries := dynSize / 16
		for i := uint64(0); i < numEntries; i++ {
			offset := dynOffset + i*16
			if offset+16 > uint64(len(a.elf.Data)) {
				break
			}

			var tag int64
			var val uint64
			if a.elf.IsLittleEndian {
				tag = int64(binary.LittleEndian.Uint64(a.elf.Data[offset:]))
				val = binary.LittleEndian.Uint64(a.elf.Data[offset+8:])
			} else {
				tag = int64(binary.BigEndian.Uint64(a.elf.Data[offset:]))
				val = binary.BigEndian.Uint64(a.elf.Data[offset+8:])
			}

			if tag == 0 { // DT_NULL
				break
			}

			if tag == elf.DT_DEBUG {
				info.HasDTDebug = true
				info.DTDebugAddr = val
				return
			}
		}
	} else {
		// Elf32_Dyn is 8 bytes
		numEntries := dynSize / 8
		for i := uint64(0); i < numEntries; i++ {
			offset := dynOffset + i*8
			if offset+8 > uint64(len(a.elf.Data)) {
				break
			}

			var tag int32
			var val uint32
			if a.elf.IsLittleEndian {
				tag = int32(binary.LittleEndian.Uint32(a.elf.Data[offset:]))
				val = binary.LittleEndian.Uint32(a.elf.Data[offset+4:])
			} else {
				tag = int32(binary.BigEndian.Uint32(a.elf.Data[offset:]))
				val = binary.BigEndian.Uint32(a.elf.Data[offset+4:])
			}

			if tag == 0 { // DT_NULL
				break
			}

			if int64(tag) == elf.DT_DEBUG {
				info.HasDTDebug = true
				info.DTDebugAddr = uint64(val)
				return
			}
		}
	}
}

// detectDWARF detects DWARF debug sections
func (a *Analyzer) detectDWARF(info *DebugInfo) {
	// Check string table for DWARF section names
	// This works even on stripped binaries that retain section headers

	// First try to find sections by scanning data for section names
	found := a.findDWARFSectionsByPattern(info)

	if found {
		info.HasDWARF = true
		info.HasDebugInfo = true

		// Try to detect DWARF version from .debug_info
		a.detectDWARFVersion(info)
	}
}

// findDWARFSectionsByPattern looks for DWARF section patterns
func (a *Analyzer) findDWARFSectionsByPattern(info *DebugInfo) bool {
	data := a.elf.Data
	found := false

	for _, section := range dwarfSections {
		// Look for section name in string tables
		if bytes.Contains(data, []byte(section)) {
			info.DWARFSections = append(info.DWARFSections, section)
			found = true
		}
	}

	return found
}

// detectDWARFVersion tries to detect DWARF version
func (a *Analyzer) detectDWARFVersion(info *DebugInfo) {
	// Search for .debug_info content
	// DWARF compilation unit header starts with:
	// - unit_length (4 or 12 bytes for DWARF64)
	// - version (2 bytes) - this is what we want

	// Look for typical DWARF patterns
	data := a.elf.Data

	// Find .debug_info pattern - typically has recognizable header
	// We'll look for version bytes that make sense
	for i := 0; i < len(data)-10; i++ {
		// Check for potential DWARF unit header
		var unitLength uint32
		if a.elf.IsLittleEndian {
			unitLength = binary.LittleEndian.Uint32(data[i:])
		} else {
			unitLength = binary.BigEndian.Uint32(data[i:])
		}

		// Reasonable unit length check (not 0xFFFFFFFF for DWARF64 marker)
		if unitLength > 0 && unitLength < 0xFFFFFFFF && unitLength < uint32(len(data)-i) {
			// Read version
			var version uint16
			if a.elf.IsLittleEndian {
				version = binary.LittleEndian.Uint16(data[i+4:])
			} else {
				version = binary.BigEndian.Uint16(data[i+4:])
			}

			// Valid DWARF versions are 2-5
			if version >= 2 && version <= 5 {
				info.DWARFVersion = int(version)
				return
			}
		}
	}
}

// checkSymtab checks for symbol table presence
func (a *Analyzer) checkSymtab(info *DebugInfo) {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	// Check if dynamic symbol table exists
	if d.SymTab != 0 && d.StrTab != 0 {
		// This is dynsym, which is always present in shared objects
		// Check for .symtab by looking for it in section headers or data
	}

	// Look for .symtab section by searching for the string
	if bytes.Contains(a.elf.Data, []byte(".symtab\x00")) {
		info.HasSymtab = true
	}

	// Also check for .strtab (string table for symbols)
	if bytes.Contains(a.elf.Data, []byte(".strtab\x00")) {
		info.HasSymtab = true
	}
}

// checkDebugLink checks for .gnu_debuglink section
func (a *Analyzer) checkDebugLink(info *DebugInfo) {
	// Search for .gnu_debuglink section content
	// Format: filename\0 + padding + CRC32

	data := a.elf.Data
	marker := []byte(".gnu_debuglink")

	idx := bytes.Index(data, marker)
	if idx == -1 {
		return
	}

	// If found, try to find the actual debuglink data
	// This is in a section that contains filename + CRC
	info.HasDebugLink = true

	// Try to find the actual debuglink content
	// Look for typical patterns: filename ending with .debug followed by null and CRC
	for i := 0; i < len(data)-8; i++ {
		// Look for ".debug" followed by null
		if bytes.HasPrefix(data[i:], []byte(".debug\x00")) {
			// Found a potential debug link file reference
			// Extract filename (search backwards for start)
			start := i
			for start > 0 && data[start-1] != 0 && start > i-256 {
				start--
			}
			if start < i {
				filename := string(data[start : i+6])
				if len(filename) > 0 && filename[0] != 0 {
					info.DebugLinkFile = filename

					// CRC is after null-padded to 4-byte boundary
					crcOffset := i + 7
					crcOffset = (crcOffset + 3) &^ 3
					if crcOffset+4 <= len(data) {
						if a.elf.IsLittleEndian {
							info.DebugLinkCRC = binary.LittleEndian.Uint32(data[crcOffset:])
						} else {
							info.DebugLinkCRC = binary.BigEndian.Uint32(data[crcOffset:])
						}
					}
					return
				}
			}
		}
	}
}

// checkGnuHash checks for GNU hash section
func (a *Analyzer) checkGnuHash(info *DebugInfo) {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	if d.GnuHash != 0 {
		info.HasGnuHash = true
	}
}
