package extractor

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/example/elfixer/pkg/elf"
)

// EmbeddedELF represents an embedded ELF found in the file
type EmbeddedELF struct {
	Offset      uint64
	Size        uint64
	Is64Bit     bool
	Machine     uint16
	Type        uint16
	Confidence  int    // 0-100
	Description string
}

// ExtractOptions contains options for extraction
type ExtractOptions struct {
	MinSize     uint64 // Minimum size to consider (default: 1024)
	MaxSize     uint64 // Maximum size to extract (default: 50MB)
	SkipFirst   bool   // Skip the main ELF header at offset 0
	Verbose     bool
}

// DefaultExtractOptions returns default options
func DefaultExtractOptions() *ExtractOptions {
	return &ExtractOptions{
		MinSize:   1024,
		MaxSize:   50 * 1024 * 1024,
		SkipFirst: true,
		Verbose:   false,
	}
}

// Extractor handles embedded ELF extraction
type Extractor struct {
	data []byte
	opts *ExtractOptions
}

// NewExtractor creates a new Extractor
func NewExtractor(data []byte, opts *ExtractOptions) *Extractor {
	if opts == nil {
		opts = DefaultExtractOptions()
	}
	return &Extractor{
		data: data,
		opts: opts,
	}
}

// NewExtractorFromFile creates an Extractor from a file path
func NewExtractorFromFile(path string, opts *ExtractOptions) (*Extractor, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}
	return NewExtractor(data, opts), nil
}

// FindEmbeddedELFs scans for embedded ELF files
func (e *Extractor) FindEmbeddedELFs() ([]*EmbeddedELF, error) {
	var results []*EmbeddedELF

	// Search for ELF magic
	magic := elf.ELFMagic
	offset := 0

	for {
		idx := bytes.Index(e.data[offset:], magic)
		if idx == -1 {
			break
		}

		absOffset := uint64(offset + idx)
		offset = offset + idx + 1 // Continue searching from next byte

		// Skip first ELF if requested
		if e.opts.SkipFirst && absOffset == 0 {
			continue
		}

		// Validate ELF header
		embedded := e.validateELF(absOffset)
		if embedded != nil {
			// Estimate size
			embedded.Size = e.estimateSize(absOffset, embedded)

			// Check size constraints
			if embedded.Size >= e.opts.MinSize && embedded.Size <= e.opts.MaxSize {
				results = append(results, embedded)
			}
		}
	}

	return results, nil
}

// validateELF validates an ELF header at the given offset
func (e *Extractor) validateELF(offset uint64) *EmbeddedELF {
	if offset+52 > uint64(len(e.data)) { // Minimum ELF header size
		return nil
	}

	data := e.data[offset:]

	// Check magic
	if !bytes.Equal(data[:4], elf.ELFMagic) {
		return nil
	}

	// Check class
	class := data[4]
	if class != elf.ELFCLASS32 && class != elf.ELFCLASS64 {
		return nil
	}

	// Check endianness
	endian := data[5]
	if endian != elf.ELFDATA2LSB && endian != elf.ELFDATA2MSB {
		return nil
	}

	// Check version
	if data[6] != 1 { // EV_CURRENT
		return nil
	}

	embedded := &EmbeddedELF{
		Offset:     offset,
		Is64Bit:    class == elf.ELFCLASS64,
		Confidence: 50,
	}

	// Parse header to get more info
	var order = getByteOrder(endian)

	if embedded.Is64Bit {
		if offset+64 > uint64(len(e.data)) {
			return nil
		}
		embedded.Type = order.Uint16(data[16:])
		embedded.Machine = order.Uint16(data[18:])

		// Validate type
		if embedded.Type > 4 && embedded.Type < 0xff00 {
			return nil // Invalid type
		}

		// Check for valid machine
		if isValidMachine(embedded.Machine) {
			embedded.Confidence += 20
		}

		// Check phoff and shoff are reasonable
		phoff := order.Uint64(data[32:])
		shoff := order.Uint64(data[40:])
		if phoff > 0 && phoff < 0x10000 {
			embedded.Confidence += 10
		}
		if shoff > 0 && shoff < uint64(len(e.data))-offset {
			embedded.Confidence += 10
		}
	} else {
		if offset+52 > uint64(len(e.data)) {
			return nil
		}
		embedded.Type = order.Uint16(data[16:])
		embedded.Machine = order.Uint16(data[18:])

		if embedded.Type > 4 && embedded.Type < 0xff00 {
			return nil
		}

		if isValidMachine(embedded.Machine) {
			embedded.Confidence += 20
		}

		phoff := order.Uint32(data[28:])
		shoff := order.Uint32(data[32:])
		if phoff > 0 && phoff < 0x10000 {
			embedded.Confidence += 10
		}
		if shoff > 0 && uint64(shoff) < uint64(len(e.data))-offset {
			embedded.Confidence += 10
		}
	}

	embedded.Description = fmt.Sprintf("%s %s",
		getTypeName(embedded.Type),
		getMachineName(embedded.Machine))

	return embedded
}

// estimateSize estimates the size of an embedded ELF
func (e *Extractor) estimateSize(offset uint64, embedded *EmbeddedELF) uint64 {
	if offset >= uint64(len(e.data)) {
		return 0
	}

	data := e.data[offset:]
	endian := data[5]
	order := getByteOrder(endian)

	var maxOffset uint64

	if embedded.Is64Bit {
		if len(data) < 64 {
			return 0
		}

		// Get program header info
		phoff := order.Uint64(data[32:])
		phentsize := order.Uint16(data[54:])
		phnum := order.Uint16(data[56:])

		// Get section header info
		shoff := order.Uint64(data[40:])
		shentsize := order.Uint16(data[58:])
		shnum := order.Uint16(data[60:])

		// Calculate end of program headers
		if phoff > 0 && phnum > 0 {
			phEnd := phoff + uint64(phentsize)*uint64(phnum)
			if phEnd > maxOffset {
				maxOffset = phEnd
			}
		}

		// Calculate end of section headers
		if shoff > 0 && shnum > 0 {
			shEnd := shoff + uint64(shentsize)*uint64(shnum)
			if shEnd > maxOffset {
				maxOffset = shEnd
			}
		}

		// Parse program headers to find max file extent
		if phoff > 0 && phnum > 0 && int(phoff)+int(phentsize)*int(phnum) <= len(data) {
			for i := uint16(0); i < phnum; i++ {
				phdrOff := phoff + uint64(i)*uint64(phentsize)
				if int(phdrOff)+56 > len(data) {
					break
				}
				pOffset := order.Uint64(data[phdrOff+8:])
				pFilesz := order.Uint64(data[phdrOff+32:])
				end := pOffset + pFilesz
				if end > maxOffset {
					maxOffset = end
				}
			}
		}

		// Parse section headers to find max file extent
		if shoff > 0 && shnum > 0 && int(shoff)+int(shentsize)*int(shnum) <= len(data) {
			for i := uint16(0); i < shnum; i++ {
				shdrOff := shoff + uint64(i)*uint64(shentsize)
				if int(shdrOff)+64 > len(data) {
					break
				}
				shType := order.Uint32(data[shdrOff+4:])
				if shType == elf.SHT_NOBITS {
					continue // BSS doesn't occupy file space
				}
				sOffset := order.Uint64(data[shdrOff+24:])
				sSize := order.Uint64(data[shdrOff+32:])
				end := sOffset + sSize
				if end > maxOffset {
					maxOffset = end
				}
			}
		}
	} else {
		if len(data) < 52 {
			return 0
		}

		phoff := order.Uint32(data[28:])
		phentsize := order.Uint16(data[42:])
		phnum := order.Uint16(data[44:])

		shoff := order.Uint32(data[32:])
		shentsize := order.Uint16(data[46:])
		shnum := order.Uint16(data[48:])

		if phoff > 0 && phnum > 0 {
			phEnd := uint64(phoff) + uint64(phentsize)*uint64(phnum)
			if phEnd > maxOffset {
				maxOffset = phEnd
			}
		}

		if shoff > 0 && shnum > 0 {
			shEnd := uint64(shoff) + uint64(shentsize)*uint64(shnum)
			if shEnd > maxOffset {
				maxOffset = shEnd
			}
		}

		// Parse program headers
		if phoff > 0 && phnum > 0 && int(phoff)+int(phentsize)*int(phnum) <= len(data) {
			for i := uint16(0); i < phnum; i++ {
				phdrOff := uint32(phoff) + uint32(i)*uint32(phentsize)
				if int(phdrOff)+32 > len(data) {
					break
				}
				pOffset := order.Uint32(data[phdrOff+4:])
				pFilesz := order.Uint32(data[phdrOff+16:])
				end := uint64(pOffset) + uint64(pFilesz)
				if end > maxOffset {
					maxOffset = end
				}
			}
		}

		// Parse section headers
		if shoff > 0 && shnum > 0 && int(shoff)+int(shentsize)*int(shnum) <= len(data) {
			for i := uint16(0); i < shnum; i++ {
				shdrOff := uint32(shoff) + uint32(i)*uint32(shentsize)
				if int(shdrOff)+40 > len(data) {
					break
				}
				shType := order.Uint32(data[shdrOff+4:])
				if shType == elf.SHT_NOBITS {
					continue
				}
				sOffset := order.Uint32(data[shdrOff+16:])
				sSize := order.Uint32(data[shdrOff+20:])
				end := uint64(sOffset) + uint64(sSize)
				if end > maxOffset {
					maxOffset = end
				}
			}
		}
	}

	// Sanity check
	remaining := uint64(len(e.data)) - offset
	if maxOffset > remaining {
		maxOffset = remaining
	}

	// Minimum reasonable size
	if maxOffset < 52 {
		maxOffset = 52
	}

	return maxOffset
}

// Extract extracts an embedded ELF to bytes
func (e *Extractor) Extract(embedded *EmbeddedELF) ([]byte, error) {
	if embedded.Offset+embedded.Size > uint64(len(e.data)) {
		return nil, fmt.Errorf("embedded ELF extends beyond file")
	}

	result := make([]byte, embedded.Size)
	copy(result, e.data[embedded.Offset:embedded.Offset+embedded.Size])
	return result, nil
}

// ExtractToFile extracts an embedded ELF to a file
func (e *Extractor) ExtractToFile(embedded *EmbeddedELF, outputPath string) error {
	data, err := e.Extract(embedded)
	if err != nil {
		return err
	}

	// Create directory if needed
	dir := filepath.Dir(outputPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	return os.WriteFile(outputPath, data, 0644)
}

// ExtractAll extracts all embedded ELFs to a directory
func (e *Extractor) ExtractAll(outputDir string) ([]string, error) {
	embedded, err := e.FindEmbeddedELFs()
	if err != nil {
		return nil, err
	}

	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create output directory: %w", err)
	}

	var paths []string
	for i, emb := range embedded {
		filename := fmt.Sprintf("embedded_%d_0x%x.elf", i, emb.Offset)
		outputPath := filepath.Join(outputDir, filename)

		if err := e.ExtractToFile(emb, outputPath); err != nil {
			continue // Skip failed extractions
		}
		paths = append(paths, outputPath)
	}

	return paths, nil
}

// Helper functions

func getByteOrder(endian byte) interface {
	Uint16([]byte) uint16
	Uint32([]byte) uint32
	Uint64([]byte) uint64
} {
	if endian == elf.ELFDATA2LSB {
		return littleEndian{}
	}
	return bigEndian{}
}

type littleEndian struct{}

func (littleEndian) Uint16(b []byte) uint16 {
	return uint16(b[0]) | uint16(b[1])<<8
}
func (littleEndian) Uint32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}
func (littleEndian) Uint64(b []byte) uint64 {
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}

type bigEndian struct{}

func (bigEndian) Uint16(b []byte) uint16 {
	return uint16(b[1]) | uint16(b[0])<<8
}
func (bigEndian) Uint32(b []byte) uint32 {
	return uint32(b[3]) | uint32(b[2])<<8 | uint32(b[1])<<16 | uint32(b[0])<<24
}
func (bigEndian) Uint64(b []byte) uint64 {
	return uint64(b[7]) | uint64(b[6])<<8 | uint64(b[5])<<16 | uint64(b[4])<<24 |
		uint64(b[3])<<32 | uint64(b[2])<<40 | uint64(b[1])<<48 | uint64(b[0])<<56
}

func isValidMachine(machine uint16) bool {
	switch machine {
	case elf.EM_386, elf.EM_ARM, elf.EM_X86_64, elf.EM_AARCH64, elf.EM_MIPS:
		return true
	}
	return false
}

func getTypeName(eType uint16) string {
	switch eType {
	case elf.ET_NONE:
		return "NONE"
	case elf.ET_REL:
		return "REL"
	case elf.ET_EXEC:
		return "EXEC"
	case elf.ET_DYN:
		return "DYN"
	case elf.ET_CORE:
		return "CORE"
	default:
		return fmt.Sprintf("TYPE(%d)", eType)
	}
}

func getMachineName(machine uint16) string {
	switch machine {
	case elf.EM_386:
		return "i386"
	case elf.EM_ARM:
		return "ARM"
	case elf.EM_X86_64:
		return "x86-64"
	case elf.EM_AARCH64:
		return "AArch64"
	case elf.EM_MIPS:
		return "MIPS"
	default:
		return fmt.Sprintf("MACHINE(%d)", machine)
	}
}
