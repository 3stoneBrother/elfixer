package patcher

import (
	"encoding/binary"
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// Patcher provides ELF patching capabilities
type Patcher struct {
	elf      *elf.ELFFile
	data     []byte // Working copy of file data
	modified bool
	opts     *PatchOptions
	warnings []string
}

// PatchOptions contains options for patching
type PatchOptions struct {
	Verbose bool
	Debug   bool
}

// DefaultPatchOptions returns default patching options
func DefaultPatchOptions() *PatchOptions {
	return &PatchOptions{
		Verbose: false,
		Debug:   false,
	}
}

// NewPatcher creates a new Patcher
func NewPatcher(e *elf.ELFFile, opts *PatchOptions) *Patcher {
	if opts == nil {
		opts = DefaultPatchOptions()
	}

	// Create a copy of the data to work with
	data := make([]byte, len(e.Data))
	copy(data, e.Data)

	return &Patcher{
		elf:  e,
		data: data,
		opts: opts,
	}
}

// GetData returns the modified data
func (p *Patcher) GetData() []byte {
	return p.data
}

// IsModified returns true if any modifications were made
func (p *Patcher) IsModified() bool {
	return p.modified
}

// GetWarnings returns any warnings generated during patching
func (p *Patcher) GetWarnings() []string {
	return p.warnings
}

// addWarning adds a warning message
func (p *Patcher) addWarning(format string, args ...any) {
	p.warnings = append(p.warnings, fmt.Sprintf(format, args...))
}

// ByteOrder returns the byte order for this ELF
func (p *Patcher) ByteOrder() binary.ByteOrder {
	return p.elf.ByteOrder()
}

// VAddrToOffset converts virtual address to file offset
func (p *Patcher) VAddrToOffset(vaddr uint64) uint64 {
	return p.elf.VAddrToOffset(vaddr)
}

// OffsetToVAddr converts file offset to virtual address
func (p *Patcher) OffsetToVAddr(offset uint64) uint64 {
	for _, seg := range p.elf.LoadSegments {
		if offset >= seg.Offset && offset < seg.Offset+seg.FileSz {
			return seg.VAddr + (offset - seg.Offset)
		}
	}
	return offset // Fallback: return offset as-is
}

// WriteBytes writes bytes at a given offset
func (p *Patcher) WriteBytes(offset uint64, data []byte) error {
	if offset+uint64(len(data)) > uint64(len(p.data)) {
		return fmt.Errorf("write out of bounds: offset=0x%x, len=%d, filesize=%d",
			offset, len(data), len(p.data))
	}
	copy(p.data[offset:], data)
	p.modified = true
	return nil
}

// WriteBytesAtVAddr writes bytes at a virtual address
func (p *Patcher) WriteBytesAtVAddr(vaddr uint64, data []byte) error {
	offset := p.VAddrToOffset(vaddr)
	return p.WriteBytes(offset, data)
}

// ReadBytes reads bytes from a given offset
func (p *Patcher) ReadBytes(offset uint64, size int) ([]byte, error) {
	if offset+uint64(size) > uint64(len(p.data)) {
		return nil, fmt.Errorf("read out of bounds: offset=0x%x, len=%d, filesize=%d",
			offset, size, len(p.data))
	}
	return p.data[offset : offset+uint64(size)], nil
}

// ReadBytesAtVAddr reads bytes from a virtual address
func (p *Patcher) ReadBytesAtVAddr(vaddr uint64, size int) ([]byte, error) {
	offset := p.VAddrToOffset(vaddr)
	return p.ReadBytes(offset, size)
}

// WriteUint32 writes a 32-bit value at offset
func (p *Patcher) WriteUint32(offset uint64, value uint32) error {
	if offset+4 > uint64(len(p.data)) {
		return fmt.Errorf("write out of bounds: offset=0x%x", offset)
	}
	p.ByteOrder().PutUint32(p.data[offset:], value)
	p.modified = true
	return nil
}

// WriteUint64 writes a 64-bit value at offset
func (p *Patcher) WriteUint64(offset uint64, value uint64) error {
	if offset+8 > uint64(len(p.data)) {
		return fmt.Errorf("write out of bounds: offset=0x%x", offset)
	}
	p.ByteOrder().PutUint64(p.data[offset:], value)
	p.modified = true
	return nil
}

// ReadUint32 reads a 32-bit value from offset
func (p *Patcher) ReadUint32(offset uint64) (uint32, error) {
	if offset+4 > uint64(len(p.data)) {
		return 0, fmt.Errorf("read out of bounds: offset=0x%x", offset)
	}
	return p.ByteOrder().Uint32(p.data[offset:]), nil
}

// ReadUint64 reads a 64-bit value from offset
func (p *Patcher) ReadUint64(offset uint64) (uint64, error) {
	if offset+8 > uint64(len(p.data)) {
		return 0, fmt.Errorf("read out of bounds: offset=0x%x", offset)
	}
	return p.ByteOrder().Uint64(p.data[offset:]), nil
}

// GetMachine returns the ELF machine type
func (p *Patcher) GetMachine() uint16 {
	return p.elf.Machine
}

// Is64Bit returns true if the ELF is 64-bit
func (p *Patcher) Is64Bit() bool {
	return p.elf.Is64Bit
}

// Architecture constants for instruction generation
const (
	ArchARM32   = elf.EM_ARM
	ArchARM64   = elf.EM_AARCH64
	ArchX86     = elf.EM_386
	ArchX86_64  = elf.EM_X86_64
	ArchMIPS    = elf.EM_MIPS
)
