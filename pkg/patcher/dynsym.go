package patcher

import (
	"bytes"
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// SymbolInfo represents a dynamic symbol entry for modification
type SymbolInfo struct {
	Index   int
	Name    string
	Value   uint64
	Size    uint64
	Type    uint8 // STT_*
	Binding uint8 // STB_*
	Shndx   uint16
}

// GetSymbol retrieves a symbol by index
func (p *Patcher) GetSymbol(index int) (*SymbolInfo, error) {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 {
		return nil, fmt.Errorf("no dynamic symbol table")
	}

	symOffset := p.VAddrToOffset(d.SymTab)
	strOffset := p.VAddrToOffset(d.StrTab)

	var sym *SymbolInfo

	if p.Is64Bit() {
		entrySize := uint64(24) // sizeof(Elf64_Sym)
		offset := symOffset + uint64(index)*entrySize

		if offset+entrySize > uint64(len(p.data)) {
			return nil, fmt.Errorf("symbol index out of bounds")
		}

		nameIdx := p.ByteOrder().Uint32(p.data[offset:])
		info := p.data[offset+4]
		shndx := p.ByteOrder().Uint16(p.data[offset+6:])
		value := p.ByteOrder().Uint64(p.data[offset+8:])
		size := p.ByteOrder().Uint64(p.data[offset+16:])

		sym = &SymbolInfo{
			Index:   index,
			Value:   value,
			Size:    size,
			Type:    info & 0xf,
			Binding: info >> 4,
			Shndx:   shndx,
		}

		// Get name from string table
		if nameIdx > 0 && strOffset+uint64(nameIdx) < uint64(len(p.data)) {
			end := bytes.IndexByte(p.data[strOffset+uint64(nameIdx):], 0)
			if end > 0 {
				sym.Name = string(p.data[strOffset+uint64(nameIdx) : strOffset+uint64(nameIdx)+uint64(end)])
			}
		}
	} else {
		entrySize := uint64(16) // sizeof(Elf32_Sym)
		offset := symOffset + uint64(index)*entrySize

		if offset+entrySize > uint64(len(p.data)) {
			return nil, fmt.Errorf("symbol index out of bounds")
		}

		nameIdx := p.ByteOrder().Uint32(p.data[offset:])
		value := p.ByteOrder().Uint32(p.data[offset+4:])
		size := p.ByteOrder().Uint32(p.data[offset+8:])
		info := p.data[offset+12]
		shndx := p.ByteOrder().Uint16(p.data[offset+14:])

		sym = &SymbolInfo{
			Index:   index,
			Value:   uint64(value),
			Size:    uint64(size),
			Type:    info & 0xf,
			Binding: info >> 4,
			Shndx:   shndx,
		}

		if nameIdx > 0 && strOffset+uint64(nameIdx) < uint64(len(p.data)) {
			end := bytes.IndexByte(p.data[strOffset+uint64(nameIdx):], 0)
			if end > 0 {
				sym.Name = string(p.data[strOffset+uint64(nameIdx) : strOffset+uint64(nameIdx)+uint64(end)])
			}
		}
	}

	return sym, nil
}

// FindSymbolByName finds a symbol by name and returns its index
func (p *Patcher) FindSymbolByName(name string) (int, *SymbolInfo, error) {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 {
		return -1, nil, fmt.Errorf("no dynamic symbol table")
	}

	// Get symbol count
	symCount := p.getSymbolCount()

	for i := 0; i < symCount; i++ {
		sym, err := p.GetSymbol(i)
		if err != nil {
			continue
		}
		if sym.Name == name {
			return i, sym, nil
		}
	}

	return -1, nil, fmt.Errorf("symbol not found: %s", name)
}

// SetSymbolValue modifies a symbol's value (address)
func (p *Patcher) SetSymbolValue(index int, value uint64) error {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 {
		return fmt.Errorf("no dynamic symbol table")
	}

	symOffset := p.VAddrToOffset(d.SymTab)

	if p.Is64Bit() {
		entrySize := uint64(24)
		offset := symOffset + uint64(index)*entrySize + 8 // st_value offset

		if offset+8 > uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		return p.WriteUint64(offset, value)
	} else {
		entrySize := uint64(16)
		offset := symOffset + uint64(index)*entrySize + 4 // st_value offset

		if offset+4 > uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		return p.WriteUint32(offset, uint32(value))
	}
}

// SetSymbolSize modifies a symbol's size
func (p *Patcher) SetSymbolSize(index int, size uint64) error {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 {
		return fmt.Errorf("no dynamic symbol table")
	}

	symOffset := p.VAddrToOffset(d.SymTab)

	if p.Is64Bit() {
		entrySize := uint64(24)
		offset := symOffset + uint64(index)*entrySize + 16 // st_size offset

		if offset+8 > uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		return p.WriteUint64(offset, size)
	} else {
		entrySize := uint64(16)
		offset := symOffset + uint64(index)*entrySize + 8 // st_size offset

		if offset+4 > uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		return p.WriteUint32(offset, uint32(size))
	}
}

// SetSymbolType modifies a symbol's type and binding
func (p *Patcher) SetSymbolType(index int, symType, binding uint8) error {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 {
		return fmt.Errorf("no dynamic symbol table")
	}

	symOffset := p.VAddrToOffset(d.SymTab)
	info := (binding << 4) | (symType & 0xf)

	if p.Is64Bit() {
		entrySize := uint64(24)
		offset := symOffset + uint64(index)*entrySize + 4 // st_info offset

		if offset >= uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		p.data[offset] = info
		p.modified = true
		return nil
	} else {
		entrySize := uint64(16)
		offset := symOffset + uint64(index)*entrySize + 12 // st_info offset

		if offset >= uint64(len(p.data)) {
			return fmt.Errorf("symbol index out of bounds")
		}

		p.data[offset] = info
		p.modified = true
		return nil
	}
}

// RenameSymbol changes a symbol's name by modifying the string table
// Note: This only works if the new name is <= the old name length
// For longer names, the string table would need to be extended
func (p *Patcher) RenameSymbol(index int, newName string) error {
	d := p.elf.DynInfo
	if d == nil || d.SymTab == 0 || d.StrTab == 0 {
		return fmt.Errorf("no dynamic symbol/string table")
	}

	// Get current symbol
	sym, err := p.GetSymbol(index)
	if err != nil {
		return err
	}

	if len(newName) > len(sym.Name) {
		return fmt.Errorf("new name '%s' is longer than old name '%s' - not supported in-place",
			newName, sym.Name)
	}

	// Find the name offset in string table
	symOffset := p.VAddrToOffset(d.SymTab)
	strOffset := p.VAddrToOffset(d.StrTab)

	var nameIdx uint32
	if p.Is64Bit() {
		nameIdx = p.ByteOrder().Uint32(p.data[symOffset+uint64(index)*24:])
	} else {
		nameIdx = p.ByteOrder().Uint32(p.data[symOffset+uint64(index)*16:])
	}

	if nameIdx == 0 {
		return fmt.Errorf("symbol has no name")
	}

	// Write new name (pad with zeros if shorter)
	nameOffset := strOffset + uint64(nameIdx)
	if nameOffset+uint64(len(sym.Name))+1 > uint64(len(p.data)) {
		return fmt.Errorf("string table offset out of bounds")
	}

	// Clear old name and write new
	for i := 0; i <= len(sym.Name); i++ {
		p.data[nameOffset+uint64(i)] = 0
	}
	copy(p.data[nameOffset:], []byte(newName))
	p.modified = true

	return nil
}

// HideSymbol makes a symbol invisible by setting it to STB_LOCAL and STT_NOTYPE
func (p *Patcher) HideSymbol(index int) error {
	return p.SetSymbolType(index, elf.STT_NOTYPE, elf.STB_LOCAL)
}

// GetSymbolCount returns the number of dynamic symbols
func (p *Patcher) getSymbolCount() int {
	d := p.elf.DynInfo
	if d == nil {
		return 0
	}

	// Try hash table
	if d.NChain > 0 {
		return int(d.NChain)
	}

	// Try GNU hash
	if d.GnuHashSymCount > 0 {
		return int(d.GnuHashSymCount)
	}

	// Fallback: estimate
	return 1000
}

// ListSymbols returns all dynamic symbols
func (p *Patcher) ListSymbols() ([]*SymbolInfo, error) {
	count := p.getSymbolCount()
	var symbols []*SymbolInfo

	for i := 0; i < count; i++ {
		sym, err := p.GetSymbol(i)
		if err != nil {
			break // Probably reached end
		}
		symbols = append(symbols, sym)
	}

	return symbols, nil
}
