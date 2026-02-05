package analyzer

import (
	"bytes"
	"strings"
)

// analyzeJNI detects JNI-related functions and patterns
func (a *Analyzer) analyzeJNI() {
	a.detectJNIOnLoad()
	a.detectJNIExportedFunctions()
	a.detectRegisterNatives()
}

// detectJNIOnLoad checks for JNI_OnLoad and JNI_OnUnload functions
func (a *Analyzer) detectJNIOnLoad() {
	d := a.elf.DynInfo
	if d == nil || d.StrTab == 0 || d.StrTabSize == 0 {
		return
	}

	// Get dynstr
	offset := a.elf.VAddrToOffset(d.StrTab)
	if offset >= uint64(len(a.elf.Data)) {
		return
	}
	end := offset + d.StrTabSize
	if end > uint64(len(a.elf.Data)) {
		end = uint64(len(a.elf.Data))
	}
	strtab := a.elf.Data[offset:end]

	// Search for JNI_OnLoad in string table
	if bytes.Contains(strtab, []byte("JNI_OnLoad")) {
		a.result.JNI.HasJNIOnLoad = true
		// Try to find the symbol address
		addr := a.findSymbolAddress("JNI_OnLoad")
		if addr != 0 {
			a.result.JNI.JNIOnLoadAddr = addr
		}
	}

	// Search for JNI_OnUnload in string table
	if bytes.Contains(strtab, []byte("JNI_OnUnload")) {
		a.result.JNI.HasJNIOnUnload = true
		addr := a.findSymbolAddress("JNI_OnUnload")
		if addr != 0 {
			a.result.JNI.JNIOnUnloadAddr = addr
		}
	}
}

// detectJNIExportedFunctions finds Java_* exported functions
func (a *Analyzer) detectJNIExportedFunctions() {
	d := a.elf.DynInfo
	if d == nil || d.SymTab == 0 || d.StrTab == 0 {
		return
	}

	// Get symbol count
	symCount := a.getSymbolCount()
	if symCount == 0 {
		return
	}

	// Get string table
	strOffset := a.elf.VAddrToOffset(d.StrTab)
	if strOffset >= uint64(len(a.elf.Data)) {
		return
	}
	strEnd := strOffset + d.StrTabSize
	if strEnd > uint64(len(a.elf.Data)) {
		strEnd = uint64(len(a.elf.Data))
	}
	strtab := a.elf.Data[strOffset:strEnd]

	// Iterate symbols
	symOffset := a.elf.VAddrToOffset(d.SymTab)
	order := a.elf.ByteOrder()

	var symSize uint64
	if a.elf.Is64Bit {
		symSize = 24 // sizeof(Elf64_Sym)
	} else {
		symSize = 16 // sizeof(Elf32_Sym)
	}

	for i := uint64(0); i < symCount; i++ {
		entryOffset := symOffset + i*symSize
		if entryOffset+symSize > uint64(len(a.elf.Data)) {
			break
		}

		var nameIdx uint32
		var value uint64
		var info uint8

		if a.elf.Is64Bit {
			nameIdx = order.Uint32(a.elf.Data[entryOffset:])
			info = a.elf.Data[entryOffset+4]
			value = order.Uint64(a.elf.Data[entryOffset+8:])
		} else {
			nameIdx = order.Uint32(a.elf.Data[entryOffset:])
			value = uint64(order.Uint32(a.elf.Data[entryOffset+4:]))
			info = a.elf.Data[entryOffset+12]
		}

		// Check if it's a function (STT_FUNC = 2)
		symType := info & 0xf
		if symType != 2 {
			continue
		}

		// Get symbol name
		if nameIdx >= uint32(len(strtab)) {
			continue
		}
		name := extractString(strtab, nameIdx)

		// Check if it starts with "Java_"
		if strings.HasPrefix(name, "Java_") {
			jniFunc := JNIFunction{
				Name:      name,
				Address:   value,
				Signature: parseJNISignature(name),
			}
			a.result.JNI.ExportedFunctions = append(a.result.JNI.ExportedFunctions, jniFunc)
		}
	}
}

// parseJNISignature parses a JNI function name into a readable signature
// Java_com_example_MyClass_myMethod -> com.example.MyClass.myMethod
func parseJNISignature(name string) string {
	if !strings.HasPrefix(name, "Java_") {
		return name
	}

	// Remove "Java_" prefix
	rest := name[5:]

	// Replace "_" with "." but handle special cases:
	// "_1" -> "_"
	// "_2" -> ";"
	// "_3" -> "["
	// "_0XXXX" -> unicode character

	var result strings.Builder
	i := 0
	for i < len(rest) {
		if rest[i] == '_' {
			if i+1 < len(rest) {
				switch rest[i+1] {
				case '1':
					result.WriteByte('_')
					i += 2
					continue
				case '2':
					result.WriteByte(';')
					i += 2
					continue
				case '3':
					result.WriteByte('[')
					i += 2
					continue
				case '0':
					// Unicode escape - skip for now
					i += 6
					continue
				}
			}
			result.WriteByte('.')
			i++
		} else {
			result.WriteByte(rest[i])
			i++
		}
	}

	return result.String()
}

// detectRegisterNatives looks for RegisterNatives call patterns
func (a *Analyzer) detectRegisterNatives() {
	// Look for "RegisterNatives" string in the binary
	if bytes.Contains(a.elf.Data, []byte("RegisterNatives")) {
		// Found RegisterNatives reference - look for call patterns

		// Search for JNINativeMethod array patterns
		// This is heuristic-based since we can't do full disassembly
		a.findRegisterNativesCalls()
	}
}

// findRegisterNativesCalls attempts to find RegisterNatives calls
func (a *Analyzer) findRegisterNativesCalls() {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	// Find JNI_OnLoad address if available
	onLoadAddr := a.result.JNI.JNIOnLoadAddr
	if onLoadAddr == 0 {
		return
	}

	// Look for patterns near JNI_OnLoad
	// This is a simplified heuristic - full detection would require disassembly

	offset := a.elf.VAddrToOffset(onLoadAddr)
	if offset+1024 > uint64(len(a.elf.Data)) {
		return
	}

	// Scan for potential RegisterNatives calls
	// The call typically involves:
	// 1. Loading JNIEnv pointer
	// 2. Loading class reference
	// 3. Loading JNINativeMethod array pointer
	// 4. Loading method count

	// For now, just record that RegisterNatives is likely used
	// based on the presence of the string and JNI_OnLoad

	if a.result.JNI.HasJNIOnLoad {
		// Check if there are no exported Java_ functions
		// This suggests RegisterNatives is being used for dynamic registration
		if len(a.result.JNI.ExportedFunctions) == 0 {
			// High likelihood of RegisterNatives usage
			call := RegisterNativeCall{
				CallAddr:    onLoadAddr, // Approximate location
				MethodCount: -1,         // Unknown
				ClassName:   "unknown",
			}
			a.result.JNI.RegisterNatives = append(a.result.JNI.RegisterNatives, call)
			a.addNote("JNI_OnLoad present with no exported Java_* functions - likely uses RegisterNatives for dynamic registration")
		}
	}
}

// findSymbolAddress finds the address of a symbol by name
func (a *Analyzer) findSymbolAddress(name string) uint64 {
	d := a.elf.DynInfo
	if d == nil || d.SymTab == 0 || d.StrTab == 0 {
		return 0
	}

	symCount := a.getSymbolCount()
	if symCount == 0 {
		return 0
	}

	strOffset := a.elf.VAddrToOffset(d.StrTab)
	if strOffset >= uint64(len(a.elf.Data)) {
		return 0
	}
	strEnd := strOffset + d.StrTabSize
	if strEnd > uint64(len(a.elf.Data)) {
		strEnd = uint64(len(a.elf.Data))
	}
	strtab := a.elf.Data[strOffset:strEnd]

	symOffset := a.elf.VAddrToOffset(d.SymTab)
	order := a.elf.ByteOrder()

	var symSize uint64
	if a.elf.Is64Bit {
		symSize = 24
	} else {
		symSize = 16
	}

	for i := uint64(0); i < symCount; i++ {
		entryOffset := symOffset + i*symSize
		if entryOffset+symSize > uint64(len(a.elf.Data)) {
			break
		}

		var nameIdx uint32
		var value uint64

		if a.elf.Is64Bit {
			nameIdx = order.Uint32(a.elf.Data[entryOffset:])
			value = order.Uint64(a.elf.Data[entryOffset+8:])
		} else {
			nameIdx = order.Uint32(a.elf.Data[entryOffset:])
			value = uint64(order.Uint32(a.elf.Data[entryOffset+4:]))
		}

		if nameIdx >= uint32(len(strtab)) {
			continue
		}

		symName := extractString(strtab, nameIdx)
		if symName == name {
			return value
		}
	}

	return 0
}

// getSymbolCount returns the number of dynamic symbols
func (a *Analyzer) getSymbolCount() uint64 {
	d := a.elf.DynInfo
	if d == nil {
		return 0
	}

	// Try to get count from hash tables
	if d.NChain > 0 {
		return uint64(d.NChain)
	}

	if d.GnuHashSymCount > 0 {
		return d.GnuHashSymCount
	}

	// Fallback: estimate from section size or iterate until we hit issues
	// This is a rough estimate
	if d.Hash != 0 {
		// Parse DT_HASH to get nchain
		offset := a.elf.VAddrToOffset(d.Hash)
		if offset+8 <= uint64(len(a.elf.Data)) {
			order := a.elf.ByteOrder()
			nchain := order.Uint32(a.elf.Data[offset+4:])
			return uint64(nchain)
		}
	}

	// Last resort: try to estimate from symtab
	return 1000 // Reasonable upper bound for iteration
}
