package analyzer

import (
	"github.com/example/elfixer/pkg/elf"
)

// analyzeStringEncryption detects string encryption patterns
func (a *Analyzer) analyzeStringEncryption() {
	a.analyzeRODataEntropy()
	a.detectSuspiciousDataBlocks()
	a.detectEncryptionPatterns()
}

// analyzeRODataEntropy analyzes entropy in read-only data sections
func (a *Analyzer) analyzeRODataEntropy() {
	// Find .rodata section or read-only data segment
	var rodataStart, rodataEnd uint64

	// Try to find from section headers first
	sectionNames := a.getSectionNames()
	for i, name := range sectionNames {
		if name == ".rodata" {
			if a.elf.Is64Bit {
				if i < len(a.elf.Shdrs64) {
					shdr := a.elf.Shdrs64[i]
					rodataStart = shdr.Sh_offset
					rodataEnd = shdr.Sh_offset + shdr.Sh_size
				}
			} else {
				if i < len(a.elf.Shdrs32) {
					shdr := a.elf.Shdrs32[i]
					rodataStart = uint64(shdr.Sh_offset)
					rodataEnd = uint64(shdr.Sh_offset + shdr.Sh_size)
				}
			}
			break
		}
	}

	// Fall back to finding read-only segment
	if rodataStart == 0 {
		// Find the first PT_LOAD segment that's readable but not executable
		if a.elf.Is64Bit {
			for _, phdr := range a.elf.Phdrs64 {
				if phdr.P_type == elf.PT_LOAD {
					// R-- (read only)
					if phdr.P_flags == elf.PF_R {
						rodataStart = phdr.P_offset
						rodataEnd = phdr.P_offset + phdr.P_filesz
						break
					}
				}
			}
		} else {
			for _, phdr := range a.elf.Phdrs32 {
				if phdr.P_type == elf.PT_LOAD {
					if phdr.P_flags == elf.PF_R {
						rodataStart = uint64(phdr.P_offset)
						rodataEnd = uint64(phdr.P_offset + phdr.P_filesz)
						break
					}
				}
			}
		}
	}

	if rodataStart == 0 || rodataEnd <= rodataStart {
		return
	}

	if rodataEnd > uint64(len(a.elf.Data)) {
		rodataEnd = uint64(len(a.elf.Data))
	}

	rodata := a.elf.Data[rodataStart:rodataEnd]
	if len(rodata) < 64 {
		return
	}

	entropy := calculateEntropy(rodata)
	a.result.StringEncryption.EntropyScore = entropy

	// Normal .rodata entropy is typically 4.0-6.0
	// Encrypted data is usually > 7.0
	if entropy > 6.5 {
		a.result.StringEncryption.HighEntropyROData = true
		a.result.StringEncryption.Detected = true
		a.addNote(".rodata has high entropy (%.2f), possible string encryption", entropy)
	}
}

// detectSuspiciousDataBlocks looks for blocks of high-entropy data
func (a *Analyzer) detectSuspiciousDataBlocks() {
	// Scan through the file looking for suspicious high-entropy blocks
	blockSize := uint64(256)
	stride := uint64(128)
	entropyThreshold := 7.0

	if uint64(len(a.elf.Data)) < blockSize {
		return
	}

	// Limit scanning to data segments (not code)
	var dataStart, dataEnd uint64

	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X == 0 {
				// Non-executable segment
				if dataStart == 0 || phdr.P_offset < dataStart {
					dataStart = phdr.P_offset
				}
				end := phdr.P_offset + phdr.P_filesz
				if end > dataEnd {
					dataEnd = end
				}
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X == 0 {
				if dataStart == 0 || uint64(phdr.P_offset) < dataStart {
					dataStart = uint64(phdr.P_offset)
				}
				end := uint64(phdr.P_offset + phdr.P_filesz)
				if end > dataEnd {
					dataEnd = end
				}
			}
		}
	}

	if dataStart >= dataEnd {
		return
	}

	if dataEnd > uint64(len(a.elf.Data)) {
		dataEnd = uint64(len(a.elf.Data))
	}

	// Scan for high entropy blocks
	maxBlocks := 5 // Limit reported blocks
	for offset := dataStart; offset+blockSize <= dataEnd && len(a.result.StringEncryption.SuspiciousBlocks) < maxBlocks; offset += stride {
		block := a.elf.Data[offset : offset+blockSize]
		entropy := calculateEntropy(block)

		if entropy > entropyThreshold {
			// Check if it's not just a repeat pattern
			if !isRepeatPattern(block) {
				suspBlock := SuspiciousBlock{
					Address: offset,
					Size:    blockSize,
					Entropy: entropy,
					Reason:  "High entropy data block",
				}
				a.result.StringEncryption.SuspiciousBlocks = append(
					a.result.StringEncryption.SuspiciousBlocks,
					suspBlock,
				)
				a.result.StringEncryption.Detected = true
			}
		}
	}
}

// isRepeatPattern checks if data is a simple repeat pattern
func isRepeatPattern(data []byte) bool {
	if len(data) < 4 {
		return false
	}

	// Check for 1-byte repeat
	allSame := true
	first := data[0]
	for _, b := range data[1:] {
		if b != first {
			allSame = false
			break
		}
	}
	if allSame {
		return true
	}

	// Check for 2-byte repeat
	if len(data) >= 4 {
		pattern := data[:2]
		isRepeat := true
		for i := 2; i < len(data)-1; i += 2 {
			if data[i] != pattern[0] || data[i+1] != pattern[1] {
				isRepeat = false
				break
			}
		}
		if isRepeat {
			return true
		}
	}

	// Check for 4-byte repeat
	if len(data) >= 8 {
		pattern := data[:4]
		isRepeat := true
		for i := 4; i < len(data)-3; i += 4 {
			match := true
			for j := 0; j < 4; j++ {
				if data[i+j] != pattern[j] {
					match = false
					break
				}
			}
			if !match {
				isRepeat = false
				break
			}
		}
		if isRepeat {
			return true
		}
	}

	return false
}

// detectEncryptionPatterns looks for common encryption algorithm patterns
func (a *Analyzer) detectEncryptionPatterns() {
	d := a.elf.DynInfo
	if d == nil || d.StrTab == 0 {
		return
	}

	// Check for crypto library imports
	cryptoPatterns := []string{
		"AES",
		"DES",
		"RSA",
		"SHA",
		"MD5",
		"encrypt",
		"decrypt",
		"cipher",
		"PKCS",
		"openssl",
		"EVP_",
		"crypto",
		"mbedtls",
		"boringssl",
	}

	offset := a.elf.VAddrToOffset(d.StrTab)
	if offset >= uint64(len(a.elf.Data)) {
		return
	}
	end := offset + d.StrTabSize
	if end > uint64(len(a.elf.Data)) {
		end = uint64(len(a.elf.Data))
	}
	strtab := string(a.elf.Data[offset:end])

	for _, pattern := range cryptoPatterns {
		if containsIgnoreCase(strtab, pattern) {
			a.addNote("Crypto library reference found: %s", pattern)
		}
	}

	// Check for AES S-box (common constant in AES implementations)
	// First bytes of AES S-box: 0x63 0x7c 0x77 0x7b 0xf2 0x6b 0x6f 0xc5
	aesSbox := []byte{0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5}
	if containsBytes(a.elf.Data, aesSbox) {
		a.addNote("AES S-box constant detected - likely AES implementation")
		a.result.StringEncryption.Detected = true
	}

	// Check for RC4 state array initialization pattern
	// This is harder to detect statically

	// Check for XOR decryption loop patterns
	// Common in simple string encryption
	a.detectXORPatterns()
}

// containsIgnoreCase checks if s contains substr (case insensitive)
func containsIgnoreCase(s, substr string) bool {
	sLower := toLower(s)
	substrLower := toLower(substr)
	return indexOf(sLower, substrLower) >= 0
}

// toLower converts string to lowercase (simple ASCII)
func toLower(s string) string {
	result := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			result[i] = c + 32
		} else {
			result[i] = c
		}
	}
	return string(result)
}

// indexOf finds substring in string
func indexOf(s, substr string) int {
	if len(substr) > len(s) {
		return -1
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		match := true
		for j := 0; j < len(substr); j++ {
			if s[i+j] != substr[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// containsBytes checks if data contains pattern
func containsBytes(data, pattern []byte) bool {
	if len(pattern) > len(data) {
		return false
	}
	for i := 0; i <= len(data)-len(pattern); i++ {
		match := true
		for j := 0; j < len(pattern); j++ {
			if data[i+j] != pattern[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// detectXORPatterns looks for common XOR decryption patterns
func (a *Analyzer) detectXORPatterns() {
	// XOR instructions are common, but a loop that XORs with a constant
	// or incrementing key is suspicious

	// This is a heuristic check - real detection needs disassembly
	// We look for patterns like:
	// - Multiple XOR instructions near each other
	// - XOR with same register (common clearing pattern - not suspicious)

	// For x86/x64: XOR is 0x31, 0x33, 0x35 etc.
	// For ARM: EOR instruction

	// For now, just note if we find high-entropy data that could be XOR encrypted
	// Real XOR encrypted data has predictable patterns when we know the key
}
