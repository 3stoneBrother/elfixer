package analyzer

import (
	"bytes"
	"strings"

	"github.com/example/elfixer/pkg/elf"
)

// PackerSignature represents a packer detection signature
type PackerSignature struct {
	Name        string
	Type        string
	Patterns    [][]byte
	SectionName string
	SymbolName  string
	Description string
}

// Common packer signatures for Android SO files
var packerSignatures = []PackerSignature{
	// 360 Jiagu (360加固)
	{
		Name:        "360 Jiagu",
		Type:        "360",
		Patterns:    [][]byte{[]byte("libjiagu"), []byte("jiagu.dat"), []byte("360加固")},
		SectionName: ".jiagu",
		Description: "360 Mobile Security packer",
	},
	// Tencent Legu (腾讯乐固)
	{
		Name:        "Tencent Legu",
		Type:        "Tencent",
		Patterns:    [][]byte{[]byte("libshell"), []byte("libtprt"), []byte("libBugly"), []byte("legu")},
		SectionName: ".tencent",
		Description: "Tencent Legu packer",
	},
	// Bangbang (梆梆加固)
	{
		Name:        "Bangbang",
		Type:        "Bangbang",
		Patterns:    [][]byte{[]byte("libsecexe"), []byte("libDexHelper"), []byte("bangcle")},
		SectionName: ".bangcle",
		Description: "Bangbang Enterprise packer",
	},
	// iJiami (爱加密)
	{
		Name:        "iJiami",
		Type:        "iJiami",
		Patterns:    [][]byte{[]byte("libexec"), []byte("libexecmain"), []byte("ijiami")},
		Description: "iJiami packer",
	},
	// Nagain (娜迦)
	{
		Name:        "Nagain",
		Type:        "Nagain",
		Patterns:    [][]byte{[]byte("libchaosvmp"), []byte("libddog"), []byte("nagain")},
		Description: "Nagain packer",
	},
	// Baidu (百度加固)
	{
		Name:        "Baidu",
		Type:        "Baidu",
		Patterns:    [][]byte{[]byte("libbaiduprotect"), []byte("baiduprotect")},
		Description: "Baidu packer",
	},
	// APKProtect
	{
		Name:        "APKProtect",
		Type:        "APKProtect",
		Patterns:    [][]byte{[]byte("libAPKProtect"), []byte("apkprotect")},
		Description: "APKProtect packer",
	},
	// Alibaba (阿里聚安全)
	{
		Name:        "Alibaba",
		Type:        "Alibaba",
		Patterns:    [][]byte{[]byte("libmobisec"), []byte("alibaba"), []byte("aliprotect")},
		Description: "Alibaba security packer",
	},
	// Qihoo
	{
		Name:        "Qihoo",
		Type:        "Qihoo",
		Patterns:    [][]byte{[]byte("libprotectClass"), []byte("qihoo")},
		Description: "Qihoo packer",
	},
	// UPX
	{
		Name:        "UPX",
		Type:        "UPX",
		Patterns:    [][]byte{[]byte("UPX!"), []byte("UPX0"), []byte("UPX1"), []byte("UPX2")},
		Description: "UPX packer (generic)",
	},
	// Generic VMProtect patterns
	{
		Name:        "VMProtect",
		Type:        "VMProtect",
		Patterns:    [][]byte{[]byte(".vmp0"), []byte(".vmp1"), []byte("VMProtect")},
		SectionName: ".vmp",
		Description: "VMProtect virtualization packer",
	},
	// Themida
	{
		Name:        "Themida",
		Type:        "Themida",
		Patterns:    [][]byte{[]byte("Themida"), []byte(".themida")},
		Description: "Themida packer",
	},
}

// analyzePacker detects packer/protection in the ELF file
func (a *Analyzer) analyzePacker() {
	var detectedSignatures []string
	maxConfidence := 0
	var detectedPacker *PackerSignature

	// Search for patterns in the entire file
	for i := range packerSignatures {
		sig := &packerSignatures[i]
		confidence := a.matchPackerSignature(sig)
		if confidence > 0 {
			detectedSignatures = append(detectedSignatures, sig.Name)
			if confidence > maxConfidence {
				maxConfidence = confidence
				detectedPacker = sig
			}
		}
	}

	// Check for suspicious section names
	suspiciousSections := a.detectSuspiciousSections()
	if len(suspiciousSections) > 0 {
		for _, sec := range suspiciousSections {
			detectedSignatures = append(detectedSignatures, "Suspicious section: "+sec)
		}
		if maxConfidence < 30 {
			maxConfidence = 30
		}
	}

	// Check for entropy anomalies (high entropy .text section)
	if a.detectHighEntropyCode() {
		detectedSignatures = append(detectedSignatures, "High entropy code (possible encryption/packing)")
		if maxConfidence < 40 {
			maxConfidence = 40
		}
	}

	// Check for missing/stripped section headers with suspicious patterns
	if a.detectStrippedPacked() {
		detectedSignatures = append(detectedSignatures, "Stripped with suspicious patterns")
		if maxConfidence < 35 {
			maxConfidence = 35
		}
	}

	if len(detectedSignatures) > 0 {
		a.result.Packer.Detected = true
		a.result.Packer.Signatures = detectedSignatures
		a.result.Packer.Confidence = maxConfidence

		if detectedPacker != nil {
			a.result.Packer.PackerName = detectedPacker.Name
			a.result.Packer.PackerType = detectedPacker.Type
			a.result.Packer.Description = detectedPacker.Description
		} else {
			a.result.Packer.PackerName = "Unknown"
			a.result.Packer.PackerType = "Generic"
			a.result.Packer.Description = "Unknown packer or protection detected"
		}
	}
}

// matchPackerSignature checks if a packer signature matches
func (a *Analyzer) matchPackerSignature(sig *PackerSignature) int {
	confidence := 0

	// Check patterns in file data
	for _, pattern := range sig.Patterns {
		if bytes.Contains(a.elf.Data, pattern) {
			confidence += 30
		}
	}

	// Check section name in shstrtab or section headers
	if sig.SectionName != "" {
		sectionNames := a.getSectionNames()
		for _, name := range sectionNames {
			if strings.Contains(name, sig.SectionName) {
				confidence += 40
			}
		}
	}

	// Check symbol name in dynstr
	if sig.SymbolName != "" {
		d := a.elf.DynInfo
		if d != nil && d.StrTab != 0 && d.StrTabSize != 0 {
			offset := a.elf.VAddrToOffset(d.StrTab)
			if offset < uint64(len(a.elf.Data)) {
				end := offset + d.StrTabSize
				if end > uint64(len(a.elf.Data)) {
					end = uint64(len(a.elf.Data))
				}
				strtab := a.elf.Data[offset:end]
				if bytes.Contains(strtab, []byte(sig.SymbolName)) {
					confidence += 25
				}
			}
		}
	}

	// Cap confidence at 100
	if confidence > 100 {
		confidence = 100
	}

	return confidence
}

// getSectionNames extracts section names from shstrtab
func (a *Analyzer) getSectionNames() []string {
	var names []string

	// Get shstrtab index
	var shstrndx uint16
	var shstrtabOffset, shstrtabSize uint64

	if a.elf.Is64Bit {
		if a.elf.Ehdr64 == nil {
			return names
		}
		shstrndx = a.elf.Ehdr64.E_shstrndx
		if shstrndx == 0 || int(shstrndx) >= len(a.elf.Shdrs64) {
			return names
		}
		shdr := a.elf.Shdrs64[shstrndx]
		shstrtabOffset = shdr.Sh_offset
		shstrtabSize = shdr.Sh_size
	} else {
		if a.elf.Ehdr32 == nil {
			return names
		}
		shstrndx = a.elf.Ehdr32.E_shstrndx
		if shstrndx == 0 || int(shstrndx) >= len(a.elf.Shdrs32) {
			return names
		}
		shdr := a.elf.Shdrs32[shstrndx]
		shstrtabOffset = uint64(shdr.Sh_offset)
		shstrtabSize = uint64(shdr.Sh_size)
	}

	if shstrtabOffset == 0 || shstrtabSize == 0 {
		return names
	}

	if shstrtabOffset+shstrtabSize > uint64(len(a.elf.Data)) {
		return names
	}

	shstrtab := a.elf.Data[shstrtabOffset : shstrtabOffset+shstrtabSize]

	// Extract section names
	if a.elf.Is64Bit {
		for _, shdr := range a.elf.Shdrs64 {
			if shdr.Sh_name < uint32(len(shstrtab)) {
				name := extractString(shstrtab, shdr.Sh_name)
				if name != "" {
					names = append(names, name)
				}
			}
		}
	} else {
		for _, shdr := range a.elf.Shdrs32 {
			if shdr.Sh_name < uint32(len(shstrtab)) {
				name := extractString(shstrtab, shdr.Sh_name)
				if name != "" {
					names = append(names, name)
				}
			}
		}
	}

	return names
}

// extractString extracts a null-terminated string from data
func extractString(data []byte, offset uint32) string {
	if int(offset) >= len(data) {
		return ""
	}
	end := bytes.IndexByte(data[offset:], 0)
	if end == -1 {
		return string(data[offset:])
	}
	return string(data[offset : int(offset)+end])
}

// detectSuspiciousSections checks for suspicious section names
func (a *Analyzer) detectSuspiciousSections() []string {
	var suspicious []string

	suspiciousPatterns := []string{
		".pack", ".crypt", ".enc", ".protect", ".vmp",
		".upx", ".aspack", ".nsp", ".mpress",
	}

	sectionNames := a.getSectionNames()
	for _, secName := range sectionNames {
		name := strings.ToLower(secName)
		for _, pattern := range suspiciousPatterns {
			if strings.Contains(name, pattern) {
				suspicious = append(suspicious, secName)
				break
			}
		}
	}

	return suspicious
}

// detectHighEntropyCode checks for high entropy in code sections
func (a *Analyzer) detectHighEntropyCode() bool {
	// Find .text section or first executable segment
	var codeData []byte

	// Try to find .text section by looking at executable segments
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				offset := a.elf.VAddrToOffset(phdr.P_vaddr)
				size := phdr.P_filesz
				if size > 0x10000 {
					size = 0x10000 // Limit sample size
				}
				end := offset + size
				if offset < uint64(len(a.elf.Data)) && end <= uint64(len(a.elf.Data)) {
					codeData = a.elf.Data[offset:end]
				}
				break
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_LOAD && phdr.P_flags&elf.PF_X != 0 {
				offset := a.elf.VAddrToOffset(uint64(phdr.P_vaddr))
				size := uint64(phdr.P_filesz)
				if size > 0x10000 {
					size = 0x10000
				}
				end := offset + size
				if offset < uint64(len(a.elf.Data)) && end <= uint64(len(a.elf.Data)) {
					codeData = a.elf.Data[offset:end]
				}
				break
			}
		}
	}

	if len(codeData) < 256 {
		return false
	}

	entropy := calculateEntropy(codeData)
	// Normal code entropy is typically 5.0-6.5
	// Encrypted/packed code is usually > 7.0
	return entropy > 7.2
}

// detectStrippedPacked checks for stripped binary with packing indicators
func (a *Analyzer) detectStrippedPacked() bool {
	// Check if section headers are missing or minimal
	var sectionCount int
	if a.elf.Is64Bit {
		sectionCount = len(a.elf.Shdrs64)
	} else {
		sectionCount = len(a.elf.Shdrs32)
	}
	hasMinimalSections := sectionCount <= 3

	// Check for DT_INIT pointing to suspicious location
	d := a.elf.DynInfo
	if d != nil && d.Init != 0 {
		// Check if init function has high entropy
		offset := a.elf.VAddrToOffset(d.Init)
		if offset+256 <= uint64(len(a.elf.Data)) {
			initData := a.elf.Data[offset : offset+256]
			entropy := calculateEntropy(initData)
			if entropy > 7.0 && hasMinimalSections {
				return true
			}
		}
	}

	return false
}

// calculateEntropy calculates Shannon entropy of data
func calculateEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}

	var freq [256]int
	for _, b := range data {
		freq[b]++
	}

	var entropy float64
	size := float64(len(data))
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / size
			entropy -= p * log2(p)
		}
	}

	return entropy
}

// log2 calculates log base 2
func log2(x float64) float64 {
	if x <= 0 {
		return 0
	}
	// Using natural log: log2(x) = ln(x) / ln(2)
	// ln(2) ≈ 0.693147
	return ln(x) / 0.693147180559945
}

// ln calculates natural logarithm using Taylor series
func ln(x float64) float64 {
	if x <= 0 {
		return 0
	}
	if x == 1 {
		return 0
	}

	// Use the formula: ln(x) = 2 * sum((((x-1)/(x+1))^(2n+1)) / (2n+1))
	// This converges faster for x close to 1

	// First normalize x to be close to 1
	var adjust float64
	for x > 2 {
		x /= 2.718281828459045 // e
		adjust++
	}
	for x < 0.5 {
		x *= 2.718281828459045
		adjust--
	}

	// Now x is between 0.5 and 2
	y := (x - 1) / (x + 1)
	y2 := y * y

	result := y
	term := y
	for i := 1; i < 50; i++ {
		term *= y2
		delta := term / float64(2*i+1)
		result += delta
		if delta < 1e-15 && delta > -1e-15 {
			break
		}
	}

	return 2*result + adjust
}
