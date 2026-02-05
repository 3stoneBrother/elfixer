package analyzer

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// AndroidInfo contains Android-specific analysis results
type AndroidInfo struct {
	// .note.android.ident
	HasAndroidIdent bool   `json:"has_android_ident"`
	AndroidSDK      int    `json:"android_sdk,omitempty"`
	AndroidNDK      string `json:"android_ndk,omitempty"`

	// API level detection
	MinAPILevel     int    `json:"min_api_level,omitempty"`
	TargetAPILevel  int    `json:"target_api_level,omitempty"`
	APILevelSource  string `json:"api_level_source,omitempty"`

	// ABI information
	ABI             string `json:"abi,omitempty"`
	IsThumb         bool   `json:"is_thumb,omitempty"`

	// Linker features
	LinkerNamespace bool   `json:"linker_namespace,omitempty"`
	HasDTRunpath    bool   `json:"has_dt_runpath,omitempty"`

	// Android-specific sections
	HasInitArray    bool   `json:"has_init_array"`
	HasFiniArray    bool   `json:"has_fini_array"`
	HasPreinitArray bool   `json:"has_preinit_array"`

	// Misc
	Notes           []AndroidNote `json:"notes,omitempty"`
}

// AndroidNote represents a note section entry
type AndroidNote struct {
	Name    string `json:"name"`
	Type    uint32 `json:"type"`
	Desc    string `json:"desc,omitempty"`
	RawData []byte `json:"-"`
}

// Android note types
const (
	NT_GNU_BUILD_ID = 3
	NT_ANDROID      = 1
)

// Android ABI strings
var androidABIMap = map[uint16]string{
	elf.EM_ARM:     "armeabi-v7a",
	elf.EM_AARCH64: "arm64-v8a",
	elf.EM_386:     "x86",
	elf.EM_X86_64:  "x86_64",
	elf.EM_MIPS:    "mips",
}

// analyzeAndroid performs Android-specific analysis
func (a *Analyzer) analyzeAndroid() *AndroidInfo {
	info := &AndroidInfo{}

	// Determine ABI from machine type
	info.ABI = a.getAndroidABI()

	// Check for Thumb mode on ARM
	if a.elf.Machine == elf.EM_ARM {
		info.IsThumb = a.detectThumbMode()
	}

	// Parse .note.android.ident
	a.parseAndroidNotes(info)

	// Detect API level from various sources
	a.detectAPILevel(info)

	// Check for Android-specific dynamic entries
	a.checkAndroidDynamic(info)

	// Check for init/fini arrays
	a.checkInitArrays(info)

	return info
}

// getAndroidABI returns the Android ABI string
func (a *Analyzer) getAndroidABI() string {
	if abi, ok := androidABIMap[a.elf.Machine]; ok {
		return abi
	}
	return fmt.Sprintf("unknown(%d)", a.elf.Machine)
}

// detectThumbMode checks if ARM code uses Thumb mode
func (a *Analyzer) detectThumbMode() bool {
	// Check entry point - Thumb functions have LSB set
	var entryPoint uint64
	if a.elf.Is64Bit {
		entryPoint = a.elf.Ehdr64.E_entry
	} else {
		entryPoint = uint64(a.elf.Ehdr32.E_entry)
	}

	return (entryPoint & 1) != 0
}

// parseAndroidNotes parses .note.android.ident and other note sections
func (a *Analyzer) parseAndroidNotes(info *AndroidInfo) {
	// Find NOTE program headers or sections
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_NOTE {
				a.parseNoteSegment(info, phdr.P_offset, phdr.P_filesz)
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_NOTE {
				a.parseNoteSegment(info, uint64(phdr.P_offset), uint64(phdr.P_filesz))
			}
		}
	}
}

// parseNoteSegment parses a NOTE segment
func (a *Analyzer) parseNoteSegment(info *AndroidInfo, offset, size uint64) {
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

		// Read name
		if pos+int(namesz) > len(data) {
			break
		}
		name := string(bytes.TrimRight(data[pos:pos+int(namesz)], "\x00"))
		pos += int(align4(uint64(namesz)))

		// Read desc
		if pos+int(descsz) > len(data) {
			break
		}
		desc := data[pos : pos+int(descsz)]
		pos += int(align4(uint64(descsz)))

		note := AndroidNote{
			Name:    name,
			Type:    noteType,
			RawData: desc,
		}

		// Parse specific note types
		if name == "Android" && noteType == NT_ANDROID {
			info.HasAndroidIdent = true
			a.parseAndroidIdent(info, desc)
		} else if name == "GNU" && noteType == NT_GNU_BUILD_ID {
			note.Desc = fmt.Sprintf("Build ID: %x", desc)
		}

		info.Notes = append(info.Notes, note)
	}
}

// parseAndroidIdent parses .note.android.ident content
func (a *Analyzer) parseAndroidIdent(info *AndroidInfo, desc []byte) {
	// Android ident format:
	// 4 bytes: API level
	// 4 bytes: NDK version (r-number)
	// remaining: NDK revision string

	if len(desc) < 4 {
		return
	}

	var apiLevel uint32
	if a.elf.IsLittleEndian {
		apiLevel = binary.LittleEndian.Uint32(desc[0:4])
	} else {
		apiLevel = binary.BigEndian.Uint32(desc[0:4])
	}

	info.AndroidSDK = int(apiLevel)
	info.MinAPILevel = int(apiLevel)
	info.APILevelSource = ".note.android.ident"

	// Parse NDK version if available
	if len(desc) >= 8 {
		var ndkVersion uint32
		if a.elf.IsLittleEndian {
			ndkVersion = binary.LittleEndian.Uint32(desc[4:8])
		} else {
			ndkVersion = binary.BigEndian.Uint32(desc[4:8])
		}

		if ndkVersion > 0 {
			info.AndroidNDK = fmt.Sprintf("r%d", ndkVersion)
		}
	}

	// Parse NDK revision string if available
	if len(desc) > 8 {
		ndkStr := string(bytes.TrimRight(desc[8:], "\x00"))
		if ndkStr != "" {
			info.AndroidNDK = ndkStr
		}
	}
}

// detectAPILevel tries to detect Android API level from various sources
func (a *Analyzer) detectAPILevel(info *AndroidInfo) {
	// If already detected from .note.android.ident, skip
	if info.MinAPILevel > 0 {
		return
	}

	// Try to detect from symbol usage
	apiLevel := a.detectAPIFromSymbols()
	if apiLevel > 0 {
		info.MinAPILevel = apiLevel
		info.APILevelSource = "symbol analysis"
	}

	// Try to detect from library dependencies
	depLevel := a.detectAPIFromDeps()
	if depLevel > info.MinAPILevel {
		info.MinAPILevel = depLevel
		info.APILevelSource = "library dependencies"
	}
}

// detectAPIFromSymbols detects API level from used symbols
func (a *Analyzer) detectAPIFromSymbols() int {
	d := a.elf.DynInfo
	if d == nil || d.StrTab == 0 {
		return 0
	}

	// Map of symbols to minimum API levels
	apiSymbols := map[string]int{
		// API 21+ (Android 5.0)
		"__cxa_thread_atexit": 21,
		"posix_spawn":         21,

		// API 23+ (Android 6.0)
		"getifaddrs":    23,
		"freeifaddrs":   23,
		"if_nameindex":  23,

		// API 24+ (Android 7.0)
		"preadv":        24,
		"pwritev":       24,
		"getauxval":     24,

		// API 26+ (Android 8.0)
		"preadv64":      26,
		"pwritev64":     26,

		// API 28+ (Android 9.0)
		"__cfi_check":   28,
		"__cfi_slowpath": 28,

		// API 29+ (Android 10)
		"android_fdsan_close_with_tag": 29,
		"android_fdsan_exchange_owner_tag": 29,

		// API 30+ (Android 11)
		"android_get_exported_namespace": 30,
	}

	maxAPI := 0

	// Check dynamic symbols for API markers
	strOffset := a.elf.VAddrToOffset(d.StrTab)
	if strOffset >= uint64(len(a.elf.Data)) {
		return 0
	}

	strtab := a.elf.Data[strOffset:]

	// Scan string table for API symbols
	for sym, api := range apiSymbols {
		if bytes.Contains(strtab, []byte(sym)) {
			if api > maxAPI {
				maxAPI = api
			}
		}
	}

	return maxAPI
}

// detectAPIFromDeps detects API level from library dependencies
func (a *Analyzer) detectAPIFromDeps() int {
	d := a.elf.DynInfo
	if d == nil || d.StrTab == 0 {
		return 0
	}

	// Libraries that indicate minimum API levels
	apiLibs := map[string]int{
		"libandroid_runtime.so": 1,
		"libmediandk.so":        21,
		"libcamera2ndk.so":      24,
		"libneuralnetworks.so":  27,
		"libvulkan.so":          24,
	}

	maxAPI := 0

	strOffset := a.elf.VAddrToOffset(d.StrTab)
	if strOffset >= uint64(len(a.elf.Data)) {
		return 0
	}

	strtab := a.elf.Data[strOffset:]

	for lib, api := range apiLibs {
		if bytes.Contains(strtab, []byte(lib)) {
			if api > maxAPI {
				maxAPI = api
			}
		}
	}

	return maxAPI
}

// checkAndroidDynamic checks for Android-specific dynamic entries
func (a *Analyzer) checkAndroidDynamic(info *AndroidInfo) {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	// Check DT_RUNPATH (API 24+)
	if d.RunPath != 0 {
		info.HasDTRunpath = true
		if info.MinAPILevel < 24 {
			info.MinAPILevel = 24
			info.APILevelSource = "DT_RUNPATH presence"
		}
	}

	// Check for linker namespace support indicators
	// Android 7.0+ has stricter linker namespace rules
	if d.Flags1 != 0 {
		// DF_1_GLOBAL, DF_1_NODELETE, etc. usage patterns
		info.LinkerNamespace = true
	}
}

// checkInitArrays checks for init/fini array sections
func (a *Analyzer) checkInitArrays(info *AndroidInfo) {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	// Check for INIT_ARRAY
	if d.InitArray != 0 && d.InitArraySize > 0 {
		info.HasInitArray = true
	}

	// Check for FINI_ARRAY
	if d.FiniArray != 0 && d.FiniArraySize > 0 {
		info.HasFiniArray = true
	}

	// Check for PREINIT_ARRAY (only valid in executables)
	if d.PreinitArray != 0 && d.PreinitArraySize > 0 {
		info.HasPreinitArray = true
	}
}

// align4 aligns a value to 4-byte boundary
func align4(v uint64) uint64 {
	return (v + 3) &^ 3
}
