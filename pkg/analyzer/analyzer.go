package analyzer

import (
	"fmt"

	"github.com/example/elfixer/pkg/elf"
)

// AnalysisResult contains the complete analysis results
type AnalysisResult struct {
	// Basic info
	FilePath string
	FileSize int64
	Is64Bit  bool
	Machine  string
	Type     string

	// Security features
	Security SecurityInfo

	// Packer detection
	Packer PackerInfo

	// JNI analysis
	JNI JNIInfo

	// Anti-debug detection
	AntiDebug AntiDebugInfo

	// Injection detection
	Injection InjectionInfo

	// GOT/PLT analysis
	GOTPLT GOTPLTInfo

	// String encryption
	StringEncryption StringEncryptionInfo

	// Android-specific analysis
	Android *AndroidInfo

	// Debug information
	Debug *DebugInfo

	// Warnings and notes
	Warnings []string
	Notes    []string
}

// SecurityInfo contains security feature detection results
type SecurityInfo struct {
	RELRO       string // "Full", "Partial", "None"
	StackCanary bool
	NX          bool // No-Execute (stack)
	PIE         bool // Position Independent Executable
	Fortify     bool // Fortify Source
	RPATH       bool // Has RPATH/RUNPATH
	RUNPATH     bool
}

// PackerInfo contains packer detection results
type PackerInfo struct {
	Detected    bool
	PackerName  string
	PackerType  string // "360", "Tencent", "Bangbang", etc.
	Confidence  int    // 0-100
	Signatures  []string
	Description string
}

// JNIInfo contains JNI analysis results
type JNIInfo struct {
	HasJNIOnLoad      bool
	HasJNIOnUnload    bool
	JNIOnLoadAddr     uint64
	JNIOnUnloadAddr   uint64
	RegisterNatives   []RegisterNativeCall
	ExportedFunctions []JNIFunction
}

// RegisterNativeCall represents a detected RegisterNatives call
type RegisterNativeCall struct {
	CallAddr    uint64
	MethodCount int
	ClassName   string
}

// JNIFunction represents a JNI exported function
type JNIFunction struct {
	Name      string
	Address   uint64
	Signature string
}

// AntiDebugInfo contains anti-debug detection results
type AntiDebugInfo struct {
	Detected    bool
	Techniques  []AntiDebugTechnique
	RiskLevel   string // "Low", "Medium", "High"
	Description string
}

// AntiDebugTechnique represents a detected anti-debug technique
type AntiDebugTechnique struct {
	Name        string
	Type        string // "ptrace", "timing", "proc", etc.
	Address     uint64
	Confidence  int
	Description string
}

// InjectionInfo contains injection detection results
type InjectionInfo struct {
	FridaDetected  bool
	XposedDetected bool
	Anomalies      []InjectionAnomaly
}

// InjectionAnomaly represents a detected injection anomaly
type InjectionAnomaly struct {
	Type        string
	Address     uint64
	Description string
}

// GOTPLTInfo contains GOT/PLT analysis results
type GOTPLTInfo struct {
	GOTAddress      uint64
	GOTSize         uint64
	PLTAddress      uint64
	PLTSize         uint64
	ResolvedEntries int
	UnresolvedCount int
	AnomalousGOT    []GOTAnomaly
}

// GOTAnomaly represents an anomalous GOT entry
type GOTAnomaly struct {
	Index       int
	Address     uint64
	Value       uint64
	Expected    uint64
	Description string
}

// StringEncryptionInfo contains string encryption detection results
type StringEncryptionInfo struct {
	Detected       bool
	HighEntropyROData bool
	EntropyScore   float64
	SuspiciousBlocks []SuspiciousBlock
}

// SuspiciousBlock represents a suspicious data block
type SuspiciousBlock struct {
	Address  uint64
	Size     uint64
	Entropy  float64
	Reason   string
}

// Analyzer performs ELF file analysis
type Analyzer struct {
	elf    *elf.ELFFile
	result *AnalysisResult
	opts   *AnalyzeOptions
}

// AnalyzeOptions contains options for analysis
type AnalyzeOptions struct {
	Verbose       bool
	Deep          bool // Deep analysis (slower but more thorough)
	SkipPacker    bool
	SkipJNI       bool
	SkipAntiDebug bool
}

// DefaultAnalyzeOptions returns default analysis options
func DefaultAnalyzeOptions() *AnalyzeOptions {
	return &AnalyzeOptions{
		Verbose:       false,
		Deep:          false,
		SkipPacker:    false,
		SkipJNI:       false,
		SkipAntiDebug: false,
	}
}

// NewAnalyzer creates a new Analyzer
func NewAnalyzer(e *elf.ELFFile, opts *AnalyzeOptions) *Analyzer {
	if opts == nil {
		opts = DefaultAnalyzeOptions()
	}
	return &Analyzer{
		elf:    e,
		opts:   opts,
		result: &AnalysisResult{},
	}
}

// Analyze performs complete analysis
func (a *Analyzer) Analyze() (*AnalysisResult, error) {
	// Basic info
	a.analyzeBasicInfo()

	// Security features
	a.analyzeSecurity()

	// Packer detection
	if !a.opts.SkipPacker {
		a.analyzePacker()
	}

	// JNI analysis
	if !a.opts.SkipJNI {
		a.analyzeJNI()
	}

	// Anti-debug detection
	if !a.opts.SkipAntiDebug {
		a.analyzeAntiDebug()
	}

	// Injection detection
	a.analyzeInjection()

	// GOT/PLT analysis
	a.analyzeGOTPLT()

	// String encryption detection
	a.analyzeStringEncryption()

	// Android-specific analysis
	a.result.Android = a.analyzeAndroid()

	// Debug information analysis
	a.result.Debug = a.analyzeDebugInfo()

	return a.result, nil
}

// analyzeBasicInfo extracts basic ELF information
func (a *Analyzer) analyzeBasicInfo() {
	a.result.Is64Bit = a.elf.Is64Bit
	a.result.Machine = elf.GetMachineName(a.elf.Machine)

	var eType uint16
	if a.elf.Is64Bit {
		eType = a.elf.Ehdr64.E_type
	} else {
		eType = a.elf.Ehdr32.E_type
	}

	switch eType {
	case elf.ET_EXEC:
		a.result.Type = "Executable"
	case elf.ET_DYN:
		a.result.Type = "Shared Object"
	case elf.ET_REL:
		a.result.Type = "Relocatable"
	case elf.ET_CORE:
		a.result.Type = "Core Dump"
	default:
		a.result.Type = fmt.Sprintf("Unknown (0x%x)", eType)
	}

	a.result.FileSize = int64(len(a.elf.Data))
}

// addWarning adds a warning to the result
func (a *Analyzer) addWarning(format string, args ...any) {
	a.result.Warnings = append(a.result.Warnings, fmt.Sprintf(format, args...))
}

// addNote adds a note to the result
func (a *Analyzer) addNote(format string, args ...any) {
	a.result.Notes = append(a.result.Notes, fmt.Sprintf(format, args...))
}

// GetResult returns the analysis result
func (a *Analyzer) GetResult() *AnalysisResult {
	return a.result
}

// PrintSummary prints a summary of the analysis
func (r *AnalysisResult) PrintSummary() {
	fmt.Println("=== ELF Analysis Summary ===")
	fmt.Printf("File: %s\n", r.FilePath)
	fmt.Printf("Size: %d bytes\n", r.FileSize)
	fmt.Printf("Type: %s (%s)\n", r.Type, r.Machine)
	fmt.Println()

	// Security
	fmt.Println("=== Security Features ===")
	fmt.Printf("  RELRO:        %s\n", r.Security.RELRO)
	fmt.Printf("  Stack Canary: %v\n", r.Security.StackCanary)
	fmt.Printf("  NX:           %v\n", r.Security.NX)
	fmt.Printf("  PIE:          %v\n", r.Security.PIE)
	fmt.Printf("  Fortify:      %v\n", r.Security.Fortify)
	if r.Security.RPATH {
		fmt.Println("  [!] RPATH set (potential security issue)")
	}
	fmt.Println()

	// Packer
	if r.Packer.Detected {
		fmt.Println("=== Packer Detection ===")
		fmt.Printf("  Detected:    %s\n", r.Packer.PackerName)
		fmt.Printf("  Type:        %s\n", r.Packer.PackerType)
		fmt.Printf("  Confidence:  %d%%\n", r.Packer.Confidence)
		if r.Packer.Description != "" {
			fmt.Printf("  Description: %s\n", r.Packer.Description)
		}
		fmt.Println()
	}

	// JNI
	if r.JNI.HasJNIOnLoad || len(r.JNI.RegisterNatives) > 0 {
		fmt.Println("=== JNI Analysis ===")
		if r.JNI.HasJNIOnLoad {
			fmt.Printf("  JNI_OnLoad:   0x%x\n", r.JNI.JNIOnLoadAddr)
		}
		if r.JNI.HasJNIOnUnload {
			fmt.Printf("  JNI_OnUnload: 0x%x\n", r.JNI.JNIOnUnloadAddr)
		}
		if len(r.JNI.RegisterNatives) > 0 {
			fmt.Printf("  RegisterNatives calls: %d\n", len(r.JNI.RegisterNatives))
		}
		if len(r.JNI.ExportedFunctions) > 0 {
			fmt.Printf("  Exported JNI functions: %d\n", len(r.JNI.ExportedFunctions))
		}
		fmt.Println()
	}

	// Anti-debug
	if r.AntiDebug.Detected {
		fmt.Println("=== Anti-Debug Detection ===")
		fmt.Printf("  Risk Level: %s\n", r.AntiDebug.RiskLevel)
		fmt.Printf("  Techniques: %d detected\n", len(r.AntiDebug.Techniques))
		for _, t := range r.AntiDebug.Techniques {
			fmt.Printf("    - %s (%s) at 0x%x\n", t.Name, t.Type, t.Address)
		}
		fmt.Println()
	}

	// Injection
	if r.Injection.FridaDetected || r.Injection.XposedDetected || len(r.Injection.Anomalies) > 0 {
		fmt.Println("=== Injection Detection ===")
		if r.Injection.FridaDetected {
			fmt.Println("  [!] Frida detection code found")
		}
		if r.Injection.XposedDetected {
			fmt.Println("  [!] Xposed detection code found")
		}
		if len(r.Injection.Anomalies) > 0 {
			fmt.Printf("  Anomalies: %d detected\n", len(r.Injection.Anomalies))
		}
		fmt.Println()
	}

	// String encryption
	if r.StringEncryption.Detected {
		fmt.Println("=== String Encryption ===")
		fmt.Printf("  High entropy data: %v\n", r.StringEncryption.HighEntropyROData)
		fmt.Printf("  Entropy score: %.2f\n", r.StringEncryption.EntropyScore)
		if len(r.StringEncryption.SuspiciousBlocks) > 0 {
			fmt.Printf("  Suspicious blocks: %d\n", len(r.StringEncryption.SuspiciousBlocks))
		}
		fmt.Println()
	}

	// Android info
	if r.Android != nil && (r.Android.HasAndroidIdent || r.Android.MinAPILevel > 0) {
		fmt.Println("=== Android Info ===")
		fmt.Printf("  ABI: %s\n", r.Android.ABI)
		if r.Android.MinAPILevel > 0 {
			fmt.Printf("  Min API Level: %d (%s)\n", r.Android.MinAPILevel, r.Android.APILevelSource)
		}
		if r.Android.AndroidNDK != "" {
			fmt.Printf("  NDK: %s\n", r.Android.AndroidNDK)
		}
		if r.Android.HasInitArray {
			fmt.Println("  Has .init_array")
		}
		fmt.Println()
	}

	// Debug info
	if r.Debug != nil {
		fmt.Println("=== Debug Info ===")
		fmt.Printf("  Build ID: %v\n", r.Debug.HasBuildID)
		if r.Debug.HasBuildID {
			fmt.Printf("    ID: %s (%s)\n", r.Debug.BuildID, r.Debug.BuildIDType)
		}
		fmt.Printf("  Stripped: %v\n", r.Debug.Stripped)
		fmt.Printf("  Has DWARF: %v\n", r.Debug.HasDWARF)
		if r.Debug.HasDWARF && r.Debug.DWARFVersion > 0 {
			fmt.Printf("    DWARF Version: %d\n", r.Debug.DWARFVersion)
		}
		fmt.Printf("  Has GNU Hash: %v\n", r.Debug.HasGnuHash)
		fmt.Println()
	}

	// Warnings
	if len(r.Warnings) > 0 {
		fmt.Println("=== Warnings ===")
		for _, w := range r.Warnings {
			fmt.Printf("  [!] %s\n", w)
		}
		fmt.Println()
	}

	// Notes
	if len(r.Notes) > 0 {
		fmt.Println("=== Notes ===")
		for _, n := range r.Notes {
			fmt.Printf("  [*] %s\n", n)
		}
		fmt.Println()
	}
}
