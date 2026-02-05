package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/example/elfixer/pkg/analyzer"
	"github.com/example/elfixer/pkg/elf"
	"github.com/example/elfixer/pkg/extractor"
	"github.com/example/elfixer/pkg/fixer"
	"github.com/example/elfixer/pkg/protector"
	"github.com/example/elfixer/pkg/reporter"
	"github.com/example/elfixer/pkg/scripts"
	"github.com/spf13/cobra"
)

var (
	// Global flags
	verbose bool
	debug   bool
	force   bool

	// Fix command flags
	outputFile string
	dumpBase   string

	// Analyze command flags
	deepAnalysis  bool
	skipPacker    bool
	skipJNI       bool
	skipAntiDebug bool

	// Report command flags
	reportFormat string
	reportOutput string

	// Extract command flags
	extractOutput string
	extractMinSize uint64
	extractAll    bool

	// Script command flags
	scriptType   string
	scriptOutput string

	// Protect command flags
	protectOutput   string
	protectLevel    string
	protectNoSec    bool
	protectCorrupt  bool
	protectRandName bool
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "elfixer",
		Short: "ELF file repair and analysis tool",
		Long: `ELFixer is a tool for repairing and analyzing ELF/SO files.
It supports:
- Section header reconstruction from PT_DYNAMIC
- Memory dump file repair
- Relocation and symbol table fixing
- ELF32 and ELF64 formats`,
	}

	// Global flags
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Enable verbose output")
	rootCmd.PersistentFlags().BoolVarP(&debug, "debug", "d", false, "Enable debug output")

	// Add subcommands
	rootCmd.AddCommand(newFixCmd())
	rootCmd.AddCommand(newInfoCmd())
	rootCmd.AddCommand(newAnalyzeCmd())
	rootCmd.AddCommand(newReportCmd())
	rootCmd.AddCommand(newExtractCmd())
	rootCmd.AddCommand(newScriptCmd())
	rootCmd.AddCommand(newProtectCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// newFixCmd creates the fix subcommand
func newFixCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fix <input>",
		Short: "Fix/repair an ELF file",
		Long: `Fix an ELF file by:
- Reconstructing section headers from dynamic segment
- Fixing program headers for memory dumps
- Rebasing addresses and pointers
- Fixing relocations and symbol table`,
		Args: cobra.ExactArgs(1),
		RunE: runFix,
	}

	cmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output file path (required)")
	cmd.Flags().StringVarP(&dumpBase, "memory", "m", "", "Memory dump base address (e.g., 0x7f000000)")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Force overwrite output file")
	cmd.MarkFlagRequired("output")

	return cmd
}

// newInfoCmd creates the info subcommand
func newInfoCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "info <input>",
		Short: "Display ELF file information",
		Long:  `Display detailed information about an ELF file including headers, sections, and dynamic info.`,
		Args:  cobra.ExactArgs(1),
		RunE:  runInfo,
	}

	return cmd
}

// newAnalyzeCmd creates the analyze subcommand
func newAnalyzeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "analyze <input>",
		Short: "Analyze ELF file for security features and protections",
		Long: `Analyze an ELF file to detect:
- Security features (RELRO, NX, PIE, Stack Canary, Fortify)
- Packer/protection detection (360, Tencent, Bangbang, UPX, etc.)
- JNI analysis (JNI_OnLoad, RegisterNatives, exported functions)
- Anti-debug techniques (ptrace, /proc checks, timing, etc.)
- Injection detection (Frida, Xposed detection code)
- GOT/PLT anomalies
- String encryption detection`,
		Args: cobra.ExactArgs(1),
		RunE: runAnalyze,
	}

	cmd.Flags().BoolVar(&deepAnalysis, "deep", false, "Perform deep analysis (slower but more thorough)")
	cmd.Flags().BoolVar(&skipPacker, "skip-packer", false, "Skip packer detection")
	cmd.Flags().BoolVar(&skipJNI, "skip-jni", false, "Skip JNI analysis")
	cmd.Flags().BoolVar(&skipAntiDebug, "skip-antidebug", false, "Skip anti-debug detection")

	return cmd
}

// runFix executes the fix command
func runFix(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	// Check if output file exists
	if !force {
		if _, err := os.Stat(outputFile); err == nil {
			return fmt.Errorf("output file already exists: %s (use -f to force overwrite)", outputFile)
		}
	}

	// Parse dump base address
	var base uint64
	if dumpBase != "" {
		var err error
		base, err = parseAddress(dumpBase)
		if err != nil {
			return fmt.Errorf("invalid memory base address: %w", err)
		}
	}

	if verbose {
		fmt.Printf("[*] Input file: %s\n", inputFile)
		fmt.Printf("[*] Output file: %s\n", outputFile)
		if base != 0 {
			fmt.Printf("[*] Memory dump base: 0x%x\n", base)
		}
	}

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	if verbose {
		printELFInfo(elfFile)
	}

	// Create fixer
	opts := &fixer.FixOptions{
		DumpBase:       base,
		Verbose:        verbose,
		Debug:          debug,
		FixRelocations: true,
		FixSymbols:     true,
	}

	f := fixer.NewFixer(elfFile, opts)

	// Perform fix
	output, err := f.Fix()
	if err != nil {
		return fmt.Errorf("fix failed: %w", err)
	}

	// Print warnings
	for _, warn := range f.GetWarnings() {
		fmt.Printf("[!] Warning: %s\n", warn)
	}

	// Write output
	if err := os.WriteFile(outputFile, output, 0644); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}

	fmt.Printf("[+] Fixed ELF written to: %s\n", outputFile)
	return nil
}

// runInfo executes the info command
func runInfo(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	printELFInfo(elfFile)
	printDetailedInfo(elfFile)

	return nil
}

// runAnalyze executes the analyze command
func runAnalyze(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	if verbose {
		fmt.Printf("[*] Analyzing: %s\n", inputFile)
	}

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	// Create analyzer with options
	opts := &analyzer.AnalyzeOptions{
		Verbose:       verbose,
		Deep:          deepAnalysis,
		SkipPacker:    skipPacker,
		SkipJNI:       skipJNI,
		SkipAntiDebug: skipAntiDebug,
	}

	a := analyzer.NewAnalyzer(elfFile, opts)

	// Perform analysis
	result, err := a.Analyze()
	if err != nil {
		return fmt.Errorf("analysis failed: %w", err)
	}

	// Set file path in result
	result.FilePath = inputFile

	// Print summary
	result.PrintSummary()

	return nil
}

// parseAddress parses a hex address string
func parseAddress(s string) (uint64, error) {
	s = strings.TrimPrefix(s, "0x")
	s = strings.TrimPrefix(s, "0X")
	return strconv.ParseUint(s, 16, 64)
}

// printELFInfo prints basic ELF information
func printELFInfo(e *elf.ELFFile) {
	fmt.Println("=== ELF Info ===")

	if e.Is64Bit {
		fmt.Println("Class:      ELF64")
	} else {
		fmt.Println("Class:      ELF32")
	}

	if e.IsLittleEndian {
		fmt.Println("Endian:     Little Endian")
	} else {
		fmt.Println("Endian:     Big Endian")
	}

	if e.Is64Bit {
		fmt.Printf("Type:       %s (0x%x)\n", getELFTypeName(e.Ehdr64.E_type), e.Ehdr64.E_type)
		fmt.Printf("Machine:    %s\n", elf.GetMachineName(e.Ehdr64.E_machine))
		fmt.Printf("Entry:      0x%x\n", e.Ehdr64.E_entry)
		fmt.Printf("PHDRs:      %d (offset 0x%x)\n", e.Ehdr64.E_phnum, e.Ehdr64.E_phoff)
		fmt.Printf("SHDRs:      %d (offset 0x%x)\n", e.Ehdr64.E_shnum, e.Ehdr64.E_shoff)
	} else {
		fmt.Printf("Type:       %s (0x%x)\n", getELFTypeName(e.Ehdr32.E_type), e.Ehdr32.E_type)
		fmt.Printf("Machine:    %s\n", elf.GetMachineName(e.Ehdr32.E_machine))
		fmt.Printf("Entry:      0x%x\n", e.Ehdr32.E_entry)
		fmt.Printf("PHDRs:      %d (offset 0x%x)\n", e.Ehdr32.E_phnum, e.Ehdr32.E_phoff)
		fmt.Printf("SHDRs:      %d (offset 0x%x)\n", e.Ehdr32.E_shnum, e.Ehdr32.E_shoff)
	}

	if e.LoadBias != 0 {
		fmt.Printf("Load Bias:  0x%x\n", e.LoadBias)
	}
	fmt.Println()
}

// getELFTypeName returns the name for an ELF type
func getELFTypeName(eType uint16) string {
	switch eType {
	case elf.ET_NONE:
		return "NONE"
	case elf.ET_REL:
		return "REL (Relocatable)"
	case elf.ET_EXEC:
		return "EXEC (Executable)"
	case elf.ET_DYN:
		return "DYN (Shared object)"
	case elf.ET_CORE:
		return "CORE"
	default:
		return "Unknown"
	}
}

// formatFlags formats program header flags
func formatFlags(flags uint32) string {
	result := ""
	if flags&elf.PF_R != 0 {
		result += "R"
	} else {
		result += " "
	}
	if flags&elf.PF_W != 0 {
		result += "W"
	} else {
		result += " "
	}
	if flags&elf.PF_X != 0 {
		result += "E"
	} else {
		result += " "
	}
	return result
}

// formatSectionFlags formats section flags
func formatSectionFlags(flags uint64) string {
	result := ""
	if flags&elf.SHF_WRITE != 0 {
		result += "W"
	}
	if flags&elf.SHF_ALLOC != 0 {
		result += "A"
	}
	if flags&elf.SHF_EXECINSTR != 0 {
		result += "X"
	}
	if result == "" {
		result = "   "
	}
	return result
}

// printDetailedInfo prints detailed ELF information
func printDetailedInfo(e *elf.ELFFile) {
	// Program headers
	fmt.Println("=== Program Headers ===")
	fmt.Println("  [Nr] Type          Offset     VirtAddr           FileSz     MemSz      Flg")
	if e.Is64Bit {
		for i, phdr := range e.Phdrs64 {
			flags := formatFlags(phdr.P_flags)
			fmt.Printf("  [%2d] %-13s 0x%08x 0x%016x 0x%08x 0x%08x %s\n",
				i, elf.GetProgramTypeName(phdr.P_type), phdr.P_offset, phdr.P_vaddr,
				phdr.P_filesz, phdr.P_memsz, flags)
		}
	} else {
		for i, phdr := range e.Phdrs32 {
			flags := formatFlags(phdr.P_flags)
			fmt.Printf("  [%2d] %-13s 0x%08x 0x%08x         0x%08x 0x%08x %s\n",
				i, elf.GetProgramTypeName(phdr.P_type), phdr.P_offset, phdr.P_vaddr,
				phdr.P_filesz, phdr.P_memsz, flags)
		}
	}
	fmt.Println()

	// Section headers
	if e.Is64Bit && len(e.Shdrs64) > 0 {
		fmt.Println("=== Section Headers ===")
		fmt.Println("  [Nr] Type          Addr               Offset     Size       ES Flg Lk")
		for i, shdr := range e.Shdrs64 {
			fmt.Printf("  [%2d] %-13s 0x%016x 0x%08x 0x%08x %2d %3s %2d\n",
				i, elf.GetSectionTypeName(shdr.Sh_type), shdr.Sh_addr, shdr.Sh_offset,
				shdr.Sh_size, shdr.Sh_entsize, formatSectionFlags(shdr.Sh_flags), shdr.Sh_link)
		}
		fmt.Println()
	} else if !e.Is64Bit && len(e.Shdrs32) > 0 {
		fmt.Println("=== Section Headers ===")
		fmt.Println("  [Nr] Type          Addr       Offset     Size       ES Flg Lk")
		for i, shdr := range e.Shdrs32 {
			fmt.Printf("  [%2d] %-13s 0x%08x 0x%08x 0x%08x %2d %3s %2d\n",
				i, elf.GetSectionTypeName(shdr.Sh_type), shdr.Sh_addr, shdr.Sh_offset,
				shdr.Sh_size, shdr.Sh_entsize, formatSectionFlags(uint64(shdr.Sh_flags)), shdr.Sh_link)
		}
		fmt.Println()
	}

	// Dynamic info
	if e.DynInfo != nil {
		fmt.Println("=== Dynamic Info ===")
		d := e.DynInfo
		if d.StrTab != 0 {
			fmt.Printf("  DT_STRTAB:        0x%x (size: 0x%x)\n", d.StrTab, d.StrTabSize)
		}
		if d.SymTab != 0 {
			fmt.Printf("  DT_SYMTAB:        0x%x\n", d.SymTab)
		}
		if d.Hash != 0 {
			fmt.Printf("  DT_HASH:          0x%x (nbucket: %d, nchain: %d)\n", d.Hash, d.NBucket, d.NChain)
		}
		if d.GnuHash != 0 {
			fmt.Printf("  DT_GNU_HASH:      0x%x\n", d.GnuHash)
		}
		if d.Rel != 0 {
			fmt.Printf("  DT_REL:           0x%x (size: 0x%x, entsize: %d)\n", d.Rel, d.RelSize, d.RelEnt)
		}
		if d.Rela != 0 {
			fmt.Printf("  DT_RELA:          0x%x (size: 0x%x, entsize: %d)\n", d.Rela, d.RelaSize, d.RelaEnt)
		}
		if d.JmpRel != 0 {
			fmt.Printf("  DT_JMPREL:        0x%x (size: 0x%x)\n", d.JmpRel, d.PltRelSize)
		}
		if d.PltGot != 0 {
			fmt.Printf("  DT_PLTGOT:        0x%x\n", d.PltGot)
		}
		if d.Init != 0 {
			fmt.Printf("  DT_INIT:          0x%x\n", d.Init)
		}
		if d.Fini != 0 {
			fmt.Printf("  DT_FINI:          0x%x\n", d.Fini)
		}
		if d.InitArray != 0 {
			fmt.Printf("  DT_INIT_ARRAY:    0x%x (size: 0x%x)\n", d.InitArray, d.InitArraySize)
		}
		if d.FiniArray != 0 {
			fmt.Printf("  DT_FINI_ARRAY:    0x%x (size: 0x%x)\n", d.FiniArray, d.FiniArraySize)
		}
		fmt.Println()
	}

	// Load segments
	if len(e.LoadSegments) > 0 {
		fmt.Println("=== Load Segments ===")
		for i, seg := range e.LoadSegments {
			fmt.Printf("  [%d] VAddr: 0x%x  Offset: 0x%x  FileSz: 0x%x  MemSz: 0x%x  Flags: 0x%x\n",
				i, seg.VAddr, seg.Offset, seg.FileSz, seg.MemSz, seg.Flags)
		}
		fmt.Println()
	}
}

// newReportCmd creates the report subcommand
func newReportCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "report <input>",
		Short: "Generate analysis report",
		Long: `Generate a detailed analysis report in JSON or Markdown format.
The report includes security features, packer detection, JNI analysis,
anti-debug techniques, and risk assessment.`,
		Args: cobra.ExactArgs(1),
		RunE: runReport,
	}

	cmd.Flags().StringVarP(&reportFormat, "format", "f", "markdown", "Report format: json, markdown")
	cmd.Flags().StringVarP(&reportOutput, "output", "o", "", "Output file (default: stdout or auto-generated)")

	return cmd
}

// newExtractCmd creates the extract subcommand
func newExtractCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "extract <input>",
		Short: "Extract embedded ELF files",
		Long: `Scan for and extract embedded ELF files from a binary.
Useful for unpacking nested ELF files or extracting payloads from packers.`,
		Args: cobra.ExactArgs(1),
		RunE: runExtract,
	}

	cmd.Flags().StringVarP(&extractOutput, "output", "o", "", "Output directory (default: current directory)")
	cmd.Flags().Uint64Var(&extractMinSize, "min-size", 1024, "Minimum size to consider as valid ELF")
	cmd.Flags().BoolVarP(&extractAll, "all", "a", false, "Extract all found ELFs (otherwise just list)")

	return cmd
}

// newScriptCmd creates the script subcommand
func newScriptCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "script <input>",
		Short: "Generate analysis scripts for reverse engineering tools",
		Long: `Generate helper scripts for various reverse engineering tools:
- ida:    IDA Python script with bookmarks and comments
- ghidra: Ghidra Java script for analysis
- frida:  Frida JavaScript script with hooks and anti-debug bypass
- readelf: readelf-compatible text output`,
		Args: cobra.ExactArgs(1),
		RunE: runScript,
	}

	cmd.Flags().StringVarP(&scriptType, "type", "t", "frida", "Script type: ida, ghidra, frida, readelf")
	cmd.Flags().StringVarP(&scriptOutput, "output", "o", "", "Output file (default: stdout)")

	return cmd
}

// runReport executes the report command
func runReport(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	if verbose {
		fmt.Printf("[*] Generating report for: %s\n", inputFile)
	}

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	// Analyze
	opts := &analyzer.AnalyzeOptions{
		Verbose: verbose,
		Deep:    deepAnalysis,
	}
	a := analyzer.NewAnalyzer(elfFile, opts)
	result, err := a.Analyze()
	if err != nil {
		return fmt.Errorf("analysis failed: %w", err)
	}
	result.FilePath = inputFile

	// Create reporter
	r := reporter.NewReporter(result, &reporter.ReportOptions{
		Verbose: verbose,
	})

	// Generate report
	switch strings.ToLower(reportFormat) {
	case "json":
		if reportOutput != "" {
			if err := r.ToJSONFile(reportOutput); err != nil {
				return fmt.Errorf("failed to write JSON report: %w", err)
			}
			fmt.Printf("[+] JSON report written to: %s\n", reportOutput)
		} else {
			data, err := r.ToJSON()
			if err != nil {
				return fmt.Errorf("failed to generate JSON report: %w", err)
			}
			fmt.Println(string(data))
		}

	case "markdown", "md":
		if reportOutput != "" {
			if err := r.ToMarkdownFile(reportOutput); err != nil {
				return fmt.Errorf("failed to write Markdown report: %w", err)
			}
			fmt.Printf("[+] Markdown report written to: %s\n", reportOutput)
		} else {
			fmt.Println(r.ToMarkdown())
		}

	default:
		return fmt.Errorf("unknown report format: %s (use json or markdown)", reportFormat)
	}

	return nil
}

// runExtract executes the extract command
func runExtract(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	if verbose {
		fmt.Printf("[*] Scanning for embedded ELFs in: %s\n", inputFile)
	}

	// Create extractor
	opts := &extractor.ExtractOptions{
		MinSize:   extractMinSize,
		MaxSize:   50 * 1024 * 1024,
		SkipFirst: true,
		Verbose:   verbose,
	}

	ext, err := extractor.NewExtractorFromFile(inputFile, opts)
	if err != nil {
		return fmt.Errorf("failed to create extractor: %w", err)
	}

	// Find embedded ELFs
	embedded, err := ext.FindEmbeddedELFs()
	if err != nil {
		return fmt.Errorf("failed to find embedded ELFs: %w", err)
	}

	if len(embedded) == 0 {
		fmt.Println("[*] No embedded ELF files found")
		return nil
	}

	fmt.Printf("[+] Found %d embedded ELF(s):\n", len(embedded))
	for i, emb := range embedded {
		fmt.Printf("  [%d] Offset: 0x%x  Size: 0x%x  Type: %s  Confidence: %d%%\n",
			i, emb.Offset, emb.Size, emb.Description, emb.Confidence)
	}

	// Extract if requested
	if extractAll {
		outputDir := extractOutput
		if outputDir == "" {
			outputDir = "."
		}

		fmt.Printf("\n[*] Extracting to: %s\n", outputDir)

		paths, err := ext.ExtractAll(outputDir)
		if err != nil {
			return fmt.Errorf("extraction failed: %w", err)
		}

		for _, path := range paths {
			fmt.Printf("[+] Extracted: %s\n", path)
		}
	} else {
		fmt.Println("\n[*] Use -a/--all to extract all embedded ELFs")
	}

	return nil
}

// runScript executes the script command
func runScript(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	if verbose {
		fmt.Printf("[*] Generating %s script for: %s\n", scriptType, inputFile)
	}

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	// Analyze
	opts := &analyzer.AnalyzeOptions{
		Verbose: verbose,
		Deep:    true, // Always deep for script generation
	}
	a := analyzer.NewAnalyzer(elfFile, opts)
	result, err := a.Analyze()
	if err != nil {
		return fmt.Errorf("analysis failed: %w", err)
	}
	result.FilePath = inputFile

	// Generate script
	gen := scripts.NewScriptGenerator(result)

	var output string
	var ext string

	switch strings.ToLower(scriptType) {
	case "ida":
		output = gen.GenerateIDAScript()
		ext = ".py"
	case "ghidra":
		output = gen.GenerateGhidraScript()
		ext = ".java"
	case "frida":
		output = gen.GenerateFridaScript()
		ext = ".js"
	case "readelf":
		output = gen.GenerateReadELFOutput()
		ext = ".txt"
	default:
		return fmt.Errorf("unknown script type: %s (use ida, ghidra, frida, or readelf)", scriptType)
	}

	// Output
	if scriptOutput != "" {
		if err := os.WriteFile(scriptOutput, []byte(output), 0644); err != nil {
			return fmt.Errorf("failed to write script: %w", err)
		}
		fmt.Printf("[+] %s script written to: %s\n", strings.ToUpper(scriptType), scriptOutput)
	} else if scriptOutput == "" && !verbose {
		// Auto-generate output filename
		baseName := filepath.Base(inputFile)
		outName := strings.TrimSuffix(baseName, filepath.Ext(baseName)) + "_" + scriptType + ext
		if err := os.WriteFile(outName, []byte(output), 0644); err != nil {
			return fmt.Errorf("failed to write script: %w", err)
		}
		fmt.Printf("[+] %s script written to: %s\n", strings.ToUpper(scriptType), outName)
	} else {
		fmt.Println(output)
	}

	return nil
}

// newProtectCmd creates the protect subcommand
func newProtectCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "protect <input>",
		Short: "Protect ELF file to make it harder to analyze",
		Long: `Protect an ELF file by applying anti-analysis techniques:
- Remove or corrupt section headers (most effective)
- Remove debug information and symbols
- Remove build-id and notes
- Randomize section names

The protected file remains fully executable because the kernel/linker
only uses program headers, not section headers.

Protection levels:
- minimal:    Remove section headers only
- standard:   Remove sections + debug info + symbols (default)
- aggressive: All above + add confusing entries`,
		Args: cobra.ExactArgs(1),
		RunE: runProtect,
	}

	cmd.Flags().StringVarP(&protectOutput, "output", "o", "", "Output file path (required)")
	cmd.Flags().StringVarP(&protectLevel, "level", "l", "standard", "Protection level: minimal, standard, aggressive")
	cmd.Flags().BoolVar(&protectNoSec, "no-section", false, "Remove section headers entirely")
	cmd.Flags().BoolVar(&protectCorrupt, "corrupt", false, "Corrupt section headers instead of removing")
	cmd.Flags().BoolVar(&protectRandName, "randomize", false, "Randomize section names")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Force overwrite output file")
	cmd.MarkFlagRequired("output")

	return cmd
}

// runProtect executes the protect command
func runProtect(cmd *cobra.Command, args []string) error {
	inputFile := args[0]

	// Check if output file exists
	if !force {
		if _, err := os.Stat(protectOutput); err == nil {
			return fmt.Errorf("output file already exists: %s (use -f to force overwrite)", protectOutput)
		}
	}

	if verbose {
		fmt.Printf("[*] Input file: %s\n", inputFile)
		fmt.Printf("[*] Output file: %s\n", protectOutput)
		fmt.Printf("[*] Protection level: %s\n", protectLevel)
	}

	// Read ELF file
	elfFile, err := elf.ReadFile(inputFile)
	if err != nil {
		return fmt.Errorf("failed to read ELF file: %w", err)
	}

	// Determine protection options
	var opts *protector.ProtectOptions

	switch strings.ToLower(protectLevel) {
	case "minimal":
		opts = protector.OptionsForLevel(protector.ProtectMinimal)
	case "standard":
		opts = protector.OptionsForLevel(protector.ProtectStandard)
	case "aggressive":
		opts = protector.OptionsForLevel(protector.ProtectAggressive)
	default:
		return fmt.Errorf("unknown protection level: %s (use minimal, standard, or aggressive)", protectLevel)
	}

	// Override with specific flags
	if protectNoSec {
		opts.RemoveSectionHeaders = true
		opts.CorruptSectionHeaders = false
		opts.RandomizeSectionNames = false
	}
	if protectCorrupt {
		opts.RemoveSectionHeaders = false
		opts.CorruptSectionHeaders = true
		opts.RandomizeSectionNames = false
	}
	if protectRandName {
		opts.RemoveSectionHeaders = false
		opts.CorruptSectionHeaders = false
		opts.RandomizeSectionNames = true
	}

	opts.Verbose = verbose

	// Create protector and apply protection
	p := protector.NewProtector(elfFile, opts)
	output, err := p.Protect()
	if err != nil {
		return fmt.Errorf("protection failed: %w", err)
	}

	// Write output
	if err := os.WriteFile(protectOutput, output, 0755); err != nil {
		return fmt.Errorf("failed to write output file: %w", err)
	}

	fmt.Printf("[+] Protected ELF written to: %s\n", protectOutput)
	fmt.Printf("[*] Original size: %d bytes\n", len(elfFile.Data))
	fmt.Printf("[*] Protected size: %d bytes\n", len(output))

	return nil
}
