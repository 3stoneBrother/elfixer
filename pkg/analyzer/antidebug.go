package analyzer

import (
	"bytes"
)

// Anti-debug technique signatures
var antiDebugSignatures = []struct {
	Name        string
	Type        string
	Patterns    [][]byte
	Description string
}{
	// ptrace-based detection
	{
		Name:        "ptrace self-attach",
		Type:        "ptrace",
		Patterns:    [][]byte{[]byte("ptrace")},
		Description: "Uses ptrace to detect debugger attachment",
	},
	// /proc/self/status check
	{
		Name:        "/proc/self/status check",
		Type:        "proc",
		Patterns:    [][]byte{[]byte("/proc/self/status"), []byte("TracerPid")},
		Description: "Reads /proc/self/status to check TracerPid",
	},
	// /proc/self/maps check
	{
		Name:        "/proc/self/maps check",
		Type:        "proc",
		Patterns:    [][]byte{[]byte("/proc/self/maps")},
		Description: "Reads /proc/self/maps to detect memory injection",
	},
	// /proc/self/cmdline check
	{
		Name:        "/proc/self/cmdline check",
		Type:        "proc",
		Patterns:    [][]byte{[]byte("/proc/self/cmdline")},
		Description: "Checks process command line",
	},
	// /proc/self/fd check
	{
		Name:        "/proc/self/fd check",
		Type:        "proc",
		Patterns:    [][]byte{[]byte("/proc/self/fd")},
		Description: "Enumerates open file descriptors",
	},
	// Timing-based detection
	{
		Name:        "timing check",
		Type:        "timing",
		Patterns:    [][]byte{[]byte("clock_gettime"), []byte("gettimeofday")},
		Description: "Uses timing functions for debugger detection",
	},
	// inotify monitoring
	{
		Name:        "inotify monitoring",
		Type:        "inotify",
		Patterns:    [][]byte{[]byte("inotify_init"), []byte("inotify_add_watch")},
		Description: "Uses inotify to monitor file changes",
	},
	// Debug port detection
	{
		Name:        "debug port check",
		Type:        "port",
		Patterns:    [][]byte{[]byte("23946"), []byte(":23946")}, // Default Frida port
		Description: "Checks for common debugger ports",
	},
	// Signal handler manipulation
	{
		Name:        "signal handler",
		Type:        "signal",
		Patterns:    [][]byte{[]byte("SIGTRAP"), []byte("SIGSTOP")},
		Description: "Manipulates signal handlers to detect debugging",
	},
	// Parent process check
	{
		Name:        "parent process check",
		Type:        "proc",
		Patterns:    [][]byte{[]byte("getppid")},
		Description: "Checks parent process ID",
	},
	// Breakpoint detection
	{
		Name:        "breakpoint detection",
		Type:        "breakpoint",
		Patterns:    [][]byte{[]byte{0xCC}}, // INT3 instruction
		Description: "Scans for software breakpoints",
	},
	// Thread enumeration
	{
		Name:        "thread enumeration",
		Type:        "thread",
		Patterns:    [][]byte{[]byte("/proc/self/task")},
		Description: "Enumerates threads to detect injected threads",
	},
	// LD_PRELOAD detection
	{
		Name:        "LD_PRELOAD detection",
		Type:        "env",
		Patterns:    [][]byte{[]byte("LD_PRELOAD"), []byte("LD_LIBRARY_PATH")},
		Description: "Checks environment for library injection",
	},
	// Android-specific: debuggable flag
	{
		Name:        "debuggable check",
		Type:        "android",
		Patterns:    [][]byte{[]byte("ro.debuggable"), []byte("ro.secure")},
		Description: "Checks Android system properties",
	},
	// fork-based detection
	{
		Name:        "fork detection",
		Type:        "fork",
		Patterns:    [][]byte{[]byte("fork")},
		Description: "Uses fork to detect ptrace attachment",
	},
}

// analyzeAntiDebug detects anti-debugging techniques
func (a *Analyzer) analyzeAntiDebug() {
	var techniques []AntiDebugTechnique
	riskScore := 0

	// Check for anti-debug patterns
	for _, sig := range antiDebugSignatures {
		matchCount := 0
		var matchAddr uint64

		for _, pattern := range sig.Patterns {
			idx := bytes.Index(a.elf.Data, pattern)
			if idx >= 0 {
				matchCount++
				if matchAddr == 0 {
					matchAddr = uint64(idx)
				}
			}
		}

		if matchCount > 0 {
			confidence := matchCount * 30
			if confidence > 100 {
				confidence = 100
			}

			// Adjust confidence based on technique type
			switch sig.Type {
			case "ptrace":
				confidence += 20 // ptrace is a strong indicator
			case "proc":
				if matchCount > 1 {
					confidence += 10 // Multiple /proc checks
				}
			}

			if confidence > 100 {
				confidence = 100
			}

			tech := AntiDebugTechnique{
				Name:        sig.Name,
				Type:        sig.Type,
				Address:     matchAddr,
				Confidence:  confidence,
				Description: sig.Description,
			}
			techniques = append(techniques, tech)

			// Add to risk score
			switch sig.Type {
			case "ptrace":
				riskScore += 30
			case "proc":
				riskScore += 20
			case "timing":
				riskScore += 15
			default:
				riskScore += 10
			}
		}
	}

	// Check for specific anti-debug code patterns
	a.detectAntiDebugCodePatterns(&techniques, &riskScore)

	if len(techniques) > 0 {
		a.result.AntiDebug.Detected = true
		a.result.AntiDebug.Techniques = techniques

		// Determine risk level
		if riskScore >= 80 {
			a.result.AntiDebug.RiskLevel = "High"
			a.result.AntiDebug.Description = "Multiple sophisticated anti-debug techniques detected"
		} else if riskScore >= 40 {
			a.result.AntiDebug.RiskLevel = "Medium"
			a.result.AntiDebug.Description = "Some anti-debug protection present"
		} else {
			a.result.AntiDebug.RiskLevel = "Low"
			a.result.AntiDebug.Description = "Basic anti-debug checks detected"
		}
	}
}

// detectAntiDebugCodePatterns looks for specific code patterns
func (a *Analyzer) detectAntiDebugCodePatterns(techniques *[]AntiDebugTechnique, riskScore *int) {
	// Check for syscall-based ptrace detection
	// ARM: svc #0 with r7=26 (ptrace syscall)
	// x86: int 0x80 with eax=26 or syscall with rax=101

	// ARM32 ptrace syscall pattern: mov r7, #26; svc #0
	arm32PtracePattern := []byte{0x1a, 0x70, 0xa0, 0xe3, 0x00, 0x00, 0x00, 0xef}
	if bytes.Contains(a.elf.Data, arm32PtracePattern) {
		*techniques = append(*techniques, AntiDebugTechnique{
			Name:        "ARM32 ptrace syscall",
			Type:        "syscall",
			Confidence:  90,
			Description: "Direct ptrace syscall via svc instruction",
		})
		*riskScore += 35
	}

	// ARM64 ptrace syscall pattern (simplified)
	// mov x8, #117; svc #0
	if a.elf.Is64Bit && a.elf.Machine == 183 { // EM_AARCH64
		arm64SvcPattern := []byte{0x01, 0x00, 0x00, 0xd4} // svc #0
		if bytes.Contains(a.elf.Data, arm64SvcPattern) {
			// Check for x8 = 117 (ptrace) nearby
			arm64PtraceNum := []byte{0xe8, 0x0e, 0x80, 0xd2} // mov x8, #117
			if bytes.Contains(a.elf.Data, arm64PtraceNum) {
				*techniques = append(*techniques, AntiDebugTechnique{
					Name:        "ARM64 ptrace syscall",
					Type:        "syscall",
					Confidence:  90,
					Description: "Direct ptrace syscall via svc instruction",
				})
				*riskScore += 35
			}
		}
	}

	// x86_64 syscall pattern
	if a.elf.Is64Bit && a.elf.Machine == 62 { // EM_X86_64
		// syscall instruction: 0x0f 0x05
		syscallInstr := []byte{0x0f, 0x05}
		if bytes.Contains(a.elf.Data, syscallInstr) {
			// Check for mov rax, 101 (ptrace on x86_64)
			// This is a simplified check - full detection needs disassembly
			if bytes.Contains(a.elf.Data, []byte{0x48, 0xc7, 0xc0, 0x65, 0x00, 0x00, 0x00}) {
				*techniques = append(*techniques, AntiDebugTechnique{
					Name:        "x86_64 ptrace syscall",
					Type:        "syscall",
					Confidence:  85,
					Description: "Direct ptrace syscall via syscall instruction",
				})
				*riskScore += 35
			}
		}
	}

	// Check for self-modifying code patterns (high entropy in .text that changes)
	// This is hard to detect statically, but we can look for mprotect usage
	if bytes.Contains(a.elf.Data, []byte("mprotect")) {
		*techniques = append(*techniques, AntiDebugTechnique{
			Name:        "Memory protection manipulation",
			Type:        "memory",
			Confidence:  50,
			Description: "Uses mprotect - may be for self-modifying code or anti-tampering",
		})
		*riskScore += 15
	}

	// Check for exception-based anti-debug
	if bytes.Contains(a.elf.Data, []byte("sigaction")) &&
		(bytes.Contains(a.elf.Data, []byte("SIGTRAP")) ||
			bytes.Contains(a.elf.Data, []byte("SIGILL"))) {
		*techniques = append(*techniques, AntiDebugTechnique{
			Name:        "Exception-based detection",
			Type:        "exception",
			Confidence:  70,
			Description: "Installs signal handlers for anti-debug exceptions",
		})
		*riskScore += 25
	}
}
