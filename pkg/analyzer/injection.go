package analyzer

import (
	"bytes"
)

// analyzeInjection detects injection detection mechanisms
func (a *Analyzer) analyzeInjection() {
	a.detectFridaDetection()
	a.detectXposedDetection()
	a.detectAnomalies()
}

// Frida detection signatures
var fridaSignatures = [][]byte{
	[]byte("frida"),
	[]byte("FRIDA"),
	[]byte("frida-gadget"),
	[]byte("frida-agent"),
	[]byte("frida-server"),
	[]byte("libfrida"),
	[]byte("gum-js-loop"),
	[]byte("gmain"),
	[]byte("linjector"),
	[]byte("/data/local/tmp/frida"),
	[]byte("re.frida.server"),
	[]byte("frida:rpc"),
	[]byte("27042"), // Default Frida port
	[]byte("27043"),
}

// Xposed detection signatures
var xposedSignatures = [][]byte{
	[]byte("xposed"),
	[]byte("XposedBridge"),
	[]byte("XposedHelpers"),
	[]byte("XC_MethodHook"),
	[]byte("XC_MethodReplacement"),
	[]byte("de.robv.android.xposed"),
	[]byte("libxposed"),
	[]byte("XposedInstaller"),
	[]byte("EdXposed"),
	[]byte("LSPosed"),
	[]byte("/system/framework/XposedBridge.jar"),
}

// detectFridaDetection checks for Frida detection code
func (a *Analyzer) detectFridaDetection() {
	matchCount := 0

	for _, sig := range fridaSignatures {
		if bytes.Contains(a.elf.Data, sig) {
			matchCount++
		}
	}

	// Check for Frida-specific function hooks detection
	// Frida commonly hooks: open, read, pthread_create, dlopen
	hookTargets := [][]byte{
		[]byte("pthread_create"),
		[]byte("dlopen"),
		[]byte("dlsym"),
		[]byte("mmap"),
	}

	hookCount := 0
	for _, target := range hookTargets {
		if bytes.Contains(a.elf.Data, target) {
			hookCount++
		}
	}

	// Check for memory scanning patterns (common in Frida detection)
	memPatterns := [][]byte{
		[]byte("/proc/self/maps"),
		[]byte("/proc/self/mem"),
		[]byte("r-xp"), // Memory mapping permissions
	}

	memScanCount := 0
	for _, pattern := range memPatterns {
		if bytes.Contains(a.elf.Data, pattern) {
			memScanCount++
		}
	}

	// Frida detection is likely if:
	// 1. Direct Frida strings found, or
	// 2. Multiple memory scanning patterns + hook targets
	if matchCount > 0 {
		a.result.Injection.FridaDetected = true
		a.addNote("Frida detection strings found (%d matches)", matchCount)
	} else if memScanCount >= 2 && hookCount >= 3 {
		// Possible indirect Frida detection
		a.result.Injection.FridaDetected = true
		a.addNote("Possible Frida detection via memory scanning")
	}
}

// detectXposedDetection checks for Xposed detection code
func (a *Analyzer) detectXposedDetection() {
	matchCount := 0

	for _, sig := range xposedSignatures {
		if bytes.Contains(a.elf.Data, sig) {
			matchCount++
		}
	}

	// Check for stack trace analysis (common Xposed detection)
	stackPatterns := [][]byte{
		[]byte("getStackTrace"),
		[]byte("getStackTraceElement"),
		[]byte("de/robv/android/xposed"),
	}

	stackCount := 0
	for _, pattern := range stackPatterns {
		if bytes.Contains(a.elf.Data, pattern) {
			stackCount++
		}
	}

	// Check for class loading detection
	classPatterns := [][]byte{
		[]byte("loadClass"),
		[]byte("findLoadedClass"),
		[]byte("ClassLoader"),
	}

	classCount := 0
	for _, pattern := range classPatterns {
		if bytes.Contains(a.elf.Data, pattern) {
			classCount++
		}
	}

	if matchCount > 0 {
		a.result.Injection.XposedDetected = true
		a.addNote("Xposed detection strings found (%d matches)", matchCount)
	} else if stackCount > 0 && classCount >= 2 {
		// Possible indirect Xposed detection via stack analysis
		a.result.Injection.XposedDetected = true
		a.addNote("Possible Xposed detection via stack/class analysis")
	}
}

// detectAnomalies looks for injection-related anomalies
func (a *Analyzer) detectAnomalies() {
	// Check for GOT/PLT anomalies (will be more thorough in GOT analysis)
	a.checkGOTAnomalies()

	// Check for suspicious memory regions
	a.checkSuspiciousMemoryPatterns()

	// Check for root/su detection (often combined with injection detection)
	a.checkRootDetection()
}

// checkGOTAnomalies does a quick check for obvious GOT issues
func (a *Analyzer) checkGOTAnomalies() {
	d := a.elf.DynInfo
	if d == nil || d.PltGot == 0 {
		return
	}

	gotOffset := a.elf.VAddrToOffset(d.PltGot)
	if gotOffset >= uint64(len(a.elf.Data)) {
		return
	}

	// Check if GOT entries point outside the file
	order := a.elf.ByteOrder()
	entrySize := uint64(4)
	if a.elf.Is64Bit {
		entrySize = 8
	}

	// Check first few GOT entries
	for i := uint64(0); i < 10; i++ {
		entryOffset := gotOffset + i*entrySize
		if entryOffset+entrySize > uint64(len(a.elf.Data)) {
			break
		}

		var value uint64
		if a.elf.Is64Bit {
			value = order.Uint64(a.elf.Data[entryOffset:])
		} else {
			value = uint64(order.Uint32(a.elf.Data[entryOffset:]))
		}

		// Skip NULL entries
		if value == 0 {
			continue
		}

		// Check if value points to a suspicious location
		// This is a heuristic - more thorough analysis in analyzeGOTPLT
		if value > 0 && value < a.elf.MinLoad && value != 0 {
			// Might be pointing outside the module
			anomaly := InjectionAnomaly{
				Type:        "GOT anomaly",
				Address:     d.PltGot + i*entrySize,
				Description: "GOT entry points to suspicious address",
			}
			a.result.Injection.Anomalies = append(a.result.Injection.Anomalies, anomaly)
			break // Just flag one for now
		}
	}
}

// checkSuspiciousMemoryPatterns looks for suspicious patterns
func (a *Analyzer) checkSuspiciousMemoryPatterns() {
	// Check for inline hooks patterns
	// Common inline hook: JMP instruction followed by address

	// x86 JMP patterns
	jmpPatterns := [][]byte{
		{0xE9},             // JMP rel32
		{0xFF, 0x25},       // JMP [addr]
		{0x68},             // PUSH imm32 (often used in hooks)
	}

	for _, pattern := range jmpPatterns {
		// Count occurrences in executable segment
		count := bytes.Count(a.elf.Data, pattern)
		// High count might indicate hooks (this is very heuristic)
		_ = count // Just for reference, not actionable without more context
	}

	// Check for NOP sleds (common in shellcode/injection)
	nopSled := bytes.Repeat([]byte{0x90}, 16) // 16 consecutive NOPs
	if bytes.Contains(a.elf.Data, nopSled) {
		anomaly := InjectionAnomaly{
			Type:        "NOP sled",
			Address:     uint64(bytes.Index(a.elf.Data, nopSled)),
			Description: "Long NOP sled detected (possible shellcode)",
		}
		a.result.Injection.Anomalies = append(a.result.Injection.Anomalies, anomaly)
	}
}

// checkRootDetection checks for root/su detection
func (a *Analyzer) checkRootDetection() {
	rootPatterns := [][]byte{
		[]byte("/system/bin/su"),
		[]byte("/system/xbin/su"),
		[]byte("/sbin/su"),
		[]byte("/data/local/su"),
		[]byte("/data/local/xbin/su"),
		[]byte("com.noshufou.android.su"),
		[]byte("eu.chainfire.supersu"),
		[]byte("com.koushikdutta.superuser"),
		[]byte("com.topjohnwu.magisk"),
		[]byte("test-keys"),
		[]byte("ro.build.tags"),
	}

	matchCount := 0
	for _, pattern := range rootPatterns {
		if bytes.Contains(a.elf.Data, pattern) {
			matchCount++
		}
	}

	if matchCount >= 2 {
		anomaly := InjectionAnomaly{
			Type:        "Root detection",
			Address:     0,
			Description: "Root/SU detection patterns found",
		}
		a.result.Injection.Anomalies = append(a.result.Injection.Anomalies, anomaly)
	}
}
