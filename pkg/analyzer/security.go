package analyzer

import (
	"bytes"

	"github.com/example/elfixer/pkg/elf"
)

// analyzeSecurity detects security features in the ELF file
func (a *Analyzer) analyzeSecurity() {
	a.detectRELRO()
	a.detectStackCanary()
	a.detectNX()
	a.detectPIE()
	a.detectFortify()
	a.detectRPATH()
}

// detectRELRO checks for RELRO (Relocation Read-Only) protection
func (a *Analyzer) detectRELRO() {
	hasGnuRelro := false
	hasBindNow := false

	// Check for PT_GNU_RELRO segment
	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_GNU_RELRO {
				hasGnuRelro = true
				break
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_GNU_RELRO {
				hasGnuRelro = true
				break
			}
		}
	}

	// Check for DT_BIND_NOW or DT_FLAGS with DF_BIND_NOW
	d := a.elf.DynInfo
	if d != nil {
		if d.BindNow {
			hasBindNow = true
		}
		// Also check DT_FLAGS for DF_BIND_NOW (0x8)
		if d.Flags&0x8 != 0 {
			hasBindNow = true
		}
		// Check DT_FLAGS_1 for DF_1_NOW (0x1)
		if d.Flags1&0x1 != 0 {
			hasBindNow = true
		}
	}

	if hasGnuRelro && hasBindNow {
		a.result.Security.RELRO = "Full"
	} else if hasGnuRelro {
		a.result.Security.RELRO = "Partial"
	} else {
		a.result.Security.RELRO = "None"
	}
}

// detectStackCanary checks for stack canary protection
func (a *Analyzer) detectStackCanary() {
	// Look for __stack_chk_fail or __stack_chk_guard in dynamic symbols
	canarySymbols := []string{
		"__stack_chk_fail",
		"__stack_chk_guard",
		"__intel_security_cookie",
	}

	// Check in .dynstr for these strings
	d := a.elf.DynInfo
	if d != nil && d.StrTab != 0 && d.StrTabSize != 0 {
		offset := a.elf.VAddrToOffset(d.StrTab)
		if offset < uint64(len(a.elf.Data)) {
			end := offset + d.StrTabSize
			if end > uint64(len(a.elf.Data)) {
				end = uint64(len(a.elf.Data))
			}
			strtab := a.elf.Data[offset:end]
			for _, canary := range canarySymbols {
				if bytes.Contains(strtab, []byte(canary)) {
					a.result.Security.StackCanary = true
					return
				}
			}
		}
	}
}

// detectNX checks for NX (No-Execute) stack protection
func (a *Analyzer) detectNX() {
	// Look for PT_GNU_STACK segment
	// If present and PF_X flag is not set, NX is enabled
	// If not present, assume NX is enabled (modern default)

	hasGnuStack := false
	stackExecutable := false

	if a.elf.Is64Bit {
		for _, phdr := range a.elf.Phdrs64 {
			if phdr.P_type == elf.PT_GNU_STACK {
				hasGnuStack = true
				if phdr.P_flags&elf.PF_X != 0 {
					stackExecutable = true
				}
				break
			}
		}
	} else {
		for _, phdr := range a.elf.Phdrs32 {
			if phdr.P_type == elf.PT_GNU_STACK {
				hasGnuStack = true
				if phdr.P_flags&elf.PF_X != 0 {
					stackExecutable = true
				}
				break
			}
		}
	}

	// NX is enabled if:
	// 1. PT_GNU_STACK exists and doesn't have PF_X, or
	// 2. PT_GNU_STACK doesn't exist (modern kernels default to NX)
	if hasGnuStack {
		a.result.Security.NX = !stackExecutable
	} else {
		// No PT_GNU_STACK, assume NX enabled (modern default)
		a.result.Security.NX = true
		a.addNote("No PT_GNU_STACK segment, assuming NX enabled (kernel default)")
	}
}

// detectPIE checks for Position Independent Executable
func (a *Analyzer) detectPIE() {
	var eType uint16
	if a.elf.Is64Bit {
		eType = a.elf.Ehdr64.E_type
	} else {
		eType = a.elf.Ehdr32.E_type
	}

	// PIE executables are compiled as ET_DYN (shared object)
	// but have an entry point and are executable
	if eType == elf.ET_DYN {
		// Check if it has an entry point (to distinguish from pure shared library)
		var entryPoint uint64
		if a.elf.Is64Bit {
			entryPoint = a.elf.Ehdr64.E_entry
		} else {
			entryPoint = uint64(a.elf.Ehdr32.E_entry)
		}

		// Also check for DF_1_PIE flag in DT_FLAGS_1
		hasPIEFlag := false
		if a.elf.DynInfo != nil {
			// DF_1_PIE = 0x08000000
			if a.elf.DynInfo.Flags1&0x08000000 != 0 {
				hasPIEFlag = true
			}
		}

		// If it's ET_DYN with entry point, it's likely PIE or a shared library
		if entryPoint != 0 || hasPIEFlag {
			a.result.Security.PIE = true
		}
	} else if eType == elf.ET_EXEC {
		// Regular executable, not PIE
		a.result.Security.PIE = false
	}
}

// detectFortify checks for FORTIFY_SOURCE protection
func (a *Analyzer) detectFortify() {
	// Look for fortified function variants in dynamic symbols
	// These typically have "_chk" suffix
	fortifyFunctions := []string{
		"__sprintf_chk",
		"__snprintf_chk",
		"__vsprintf_chk",
		"__vsnprintf_chk",
		"__printf_chk",
		"__fprintf_chk",
		"__memcpy_chk",
		"__memmove_chk",
		"__memset_chk",
		"__strcpy_chk",
		"__strncpy_chk",
		"__strcat_chk",
		"__strncat_chk",
		"__gets_chk",
		"__read_chk",
		"__pread_chk",
		"__recv_chk",
		"__recvfrom_chk",
	}

	// Check in .dynstr
	d := a.elf.DynInfo
	if d != nil && d.StrTab != 0 && d.StrTabSize != 0 {
		offset := a.elf.VAddrToOffset(d.StrTab)
		if offset < uint64(len(a.elf.Data)) {
			end := offset + d.StrTabSize
			if end > uint64(len(a.elf.Data)) {
				end = uint64(len(a.elf.Data))
			}
			strtab := a.elf.Data[offset:end]

			// Check specific functions first
			for _, fortify := range fortifyFunctions {
				if bytes.Contains(strtab, []byte(fortify)) {
					a.result.Security.Fortify = true
					return
				}
			}

			// Quick check for "_chk" suffix pattern
			if bytes.Contains(strtab, []byte("_chk")) {
				a.result.Security.Fortify = true
			}
		}
	}
}

// detectRPATH checks for RPATH/RUNPATH
func (a *Analyzer) detectRPATH() {
	d := a.elf.DynInfo
	if d == nil {
		return
	}

	if d.RPath != 0 {
		a.result.Security.RPATH = true
		a.addWarning("RPATH is set - potential security issue (library hijacking)")
	}

	if d.RunPath != 0 {
		a.result.Security.RUNPATH = true
		// RUNPATH is slightly safer than RPATH but still a concern
		a.addNote("RUNPATH is set")
	}
}
