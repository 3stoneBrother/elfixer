package elf

// ELF Magic
var ELFMagic = []byte{0x7f, 'E', 'L', 'F'}

// ELF Class (32-bit or 64-bit)
const (
	ELFCLASSNONE = 0
	ELFCLASS32   = 1
	ELFCLASS64   = 2
)

// ELF Data encoding (endianness)
const (
	ELFDATANONE = 0
	ELFDATA2LSB = 1 // Little endian
	ELFDATA2MSB = 2 // Big endian
)

// ELF Type
const (
	ET_NONE   = 0
	ET_REL    = 1
	ET_EXEC   = 2
	ET_DYN    = 3
	ET_CORE   = 4
	ET_LOPROC = 0xff00
	ET_HIPROC = 0xffff
)

// ELF Machine
const (
	EM_NONE        = 0
	EM_386         = 3
	EM_ARM         = 40
	EM_X86_64      = 62
	EM_AARCH64     = 183
	EM_MIPS        = 8
	EM_MIPS_RS3_LE = 10
)

// Program Header Type
const (
	PT_NULL         = 0
	PT_LOAD         = 1
	PT_DYNAMIC      = 2
	PT_INTERP       = 3
	PT_NOTE         = 4
	PT_SHLIB        = 5
	PT_PHDR         = 6
	PT_TLS          = 7
	PT_GNU_EH_FRAME = 0x6474e550
	PT_GNU_STACK    = 0x6474e551
	PT_GNU_RELRO    = 0x6474e552
	PT_ARM_EXIDX    = 0x70000001
	PT_LOPROC       = 0x70000000
	PT_HIPROC       = 0x7fffffff
)

// Program Header Flags
const (
	PF_X = 0x1
	PF_W = 0x2
	PF_R = 0x4
)

// Section Header Type
const (
	SHT_NULL          = 0
	SHT_PROGBITS      = 1
	SHT_SYMTAB        = 2
	SHT_STRTAB        = 3
	SHT_RELA          = 4
	SHT_HASH          = 5
	SHT_DYNAMIC       = 6
	SHT_NOTE          = 7
	SHT_NOBITS        = 8
	SHT_REL           = 9
	SHT_SHLIB         = 10
	SHT_DYNSYM        = 11
	SHT_INIT_ARRAY    = 14
	SHT_FINI_ARRAY    = 15
	SHT_PREINIT_ARRAY = 16
	SHT_GROUP         = 17
	SHT_SYMTAB_SHNDX  = 18
	SHT_GNU_HASH      = 0x6ffffff6
	SHT_GNU_VERDEF    = 0x6ffffffd
	SHT_GNU_VERNEED   = 0x6ffffffe
	SHT_GNU_VERSYM    = 0x6fffffff
	SHT_ARM_EXIDX     = 0x70000001
	SHT_ARM_ATTRIBUTES = 0x70000003
	SHT_LOPROC        = 0x70000000
	SHT_HIPROC        = 0x7fffffff
)

// Section Header Flags
const (
	SHF_WRITE            = 0x1
	SHF_ALLOC            = 0x2
	SHF_EXECINSTR        = 0x4
	SHF_MERGE            = 0x10
	SHF_STRINGS          = 0x20
	SHF_INFO_LINK        = 0x40
	SHF_LINK_ORDER       = 0x80
	SHF_OS_NONCONFORMING = 0x100
	SHF_GROUP            = 0x200
	SHF_TLS              = 0x400
)

// Dynamic Tags
const (
	DT_NULL            = 0
	DT_NEEDED          = 1
	DT_PLTRELSZ        = 2
	DT_PLTGOT          = 3
	DT_HASH            = 4
	DT_STRTAB          = 5
	DT_SYMTAB          = 6
	DT_RELA            = 7
	DT_RELASZ          = 8
	DT_RELAENT         = 9
	DT_STRSZ           = 10
	DT_SYMENT          = 11
	DT_INIT            = 12
	DT_FINI            = 13
	DT_SONAME          = 14
	DT_RPATH           = 15
	DT_SYMBOLIC        = 16
	DT_REL             = 17
	DT_RELSZ           = 18
	DT_RELENT          = 19
	DT_PLTREL          = 20
	DT_DEBUG           = 21
	DT_TEXTREL         = 22
	DT_JMPREL          = 23
	DT_BIND_NOW        = 24
	DT_INIT_ARRAY      = 25
	DT_FINI_ARRAY      = 26
	DT_INIT_ARRAYSZ    = 27
	DT_FINI_ARRAYSZ    = 28
	DT_RUNPATH         = 29
	DT_FLAGS           = 30
	DT_PREINIT_ARRAY   = 32
	DT_PREINIT_ARRAYSZ = 33
	DT_FLAGS_1         = 0x6ffffffb
	DT_GNU_HASH        = 0x6ffffef5
	DT_VERSYM          = 0x6ffffff0
	DT_VERNEED         = 0x6ffffffe
	DT_VERNEEDNUM      = 0x6fffffff
	DT_VERDEF          = 0x6ffffffc
	DT_VERDEFNUM       = 0x6ffffffd

	// MIPS specific
	DT_MIPS_RLD_MAP       = 0x70000016
	DT_MIPS_RLD_VERSION   = 0x70000001
	DT_MIPS_FLAGS         = 0x70000005
	DT_MIPS_BASE_ADDRESS  = 0x70000006
	DT_MIPS_UNREFEXTNO    = 0x70000012
	DT_MIPS_SYMTABNO      = 0x70000011
	DT_MIPS_LOCAL_GOTNO   = 0x7000000a
	DT_MIPS_GOTSYM        = 0x70000013
)

// Dynamic Flags
const (
	DF_ORIGIN     = 0x1
	DF_SYMBOLIC   = 0x2
	DF_TEXTREL    = 0x4
	DF_BIND_NOW   = 0x8
	DF_STATIC_TLS = 0x10
)

// Relocation Types - ARM32
const (
	R_ARM_NONE        = 0
	R_ARM_PC24        = 1
	R_ARM_ABS32       = 2
	R_ARM_REL32       = 3
	R_ARM_COPY        = 20
	R_ARM_GLOB_DAT    = 21
	R_ARM_JUMP_SLOT   = 22
	R_ARM_RELATIVE    = 23
	R_ARM_TLS_DTPMOD32 = 17
	R_ARM_TLS_DTPOFF32 = 18
	R_ARM_TLS_TPOFF32  = 19
)

// Relocation Types - ARM64
const (
	R_AARCH64_NONE        = 0
	R_AARCH64_ABS64       = 257
	R_AARCH64_COPY        = 1024
	R_AARCH64_GLOB_DAT    = 1025
	R_AARCH64_JUMP_SLOT   = 1026
	R_AARCH64_RELATIVE    = 1027
	R_AARCH64_TLS_DTPMOD  = 1028
	R_AARCH64_TLS_DTPREL  = 1029
	R_AARCH64_TLS_TPREL   = 1030
)

// Relocation Types - x86
const (
	R_386_NONE      = 0
	R_386_32        = 1
	R_386_PC32      = 2
	R_386_GOT32     = 3
	R_386_PLT32     = 4
	R_386_COPY      = 5
	R_386_GLOB_DAT  = 6
	R_386_JUMP_SLOT = 7
	R_386_RELATIVE  = 8
)

// Relocation Types - x86_64
const (
	R_X86_64_NONE      = 0
	R_X86_64_64        = 1
	R_X86_64_PC32      = 2
	R_X86_64_GOT32     = 3
	R_X86_64_PLT32     = 4
	R_X86_64_COPY      = 5
	R_X86_64_GLOB_DAT  = 6
	R_X86_64_JUMP_SLOT = 7
	R_X86_64_RELATIVE  = 8
)

// Symbol Binding
const (
	STB_LOCAL  = 0
	STB_GLOBAL = 1
	STB_WEAK   = 2
)

// Symbol Type
const (
	STT_NOTYPE  = 0
	STT_OBJECT  = 1
	STT_FUNC    = 2
	STT_SECTION = 3
	STT_FILE    = 4
	STT_COMMON  = 5
	STT_TLS     = 6
)

// ELF32 Header
type Elf32_Ehdr struct {
	E_ident     [16]byte
	E_type      uint16
	E_machine   uint16
	E_version   uint32
	E_entry     uint32
	E_phoff     uint32
	E_shoff     uint32
	E_flags     uint32
	E_ehsize    uint16
	E_phentsize uint16
	E_phnum     uint16
	E_shentsize uint16
	E_shnum     uint16
	E_shstrndx  uint16
}

// ELF64 Header
type Elf64_Ehdr struct {
	E_ident     [16]byte
	E_type      uint16
	E_machine   uint16
	E_version   uint32
	E_entry     uint64
	E_phoff     uint64
	E_shoff     uint64
	E_flags     uint32
	E_ehsize    uint16
	E_phentsize uint16
	E_phnum     uint16
	E_shentsize uint16
	E_shnum     uint16
	E_shstrndx  uint16
}

// ELF32 Program Header
type Elf32_Phdr struct {
	P_type   uint32
	P_offset uint32
	P_vaddr  uint32
	P_paddr  uint32
	P_filesz uint32
	P_memsz  uint32
	P_flags  uint32
	P_align  uint32
}

// ELF64 Program Header
type Elf64_Phdr struct {
	P_type   uint32
	P_flags  uint32
	P_offset uint64
	P_vaddr  uint64
	P_paddr  uint64
	P_filesz uint64
	P_memsz  uint64
	P_align  uint64
}

// ELF32 Section Header
type Elf32_Shdr struct {
	Sh_name      uint32
	Sh_type      uint32
	Sh_flags     uint32
	Sh_addr      uint32
	Sh_offset    uint32
	Sh_size      uint32
	Sh_link      uint32
	Sh_info      uint32
	Sh_addralign uint32
	Sh_entsize   uint32
}

// ELF64 Section Header
type Elf64_Shdr struct {
	Sh_name      uint32
	Sh_type      uint32
	Sh_flags     uint64
	Sh_addr      uint64
	Sh_offset    uint64
	Sh_size      uint64
	Sh_link      uint32
	Sh_info      uint32
	Sh_addralign uint64
	Sh_entsize   uint64
}

// ELF32 Dynamic Entry
type Elf32_Dyn struct {
	D_tag int32
	D_val uint32
}

// ELF64 Dynamic Entry
type Elf64_Dyn struct {
	D_tag int64
	D_val uint64
}

// ELF32 Symbol
type Elf32_Sym struct {
	St_name  uint32
	St_value uint32
	St_size  uint32
	St_info  uint8
	St_other uint8
	St_shndx uint16
}

// ELF64 Symbol
type Elf64_Sym struct {
	St_name  uint32
	St_info  uint8
	St_other uint8
	St_shndx uint16
	St_value uint64
	St_size  uint64
}

// ELF32 Relocation (without addend)
type Elf32_Rel struct {
	R_offset uint32
	R_info   uint32
}

// ELF32 Relocation (with addend)
type Elf32_Rela struct {
	R_offset uint32
	R_info   uint32
	R_addend int32
}

// ELF64 Relocation (without addend)
type Elf64_Rel struct {
	R_offset uint64
	R_info   uint64
}

// ELF64 Relocation (with addend)
type Elf64_Rela struct {
	R_offset uint64
	R_info   uint64
	R_addend int64
}

// Helper functions for relocation info
func ELF32_R_SYM(info uint32) uint32  { return info >> 8 }
func ELF32_R_TYPE(info uint32) uint32 { return info & 0xff }
func ELF32_R_INFO(sym, typ uint32) uint32 { return (sym << 8) | (typ & 0xff) }

func ELF64_R_SYM(info uint64) uint64  { return info >> 32 }
func ELF64_R_TYPE(info uint64) uint64 { return info & 0xffffffff }
func ELF64_R_INFO(sym, typ uint64) uint64 { return (sym << 32) | typ }

// Helper functions for symbol info
func ELF_ST_BIND(info uint8) uint8 { return info >> 4 }
func ELF_ST_TYPE(info uint8) uint8 { return info & 0xf }
func ELF_ST_INFO(bind, typ uint8) uint8 { return (bind << 4) | (typ & 0xf) }

// Generic ELF File representation
type ELFFile struct {
	// Raw data
	Data []byte

	// Basic info
	Is64Bit    bool
	IsLittleEndian bool
	Machine    uint16

	// Headers (one will be nil based on Is64Bit)
	Ehdr32 *Elf32_Ehdr
	Ehdr64 *Elf64_Ehdr

	// Program Headers
	Phdrs32 []Elf32_Phdr
	Phdrs64 []Elf64_Phdr

	// Section Headers (may be empty for memory dumps)
	Shdrs32 []Elf32_Shdr
	Shdrs64 []Elf64_Shdr

	// Dynamic entries
	Dyns32 []Elf32_Dyn
	Dyns64 []Elf64_Dyn

	// Parsed dynamic info
	DynInfo *DynamicInfo

	// Load segments info
	LoadBias   uint64
	MinLoad    uint64
	MaxLoad    uint64
	LoadSegments []LoadSegment
}

// Dynamic section parsed info
type DynamicInfo struct {
	// String table
	StrTab     uint64
	StrTabSize uint64

	// Symbol table
	SymTab     uint64
	SymEnt     uint64

	// Hash tables
	Hash       uint64
	GnuHash    uint64
	NBucket    uint32
	NChain     uint32

	// GNU hash parsed info
	GnuHashNBuckets   uint32
	GnuHashSymOffset  uint32
	GnuHashBloomSize  uint32
	GnuHashSymCount   uint64

	// Relocations
	Rel        uint64
	RelSize    uint64
	RelEnt     uint64
	Rela       uint64
	RelaSize   uint64
	RelaEnt    uint64
	JmpRel     uint64
	PltRelSize uint64
	PltRelType uint64

	// PLT/GOT
	PltGot     uint64

	// Init/Fini
	Init          uint64
	Fini          uint64
	InitArray     uint64
	InitArraySize uint64
	FiniArray     uint64
	FiniArraySize uint64
	PreinitArray     uint64
	PreinitArraySize uint64

	// Flags
	Flags      uint64
	Flags1     uint64
	HasTextRel bool
	HasSymbolic bool
	BindNow    bool

	// SONAME
	SoName     uint64

	// RPATH/RUNPATH
	RPath      uint64
	RunPath    uint64

	// Needed libraries
	Needed     []uint64

	// Version info
	VerSym     uint64
	VerNeed    uint64
	VerNeedNum uint64
	VerDef     uint64
	VerDefNum  uint64

	// MIPS specific
	MipsSymTabNo   uint64
	MipsLocalGotNo uint64
	MipsGotsym     uint64
}

// Load segment info
type LoadSegment struct {
	Offset uint64
	VAddr  uint64
	PAddr  uint64
	FileSz uint64
	MemSz  uint64
	Flags  uint32
	Align  uint64
}

// Section info for reconstruction
type SectionInfo struct {
	Name      string
	Type      uint32
	Flags     uint64
	Addr      uint64
	Offset    uint64
	Size      uint64
	Link      uint32
	Info      uint32
	AddrAlign uint64
	EntSize   uint64
}

// Standard section names
const (
	SecNameNull         = ""
	SecNameDynSym       = ".dynsym"
	SecNameDynStr       = ".dynstr"
	SecNameHash         = ".hash"
	SecNameGnuHash      = ".gnu.hash"
	SecNameRelDyn       = ".rel.dyn"
	SecNameRelaDyn      = ".rela.dyn"
	SecNameRelPlt       = ".rel.plt"
	SecNameRelaPlt      = ".rela.plt"
	SecNamePlt          = ".plt"
	SecNameInit         = ".init"
	SecNameFini         = ".fini"
	SecNameText         = ".text"
	SecNameRodata       = ".rodata"
	SecNameArmExidx     = ".ARM.exidx"
	SecNameArmExtab     = ".ARM.extab"
	SecNameInitArray    = ".init_array"
	SecNameFiniArray    = ".fini_array"
	SecNamePreinitArray = ".preinit_array"
	SecNameDynamic      = ".dynamic"
	SecNameGot          = ".got"
	SecNameGotPlt       = ".got.plt"
	SecNameData         = ".data"
	SecNameBss          = ".bss"
	SecNameShStrTab     = ".shstrtab"
	SecNameGnuVersion   = ".gnu.version"
	SecNameGnuVersionR  = ".gnu.version_r"
	SecNameGnuVersionD  = ".gnu.version_d"
)
