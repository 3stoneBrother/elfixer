# ELFixer

A tool for repairing and analyzing ELF/SO files.

## Features

- Section header reconstruction from PT_DYNAMIC
- Memory dump file repair
- Relocation and symbol table fixing
- ELF32 and ELF64 formats support

## Usage

```bash
elfixer [command]
```

### Available Commands

| Command | Description |
|---------|-------------|
| `analyze` | Analyze ELF file for security features and protections |
| `extract` | Extract embedded ELF files |
| `fix` | Fix/repair an ELF file |
| `info` | Display ELF file information |
| `report` | Generate analysis report |
| `script` | Generate analysis scripts for reverse engineering tools |
| `completion` | Generate the autocompletion script for the specified shell |
| `help` | Help about any command |

### Global Flags

| Flag | Description |
|------|-------------|
| `-d, --debug` | Enable debug output |
| `-v, --verbose` | Enable verbose output |
| `-h, --help` | Help for elfixer |

### Examples

```bash
# Fix a corrupted ELF file
elfixer fix input.so -o output.so

# Analyze security features
elfixer analyze target.so

# Generate IDA script
elfixer script --ida target.so

# Display ELF information
elfixer info target.so
```

## Build

Build for current platform:

```bash
go build -trimpath -ldflags="-s -w" -o elfixer ./cmd/elfixer
```

### Cross-platform Build

```bash
# Linux amd64
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o elfixer-linux-amd64 ./cmd/elfixer

# Linux arm64
GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o elfixer-linux-arm64 ./cmd/elfixer

# macOS amd64
GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o elfixer-darwin-amd64 ./cmd/elfixer

# macOS arm64 (Apple Silicon)
GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o elfixer-darwin-arm64 ./cmd/elfixer

# Windows amd64
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o elfixer-windows-amd64.exe ./cmd/elfixer
```

### Build Flags

- `-trimpath`: Remove file system paths from the resulting binary
- `-ldflags="-s -w"`: Strip symbol table and debug information

## License

MIT License
