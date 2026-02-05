# ELFixer

A tool to fix and patch ELF (Executable and Linkable Format) binaries.

## Features

- Fix corrupted ELF headers
- Patch ELF binaries for analysis
- Support multiple architectures

## Build

Build for current platform:

```bash
go build -trimpath -ldflags="-s -w" -o elfixer ./cmd/elfixer
```

### Cross-platform Build

Build for all supported platforms:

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

## Usage

```bash
./elfixer <input_file> [options]
```

## License

MIT License
