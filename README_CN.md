# ELFixer

一个用于修复和修补 ELF（可执行与可链接格式）二进制文件的工具。

## 功能特性

- 修复损坏的 ELF 头
- 为逆向分析修补 ELF 二进制文件
- 支持多种架构

## 编译

编译当前平台版本：

```bash
go build -trimpath -ldflags="-s -w" -o elfixer ./cmd/elfixer
```

### 跨平台编译

编译所有支持的平台：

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

### 编译参数说明

- `-trimpath`：移除二进制文件中的文件系统路径信息
- `-ldflags="-s -w"`：去除符号表和调试信息

## 使用方法

```bash
./elfixer <input_file> [options]
```

## 许可证

MIT License
