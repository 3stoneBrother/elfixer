# ELFixer

一个用于修复和分析 ELF/SO 文件的工具。

## 功能特性

- 从 PT_DYNAMIC 重建 Section Header
- 修复内存 dump 文件
- 修复重定位表和符号表
- 支持 ELF32 和 ELF64 格式

## 使用方法

```bash
elfixer [command]
```

### 可用命令

| 命令 | 描述 |
|------|------|
| `analyze` | 分析 ELF 文件的安全特性和保护措施 |
| `extract` | 提取嵌入的 ELF 文件 |
| `fix` | 修复 ELF 文件 |
| `info` | 显示 ELF 文件信息 |
| `report` | 生成分析报告 |
| `script` | 生成逆向工程工具的分析脚本 |
| `completion` | 生成指定 shell 的自动补全脚本 |
| `help` | 显示命令帮助 |

### 全局参数

| 参数 | 描述 |
|------|------|
| `-d, --debug` | 启用调试输出 |
| `-v, --verbose` | 启用详细输出 |
| `-h, --help` | 显示帮助信息 |

### 使用示例

```bash
# 修复损坏的 ELF 文件
elfixer fix input.so -o output.so

# 分析安全特性
elfixer analyze target.so

# 生成 IDA 脚本
elfixer script --ida target.so

# 显示 ELF 信息
elfixer info target.so
```

## 编译

编译当前平台版本：

```bash
go build -trimpath -ldflags="-s -w" -o elfixer ./cmd/elfixer
```

### 跨平台编译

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

## 许可证

MIT License
