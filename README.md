# File Locker - 高性能文件加密/解密工具

[![Go Version](https://img.shields.io/badge/Go-1.21+-blue.svg)](https://golang.org)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build](https://img.shields.io/badge/Build-Passing-brightgreen.svg)]()

对文件夹内所有文件进行递归加密/解密，工作池并发处理，适合海量文件的快速加密场景。

## 🔑 两种加密方式

| | 🔐 对称加密 | 🔑 非对称加密 (v1.1.0 新增) |
|---|---|---|
| **算法** | AES-256-GCM | RSA-OAEP 封装密钥 + AES-256-GCM 加密数据 |
| **加密** | `-key` / `-key-file` | `-pubkey` (公钥) |
| **解密** | 同一把密钥 | `-privkey` (私钥) |
| **密钥管理** | 加解密双方共享同一密钥 | 公钥可公开分发，私钥自己保管 |
| **典型场景** | 自己备份、加密自己的数据 | 他人向你投递加密文件、公钥分发 |
| **性能** | 最快 | 大文件相当；海量小文件解密稍慢 (见[性能](#-性能与调优)) |

## 目录

- [特性](#-特性)
- [安装](#-安装)
- [快速开始](#-快速开始)
- [使用指南](#-使用指南)
- [性能与调优](#-性能与调优)
- [安全说明](#-安全说明)
- [故障排除](#-故障排除)
- [开发与测试](#-开发与测试)
- [许可证](#-许可证)

## ✨ 特性

**加密能力**

- 🔐 AES-256-GCM 认证加密，防篡改；每文件唯一随机 Nonce
- 🔑 RSA-OAEP 混合加密：公钥加密、私钥解密，把公钥分发给他人即可让其加密文件，无需共享任何密钥
- 🗝️ `keygen` 一键生成 RSA 密钥对 (PEM 格式，兼容 OpenSSL，2048-8192 位)
- 🏷️ **文件类型过滤** (v1.2.0 新增)：`-types` 指定只处理某些扩展名 (可多个，如 `jpg,png,pdf`)，默认全部
- 🔁 向后兼容：对称加密文件格式不变，v1.0 的旧文件无需转换即可解密

**工程能力**

- ⚡ 工作池并发处理，自动利用多核 CPU
- 📁 递归遍历子目录；重复加密/解密自动跳过已处理文件 (幂等)
- 🛡️ 原子写入 (临时文件 + 重命名)，文件头魔数标识防误操作
- 🎯 支持 `-dry-run` 预览、密钥文件输入、详细进度与统计

## 📦 安装

### 方式一：下载预编译二进制 (推荐)

```bash
# Linux/macOS
curl -sSL https://github.com/yourusername/file-locker/releases/latest/download/file-locker_$(uname -s)_$(uname -m).tar.gz | tar xz
sudo mv file-locker /usr/local/bin/

# Windows (PowerShell)
Invoke-WebRequest -Uri "https://github.com/yourusername/file-locker/releases/latest/download/file-locker_Windows_x86_64.zip" -OutFile "file-locker.zip"
Expand-Archive file-locker.zip
# 将 file-locker.exe 添加到 PATH
```

### 方式二：从源码构建

```bash
git clone https://github.com/yourusername/file-locker.git
cd file-locker
make build    # 产物: ./file-locker
```

### 方式三：Go 安装

```bash
go install github.com/yourusername/file-locker@latest
```

## 🚀 快速开始

### 方式一：对称加密 (同一密钥加解密)

```bash
# 加密
file-locker lock -key "my-super-secret-key-123" /path/to/important-files

# 解密 (必须使用相同的密钥)
file-locker unlock -key "my-super-secret-key-123" /path/to/important-files
```

推荐用密钥文件代替命令行参数，避免密钥留在 shell 历史中：

```bash
echo "my-super-secret-key-123" > key.txt
file-locker lock -key-file key.txt /path/to/important-files
rm key.txt  # 使用后立即删除
```

### 按文件类型加密 (-types)

```bash
# 只加密 jpg、png、pdf，其他文件不动
file-locker lock -key "secret" -types jpg,png,pdf /path/to/mixed-folder

# 解密时使用相同的 -types 只解密这些类型 (也可以省略，会跳过未加密的文件)
file-locker unlock -key "secret" -types jpg,png,pdf /path/to/mixed-folder
```

扩展名不区分大小写 (`.jpg` 与 `.JPG` 等价)、可以带或不带前导点、自动去重；`-dry-run` 同样遵循过滤条件。

### 方式二：非对称加密 (公钥加密 / 私钥解密)

```bash
# 1. 生成密钥对: backup_private.pem (私钥，自己保管) 和 backup_public.pem (公钥，可分发给他人)
file-locker keygen -out backup

# 2. 加密: 只需要公钥
file-locker lock -pubkey backup_public.pem /path/to/important-files

# 3. 解密: 只需要私钥
file-locker unlock -privkey backup_private.pem /path/to/important-files
```

> 非对称加密采用混合方案：每个文件用一把随机 AES-256 数据密钥加密，该数据密钥再由 RSA 公钥封装。
> 因此文件大小不受 RSA 限制，大文件速度与对称加密相当 (详见[非对称加密开销](#非对称加密开销))。

### 预览模式 (不修改文件)

```bash
file-locker lock -key "secret" -dry-run /path/to/folder
file-locker unlock -key "secret" -dry-run /path/to/folder
file-locker lock -pubkey backup_public.pem -dry-run /path/to/folder
```

## 📖 使用指南

### 命令参考

#### `keygen` - 生成 RSA 密钥对

```bash
file-locker keygen [选项]

选项:
  -out string       输出文件前缀，生成 <前缀>_private.pem 和 <前缀>_public.pem (默认: file-locker-key)
  -bits int         RSA 密钥长度，2048-8192 (默认: 4096)
  -help             显示帮助
```

私钥文件权限为 `0600` (仅本人可读写)，已存在的文件不会被覆盖。

#### `lock` - 加密文件

```bash
file-locker lock [选项] <目录>

选项:
  -key string       对称加密密钥 (与 -key-file、-pubkey 三选一)
  -key-file string  从文件读取对称密钥 (与 -key、-pubkey 三选一)
  -pubkey string    RSA 公钥 PEM 文件，使用非对称加密 (与 -key、-key-file 三选一)
  -types string     只加密指定类型的文件，逗号分隔扩展名 (如 jpg,png,pdf；默认全部)
  -workers int      工作协程数 (默认: CPU 核心数)
  -dry-run          预览模式，不修改文件
  -force            跳过确认提示
  -help             显示帮助
```

#### `unlock` - 解密文件

```bash
file-locker unlock [选项] <目录>

选项:
  -key string       对称解密密钥 (与 -key-file、-privkey 三选一)
  -key-file string  从文件读取对称密钥 (与 -key、-privkey 三选一)
  -privkey string   RSA 私钥 PEM 文件，用于解密非对称加密的文件 (与 -key、-key-file 三选一)
  -types string     只解密指定类型的文件，逗号分隔扩展名 (如 jpg,png,pdf；默认全部)
  -workers int      工作协程数 (默认: CPU 核心数)
  -dry-run          预览模式，不修改文件
  -force            跳过确认提示
  -help             显示帮助
```

#### 其他命令

```bash
file-locker version   # 显示版本
file-locker help      # 显示帮助
```

> **混合目录**：同一目录下可以混用两种方式。`unlock` 会解密与当前密钥类型匹配的文件，不匹配的文件报错并保持原样
> (例如用 `-privkey` 解密时，对称加密的文件会提示 `file was encrypted with a symmetric key`)。
>
> **密钥格式**：公钥/私钥均使用标准 PEM，兼容 OpenSSL 生成的密钥 (PKCS#8/PKCS#1 私钥、PKIX/PKCS#1 公钥)。

### 密钥管理

#### 对称密钥

```bash
# 1. 生成强随机密钥并保存
openssl rand -base64 32 > master.key

# 2. 使用密钥文件加密 (推荐，避免密钥泄露到 shell 历史)
file-locker lock -key-file master.key /data/private

# 3. 备份密钥到安全位置 (密码管理器、离线存储、硬件安全模块)
# ⚠️ 丢失密钥 = 永久丢失数据！

# 4. 使用后清理
shred -u master.key  # Linux
srm master.key       # macOS
```

#### RSA 密钥对

```bash
# 1. 生成密钥对 (默认 4096 位；文件数量极多且在意解密速度时可选 2048 位)
file-locker keygen -out backup

# 2. 公钥可以放心分发: 任何人都能用它加密文件，但只有私钥持有者能解密
cp backup_public.pem /shared/keys/

# 3. 私钥文件权限为 0600，请存放在受控位置并离线备份
# ⚠️ 丢失私钥 = 永久丢失所有用它加密的数据！公钥丢失可以用私钥重新导出:
openssl pkey -in backup_private.pem -pubout -out backup_public.pem

# 4. 也可以直接使用 OpenSSL 生成的 RSA 密钥 (2048 位及以上)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out backup_private.pem
openssl pkey -in backup_private.pem -pubout -out backup_public.pem
```

> 私钥以未加密的 PKCS#8 PEM 保存，依赖文件系统权限保护；带口令的私钥 (`ENCRYPTED PRIVATE KEY`) 暂不支持，
> 需先解除口令: `openssl pkey -in encrypted.pem -out plain.pem`。

### 典型场景

#### 场景 1：备份前加密敏感数据

```bash
openssl rand -base64 32 > backup.key
file-locker lock -key-file backup.key ~/projects/secret-project
rclone copy ~/projects/secret-project remote:backups/secret-project   # 上传加密后的文件
file-locker unlock -key-file backup.key ~/projects/secret-project    # 解密恢复
```

#### 场景 2：共享加密文件给团队成员 (对称)

```bash
# 成员 A: 加密并分享密钥 (通过安全通道，如 GPG 加密发送)
file-locker lock -key-file team.key /shared/data
gpg -e -r memberB team.key

# 成员 B: 接收密钥并解密
gpg -d team.key.gpg > team.key
file-locker unlock -key-file team.key /shared/data
```

#### 场景 3：他人向你加密投递文件 (非对称，推荐)

对称加密需要双方共享同一个密钥，而非对称加密只需分发公钥——对方拿到公钥后能加密，却无法解密任何文件：

```bash
# 接收方: 生成密钥对，只把公钥发给对方
file-locker keygen -out inbox
# 把 inbox_public.pem 发给发送方 (公钥可以公开)，私钥自己保管

# 发送方: 用公钥加密后上传 (发送方自己也解不了)
file-locker lock -pubkey inbox_public.pem ~/reports/2026-12
rclone copy ~/reports/2026-12 remote:inbox/reports

# 接收方: 用私钥解密
file-locker unlock -privkey inbox_private.pem ~/reports/2026-12
```

#### 场景 4：CI/CD 流水线中保护构建产物

```yaml
# .gitlab-ci.yml 示例
stages:
  - build
  - encrypt
  - deploy

encrypt_artifacts:
  stage: encrypt
  script:
    - openssl rand -base64 32 > $CI_PROJECT_DIR/deploy.key
    - file-locker lock -key-file $CI_PROJECT_DIR/deploy.key $CI_PROJECT_DIR/build/
    - echo "DEPLOY_KEY=$(cat deploy.key | base64 -w0)" >> deploy.env
  artifacts:
    reports:
      dotenv: deploy.env
```

## ⚡ 性能与调优

### 并发与内存

```bash
# 大量小文件：增加工作协程数
file-locker lock -key "secret" -workers 32 /data/millions-of-files

# 目录里有多个大文件：降低并发，避免内存压力 (实测反而更快)
file-locker lock -pubkey backup_public.pem -workers 2 /data/large-files

# 网络存储/HDD：降低并发避免 IO 竞争
file-locker lock -key "secret" -workers 2 /mnt/nfs/data
```

每个文件会整体读入内存处理，**每个正在处理的文件约占其大小 2-3 倍的内存** (对称与非对称相同)，
峰值内存 ≈ `-workers` × 单文件大小 × 2-3。单个大文件默认并发即可 (同时只处理一个文件)，2GB 文件峰值约 4GB 内存。

### 非对称加密开销

非对称加密采用混合方案：文件内容由 AES-256-GCM 加密 (与对称模式完全相同)，RSA 只负责封装每个文件的 32 字节数据密钥。
因此 **RSA 的开销是每个文件固定一次、与文件大小无关**：

| RSA 密钥长度 | 加密 (公钥) | 解密 (私钥) |
|-------------|------------|------------|
| 2048 位     | ≈ 0.03 ms/文件 | ≈ 1.3 ms/文件 |
| 3072 位     | ≈ 0.09 ms/文件 | ≈ 2.8 ms/文件 |
| 4096 位     | ≈ 0.15 ms/文件 | ≈ 6.2 ms/文件 |

- **大文件**：RSA 开销可忽略，速度与对称加密相当
- **海量小文件**：加密与对称几乎无差别；解密时每个文件要做一次私钥运算，文件数极多时明显慢于对称。
  10 万个以上的小文件且在意解密时间，建议使用 `keygen -bits 2048`

### 实测数据 (Apple M1 8 核 / 16GB / SSD，默认 8 个工作协程)

| 场景 | 对称加密 | RSA-4096 | RSA-2048 |
|------|---------|----------|----------|
| 20,000 个 4KB 文件 - 加密 | 2.9s | 3.9s | 3.1s |
| 20,000 个 4KB 文件 - 解密 | 2.6s | 33.8s | 10.2s |
| 单个 2GB 文件 - 加密 | 5.8s | 5.0s | — |
| 单个 2GB 文件 - 解密 | 2.6s | 2.4s | — |

### 规模基准 (对称加密，MacBook Pro M2 / 16GB / SSD)

| 文件数量 | 总大小 | 工作协程 | 耗时 | 吞吐量 |
|---------|--------|---------|------|--------|
| 1,000   | 100 MB | 8       | 1.2s | 83 MB/s |
| 10,000  | 1 GB   | 8       | 11s  | 91 MB/s |
| 100,000 | 10 GB  | 16      | 105s | 95 MB/s |
| 1M      | 100 GB | 32      | 18min| 92 MB/s |

> 注：实际性能取决于存储介质 (SSD/HDD/网络)、文件大小分布、CPU 核心数

## 🔒 安全说明

### 加密细节

**对称加密 (文件格式 v1)**

- **算法**：AES-256-GCM (NIST 认证加密模式)
- **密钥派生**：SHA-256(user_key) → 32 字节密钥
- **Nonce**：每文件 96 位加密安全随机数
- **认证标签**：128 位 GCM 标签，防篡改
- **文件格式**：
  ```
  [Nonce:12][Magic:4="FLCK"][Ver:1=1][Reserved:3][Ciphertext...][AuthTag:16]
  ```

**非对称加密 (文件格式 v2，v1.1.0 新增)**

- **密钥封装**：RSA-OAEP (SHA-256 + MGF1-SHA-256)，密钥长度 2048-8192 位 (加密时拒绝 2048 位以下的公钥)
- **数据加密**：每个文件随机生成一把 32 字节数据密钥 (DEK)，由 AES-256-GCM 加密文件内容；DEK 由 RSA 公钥封装后写入文件头
- **安全属性**：加密只需公钥，解密只需私钥；私钥不匹配或文件被篡改时解密失败
- **文件格式**：
  ```
  [Nonce:12][Magic:4="FLCK"][Ver:1=2][EncKeyLen:2][Reserved:1][EncDataKey:EncKeyLen][Ciphertext...][AuthTag:16]
  ```
- **兼容性**：魔数与对称格式相同，`IsLockedFile` 对两种格式均有效；v1.0 及更早版本遇到 v2 文件会报 `unsupported file version`，不会改动文件

### 威胁模型

| 威胁 | 缓解措施 |
|------|----------|
| 密钥暴力破解 | 256 位密钥空间，计算不可行 |
| 密文篡改 | GCM 认证标签验证，篡改即报错 |
| 重放攻击 | 每文件唯一 Nonce |
| 密钥泄露(shell历史) | 支持 `-key-file` 从文件读取 |
| 部分写入损坏 | 原子写入 (临时文件 + rename) |
| 误解密非加密文件 | Magic bytes 验证 |
| 公钥泄露 | 公钥本就可公开，无法用于解密 |
| 私钥文件被窃取 | 私钥文件权限 0600；私钥以明文 PEM 保存，需依赖文件系统/磁盘加密保护 |
| 使用弱 RSA 密钥 | 加密时拒绝 2048 位以下的公钥 |
| 旧版本误操作新格式文件 | 旧版本报 `unsupported file version`，文件保持不变 |

### 限制与注意事项

⚠️ **重要警告**：

- **丢失密钥 = 数据永久丢失**，无任何后门或恢复机制 (对称密钥或 RSA 私钥均如此)
- 加密后文件**不可压缩**，备份存储会占用更多空间
- 不加密文件名、目录结构、元数据 (时间戳、权限等)
- 单个文件最大受限于可用内存 (需整文件读入内存，峰值约为文件大小的 2-3 倍)
- 不支持流式处理超大文件 (>可用内存)
- RSA 私钥以未加密 PEM 保存，不支持带口令的私钥文件
- 非对称加密文件 (格式 v2) 只能由本仓库 v1.1.0 及之后版本解密；更早的独立二进制 (提供 `genkey` 命令，文件头以 `02 02 02 00` 开头) 加密的文件，本版本无法识别或解密，请保留该二进制及其私钥

## 🐛 故障排除

### 常见错误

| 错误 | 原因 | 解决 |
|------|------|------|
| `invalid key: must be 32 bytes` | 密钥派生问题 | 确保使用相同的密钥字符串 |
| `decryption failed: wrong key` | 密钥错误或文件损坏 | 确认密钥正确，检查文件完整性 |
| `not a locked file` | 尝试解密未加密文件 | 文件未被加密，或已解密 |
| `already encrypted` | 重复加密 | 正常，使用 `-force` 跳过提示 |
| `file was encrypted with a public key` | 用 `-key`/`-key-file` 解密非对称加密的文件 | 改用 `unlock -privkey <私钥>` |
| `file was encrypted with a symmetric key` | 用 `-privkey` 解密对称加密的文件 | 改用 `unlock -key` / `-key-file` |
| `decryption failed` (非对称) | 私钥与加密时的公钥不匹配，或文件损坏 | 核对 `Public key fingerprint` 是否与加密时一致 |
| `invalid public key` / `invalid private key` | 密钥文件不是 RSA PEM，或私钥带口令 | 检查文件路径与格式；带口令的私钥先用 openssl 解除口令 |
| `RSA key too small` | 公钥不足 2048 位 | 重新生成 ≥2048 位的密钥对 |
| `file already exists (not overwriting)` | `keygen` 输出路径已有文件 | 换一个 `-out` 前缀，或先移走旧文件 |
| `permission denied` | 无读写权限 | `sudo` 或修复权限 `chmod -R u+rw` |

### 调试模式

```bash
# 启用详细日志
file-locker lock -key "secret" -workers 1 /data 2>&1 | tee debug.log

# 单文件测试
file-locker lock -key "secret" -dry-run /data/single-file.txt
```

## 🧪 开发与测试

### 环境要求

- Go 1.21+
- make (可选，用于构建脚本)

### 构建命令

```bash
# 标准构建 (更小: -s -w 去除符号表)
go build -ldflags="-s -w" -o file-locker .

# 交叉编译示例
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o file-locker_linux_amd64 .
GOOS=darwin GOARCH=arm64 go build -ldflags="-s -w" -o file-locker_darwin_arm64 .
GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o file-locker_windows_amd64.exe .
```

### Makefile 目标

项目包含 Makefile，常用目标：

```bash
make build        # 构建当前平台
make cross-build  # 交叉编译所有平台 (Linux/macOS/Windows, amd64/arm64)
make release      # 创建发布包 (dist/)
make test         # 运行测试 (含竞态检测)
make bench        # 运行基准测试
make lint         # 代码检查 (golangci-lint)
make install      # 安装到 /usr/local/bin
make clean        # 清理构建产物
```

### 测试

```bash
# 单元测试
go test -v ./...

# 竞态检测
go test -race ./...

# 基准测试
go test -bench=. ./internal/...

# 生成覆盖率报告
go test -coverprofile=coverage.out ./...
go tool cover -html=coverage.out
```

### 手动测试流程

```bash
# 1. 创建测试数据
mkdir -p testdata/{docs,images,code}
echo "secret document" > testdata/docs/secret.txt
echo "config" > testdata/code/config.json
dd if=/dev/urandom of=testdata/images/photo.jpg bs=1M count=10

# 2. 加密后验证文件无法打开
file-locker lock -key "test-key-123" testdata
cat testdata/docs/secret.txt   # 显示乱码

# 3. 解密后验证内容恢复
file-locker unlock -key "test-key-123" testdata
cat testdata/docs/secret.txt   # 显示 "secret document"
```

### 贡献指南

1. Fork 本仓库
2. 创建特性分支: `git checkout -b feature/amazing-feature`
3. 提交更改: `git commit -m 'Add amazing feature'`
4. 推送分支: `git push origin feature/amazing-feature`
5. 发起 Pull Request

开发规范：

- 通过 `make lint` 和 `make test`
- 添加单元测试覆盖新功能
- 更新相关文档
- 遵循 Go 标准代码风格

## 📄 许可证

MIT License - 详见 [LICENSE](LICENSE) 文件

## 🙏 致谢

- [Go 标准库 crypto](https://pkg.go.dev/crypto) - 加密原语
- 社区贡献者们的测试与反馈

---

## 📞 支持与反馈

- **Issues**: [GitHub Issues](https://github.com/yourusername/file-locker/issues)
- **Discussions**: [GitHub Discussions](https://github.com/yourusername/file-locker/discussions)
- **Security**: 请通过 GitHub Security Advisories 报告安全问题

**⭐ 如果这个工具对你有帮助，请给个 Star 支持一下！**
