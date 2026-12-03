package main

import (
	"context"
	"crypto/rsa"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"

	"file-locker/internal/crypto"
	"file-locker/internal/processor"
)

func lockCommand(args []string) error {
	fs := flag.NewFlagSet("lock", flag.ExitOnError)

	var (
		key     = fs.String("key", "", "Encryption key (required for symmetric encryption)")
		keyFile = fs.String("key-file", "", "Read key from file")
		pubKey  = fs.String("pubkey", "", "RSA public key PEM file (asymmetric encryption, use -key/-key-file for symmetric)")
		types   = fs.String("types", "", "Only encrypt files with these extensions, comma-separated (e.g. jpg,png,pdf); default: all files")
		workers = fs.Int("workers", runtime.NumCPU(), "Number of worker goroutines")
		dryRun  = fs.Bool("dry-run", false, "Show what would be done without making changes")
		force   = fs.Bool("force", false, "Skip confirmation prompt")
		help    = fs.Bool("help", false, "Show help")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: file-locker lock [options] <directory>

Encrypt all files in the specified directory recursively.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  # 对称加密 (加解密使用同一密钥)
  file-locker lock -key "mysecretkey" /path/to/folder
  file-locker lock -key-file key.txt /path/to/folder

  # 非对称加密 (公钥加密，私钥解密)
  file-locker keygen -out mykey
  file-locker lock -pubkey mykey_public.pem /path/to/folder

  # 只加密指定类型 (jpg、png、pdf，其他文件不动)
  file-locker lock -key "secret" -types jpg,png,pdf /path/to/folder

  file-locker lock -workers 8 -dry-run /path/to/folder
`)
	}

	fs.Parse(args)

	if *help {
		fs.Usage()
		return nil
	}

	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Error: directory path required\n\n")
		fs.Usage()
		return fmt.Errorf("missing directory argument")
	}

	dir := fs.Arg(0)
	if err := validateDirectory(dir); err != nil {
		return err
	}

	// 解析文件类型过滤 (未指定则处理全部文件)
	var typeFilter []string
	if *types != "" {
		var err error
		if typeFilter, err = processor.ParseExtensions(*types); err != nil {
			return err
		}
	}

	// 获取加密器
	cipher, fingerprint, err := resolveCipher(true, *key, *keyFile, *pubKey)
	if err != nil {
		return err
	}
	fmt.Println(fingerprint)
	if len(typeFilter) > 0 {
		fmt.Printf("File types: %s\n", strings.Join(typeFilter, ", "))
	}

	// 确认提示
	if !*force && !*dryRun && !confirmPrompt("encrypt", dir) {
		return nil
	}

	// 创建处理器并执行
	proc := processor.NewProcessorWithCipher(dir, cipher, *workers, *dryRun, typeFilter...)
	ctx := context.Background()

	fmt.Printf("Starting encryption with %d workers...\n\n", *workers)
	if err := proc.Process(ctx, true); err != nil {
		return fmt.Errorf("encryption failed: %w", err)
	}

	proc.PrintStats()
	return nil
}

func unlockCommand(args []string) error {
	fs := flag.NewFlagSet("unlock", flag.ExitOnError)

	var (
		key     = fs.String("key", "", "Decryption key (required for symmetric decryption)")
		keyFile = fs.String("key-file", "", "Read key from file")
		privKey = fs.String("privkey", "", "RSA private key PEM file (asymmetric decryption, use -key/-key-file for symmetric)")
		types   = fs.String("types", "", "Only decrypt files with these extensions, comma-separated (e.g. jpg,png,pdf); default: all files")
		workers = fs.Int("workers", runtime.NumCPU(), "Number of worker goroutines")
		dryRun  = fs.Bool("dry-run", false, "Show what would be done without making changes")
		force   = fs.Bool("force", false, "Skip confirmation prompt")
		help    = fs.Bool("help", false, "Show help")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: file-locker unlock [options] <directory>

Decrypt all files in the specified directory recursively.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  # 对称解密 (使用加密时的同一密钥)
  file-locker unlock -key "mysecretkey" /path/to/folder
  file-locker unlock -key-file key.txt /path/to/folder

  # 非对称解密 (使用私钥)
  file-locker unlock -privkey mykey_private.pem /path/to/folder

  # 只解密指定类型 (与加密时的 -types 对应)
  file-locker unlock -key "secret" -types jpg,png,pdf /path/to/folder

  file-locker unlock -workers 8 -dry-run /path/to/folder
`)
	}

	fs.Parse(args)

	if *help {
		fs.Usage()
		return nil
	}

	if fs.NArg() != 1 {
		fmt.Fprintf(os.Stderr, "Error: directory path required\n\n")
		fs.Usage()
		return fmt.Errorf("missing directory argument")
	}

	dir := fs.Arg(0)
	if err := validateDirectory(dir); err != nil {
		return err
	}

	// 解析文件类型过滤 (未指定则处理全部文件)
	var typeFilter []string
	if *types != "" {
		var err error
		if typeFilter, err = processor.ParseExtensions(*types); err != nil {
			return err
		}
	}

	// 获取加密器
	cipher, fingerprint, err := resolveCipher(false, *key, *keyFile, *privKey)
	if err != nil {
		return err
	}
	fmt.Println(fingerprint)
	if len(typeFilter) > 0 {
		fmt.Printf("File types: %s\n", strings.Join(typeFilter, ", "))
	}

	// 确认提示
	if !*force && !*dryRun && !confirmPrompt("decrypt", dir) {
		return nil
	}

	// 创建处理器并执行
	proc := processor.NewProcessorWithCipher(dir, cipher, *workers, *dryRun, typeFilter...)
	ctx := context.Background()

	fmt.Printf("Starting decryption with %d workers...\n\n", *workers)
	if err := proc.Process(ctx, false); err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}

	proc.PrintStats()
	return nil
}

func keygenCommand(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)

	var (
		out  = fs.String("out", "file-locker-key", "Output file prefix: creates <prefix>_private.pem and <prefix>_public.pem")
		bits = fs.Int("bits", crypto.DefaultRSAKeyBits, "RSA key size in bits (2048-8192)")
		help = fs.Bool("help", false, "Show help")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: file-locker keygen [options]

Generate an RSA key pair for asymmetric encryption (hybrid RSA-OAEP + AES-256-GCM).
Files are encrypted with the public key and can only be decrypted with the private key.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  file-locker keygen -out mykey
  file-locker keygen -out mykey -bits 8192
`)
	}

	fs.Parse(args)

	if *help {
		fs.Usage()
		return nil
	}

	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "Error: keygen does not take a directory argument\n\n")
		fs.Usage()
		return fmt.Errorf("unexpected argument: %s", fs.Arg(0))
	}

	privPath := *out + "_private.pem"
	pubPath := *out + "_public.pem"

	fmt.Printf("Generating RSA-%d key pair (this may take a few seconds)...\n", *bits)
	priv, err := crypto.GenerateKeyPair(*bits)
	if err != nil {
		return err
	}

	if err := writeKeyPair(priv, privPath, pubPath); err != nil {
		return err
	}

	fmt.Printf("Private key: %s\n", privPath)
	fmt.Printf("Public key:  %s\n", pubPath)
	fmt.Printf("Public key fingerprint: %s\n", shortFingerprint(crypto.PublicKeyFingerprint(&priv.PublicKey)))
	fmt.Println()
	fmt.Println("⚠️  Keep the private key safe: anyone with it can decrypt your files, and losing it means losing the data.")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Printf("  file-locker lock -pubkey %s <directory>\n", pubPath)
	fmt.Printf("  file-locker unlock -privkey %s <directory>\n", privPath)
	return nil
}

// validateDirectory 验证路径存在且为目录
func validateDirectory(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("directory not found: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", dir)
	}
	return nil
}

// confirmPrompt 询问用户是否继续处理整个目录，返回true表示确认
func confirmPrompt(action, dir string) bool {
	fmt.Printf("This will %s ALL files in: %s\n", action, dir)
	fmt.Print("Are you sure? [y/N]: ")
	var response string
	fmt.Scanln(&response)
	if strings.ToLower(response) != "y" && strings.ToLower(response) != "yes" {
		fmt.Println("Cancelled.")
		return false
	}
	return true
}

// resolveCipher 根据命令行参数构建加密器，并返回用于显示的密钥指纹信息
// encrypt 为 true 时 asymmetricKeyFile 是公钥 (加密)，否则是私钥 (解密)
func resolveCipher(encrypt bool, key, keyFile, asymmetricKeyFile string) (processor.Cipher, string, error) {
	if asymmetricKeyFile != "" {
		if key != "" || keyFile != "" {
			return nil, "", fmt.Errorf("cannot combine -key/-key-file with the asymmetric key file: choose either symmetric or asymmetric encryption")
		}
		return loadAsymmetricCipher(encrypt, asymmetricKeyFile)
	}

	var keyBytes []byte
	if keyFile != "" {
		keyData, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, "", fmt.Errorf("read key file: %w", err)
		}
		keyBytes = crypto.DeriveKey(strings.TrimSpace(string(keyData)))
	} else if key != "" {
		keyBytes = crypto.DeriveKey(key)
	} else {
		asymFlag := "-privkey"
		if encrypt {
			asymFlag = "-pubkey"
		}
		return nil, "", fmt.Errorf("key is required (use -key, -key-file or %s)", asymFlag)
	}

	return crypto.NewSymmetricCipher(keyBytes), "Key fingerprint: " + shortFingerprint(crypto.KeyToHex(keyBytes)), nil
}

// loadAsymmetricCipher 从PEM文件加载公钥 (加密) 或私钥 (解密)
func loadAsymmetricCipher(encrypt bool, path string) (processor.Cipher, string, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, "", fmt.Errorf("read key file: %w", err)
	}

	if encrypt {
		pub, err := crypto.ParsePublicKeyPEM(pemData)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", path, err)
		}
		return crypto.NewAsymmetricCipher(pub, nil), "Public key fingerprint: " + shortFingerprint(crypto.PublicKeyFingerprint(pub)), nil
	}

	priv, err := crypto.ParsePrivateKeyPEM(pemData)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return crypto.NewAsymmetricCipher(nil, priv), "Public key fingerprint: " + shortFingerprint(crypto.PublicKeyFingerprint(&priv.PublicKey)), nil
}

// shortFingerprint 截取指纹前16位用于显示
func shortFingerprint(fingerprint string) string {
	if len(fingerprint) > 16 {
		return fingerprint[:16] + "..."
	}
	return fingerprint
}

// writeKeyPair 写入密钥对文件: 私钥权限0600，公钥权限0644，不会覆盖已存在的文件
func writeKeyPair(priv *rsa.PrivateKey, privPath, pubPath string) error {
	// 预检两个路径，避免只写入一半
	for _, path := range []string{privPath, pubPath} {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("file already exists (not overwriting): %s", path)
		}
	}

	privPEM, err := crypto.EncodePrivateKeyPEM(priv)
	if err != nil {
		return err
	}
	pubPEM, err := crypto.EncodePublicKeyPEM(&priv.PublicKey)
	if err != nil {
		return err
	}

	if err := writeFileExclusive(privPath, privPEM, 0600); err != nil {
		return err
	}
	if err := writeFileExclusive(pubPath, pubPEM, 0644); err != nil {
		// 公钥写入失败时移除刚创建的私钥，避免留下不完整的密钥对
		os.Remove(privPath)
		return err
	}
	return nil
}

// writeFileExclusive 创建新文件并写入内容，文件已存在则返回错误
func writeFileExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		if os.IsExist(err) {
			return fmt.Errorf("file already exists (not overwriting): %s", path)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}

	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		os.Remove(path)
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
