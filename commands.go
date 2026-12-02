package main

import (
	"context"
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
		key        = fs.String("key", "", "Encryption key (required)")
		keyFile    = fs.String("key-file", "", "Read key from file")
		workers    = fs.Int("workers", runtime.NumCPU(), "Number of worker goroutines")
		dryRun     = fs.Bool("dry-run", false, "Show what would be done without making changes")
		force      = fs.Bool("force", false, "Skip confirmation prompt")
		help       = fs.Bool("help", false, "Show help")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: file-locker lock [options] <directory>

Encrypt all files in the specified directory recursively.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  file-locker lock -key "mysecretkey" /path/to/folder
  file-locker lock -key-file key.txt /path/to/folder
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
	
	// 验证目录存在
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("directory not found: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", dir)
	}

	// 获取密钥
	var keyBytes []byte
	if *keyFile != "" {
		keyData, err := os.ReadFile(*keyFile)
		if err != nil {
			return fmt.Errorf("read key file: %w", err)
		}
		keyBytes = crypto.DeriveKey(strings.TrimSpace(string(keyData)))
	} else if *key != "" {
		keyBytes = crypto.DeriveKey(*key)
	} else {
		return fmt.Errorf("key is required (use -key or -key-file)")
	}

	// 显示密钥指纹
	fmt.Printf("Key fingerprint: %s\n", crypto.KeyToHex(keyBytes)[:16]+"...")

	// 确认提示
	if !*force && !*dryRun {
		fmt.Printf("This will encrypt ALL files in: %s\n", dir)
		fmt.Print("Are you sure? [y/N]: ")
		var response string
		fmt.Scanln(&response)
		if strings.ToLower(response) != "y" && strings.ToLower(response) != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	// 创建处理器并执行
	proc := processor.NewProcessor(dir, keyBytes, *workers, *dryRun)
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
		key        = fs.String("key", "", "Decryption key (required)")
		keyFile    = fs.String("key-file", "", "Read key from file")
		workers    = fs.Int("workers", runtime.NumCPU(), "Number of worker goroutines")
		dryRun     = fs.Bool("dry-run", false, "Show what would be done without making changes")
		force      = fs.Bool("force", false, "Skip confirmation prompt")
		help       = fs.Bool("help", false, "Show help")
	)

	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `Usage: file-locker unlock [options] <directory>

Decrypt all files in the specified directory recursively.

Options:
`)
		fs.PrintDefaults()
		fmt.Fprintf(os.Stderr, `
Examples:
  file-locker unlock -key "mysecretkey" /path/to/folder
  file-locker unlock -key-file key.txt /path/to/folder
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
	
	// 验证目录存在
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("directory not found: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("path is not a directory: %s", dir)
	}

	// 获取密钥
	var keyBytes []byte
	if *keyFile != "" {
		keyData, err := os.ReadFile(*keyFile)
		if err != nil {
			return fmt.Errorf("read key file: %w", err)
		}
		keyBytes = crypto.DeriveKey(strings.TrimSpace(string(keyData)))
	} else if *key != "" {
		keyBytes = crypto.DeriveKey(*key)
	} else {
		return fmt.Errorf("key is required (use -key or -key-file)")
	}

	// 显示密钥指纹
	fmt.Printf("Key fingerprint: %s\n", crypto.KeyToHex(keyBytes)[:16]+"...")

	// 确认提示
	if !*force && !*dryRun {
		fmt.Printf("This will decrypt ALL locked files in: %s\n", dir)
		fmt.Print("Are you sure? [y/N]: ")
		var response string
		fmt.Scanln(&response)
		if strings.ToLower(response) != "y" && strings.ToLower(response) != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	// 创建处理器并执行
	proc := processor.NewProcessor(dir, keyBytes, *workers, *dryRun)
	ctx := context.Background()
	
	fmt.Printf("Starting decryption with %d workers...\n\n", *workers)
	if err := proc.Process(ctx, false); err != nil {
		return fmt.Errorf("decryption failed: %w", err)
	}

	proc.PrintStats()
	return nil
}