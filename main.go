// File Locker - 高性能文件加密/解密工具
// 
// 使用AES-256-GCM加密算法，支持并发处理大量文件
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
)

var (
	version   = "1.0.0"
	buildTime = "unknown"
	gitCommit = "unknown"
)

func main() {
	// 全局标志
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `File Locker v%s - 高性能文件加密/解密工具

使用AES-256-GCM算法，支持递归处理文件夹内所有文件。

Usage: file-locker <command> [options]

Commands:
  lock     加密文件夹内所有文件
  unlock   解密文件夹内所有文件
  version  显示版本信息
  help     显示帮助信息

Examples:
  file-locker lock -key "mysecret" /data/docs
  file-locker unlock -key-file key.txt /data/docs
  file-locker lock -workers 8 -dry-run /data/docs

`, version)
	}

	flag.Parse()

	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(1)
	}

	command := flag.Arg(0)

	switch command {
	case "lock":
		if err := lockCommand(flag.Args()[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "unlock":
		if err := unlockCommand(flag.Args()[1:]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "version":
		fmt.Printf("File Locker v%s\n", version)
		fmt.Printf("  Build time: %s\n", buildTime)
		fmt.Printf("  Git commit: %s\n", gitCommit)
		fmt.Printf("  Go version: %s\n", runtime.Version())
	case "help":
		flag.Usage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n\n", command)
		flag.Usage()
		os.Exit(1)
	}
}