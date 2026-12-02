package processor

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"file-locker/internal/crypto"
)

func TestProcessorEncryptDecrypt(t *testing.T) {
	// 创建临时目录
	tmpDir, err := os.MkdirTemp("", "file-locker-test-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建测试文件结构
	testFiles := map[string]string{
		"file1.txt":           "Hello World",
		"subdir/file2.txt":    "Nested file content",
		"subdir/deep/file3.txt": "Deep nested file",
		"empty.txt":           "",
		"binary.dat":          string(make([]byte, 1000)), // 1KB binary
	}

	for path, content := range testFiles {
		fullPath := filepath.Join(tmpDir, path)
		os.MkdirAll(filepath.Dir(fullPath), 0755)
		if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
			t.Fatalf("Write test file %s: %v", path, err)
		}
	}

	key := crypto.DeriveKey("test-processor-key")

	// 加密
	proc := NewProcessor(tmpDir, key, 4, false)
	ctx := context.Background()
	
	if err := proc.Process(ctx, true); err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// 验证文件已加密
	for path := range testFiles {
		fullPath := filepath.Join(tmpDir, path)
		data, _ := os.ReadFile(fullPath)
		if !crypto.IsLockedFile(data) {
			t.Errorf("File %s should be encrypted", path)
		}
	}

	// 解密
	proc2 := NewProcessor(tmpDir, key, 4, false)
	if err := proc2.Process(ctx, false); err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	// 验证内容恢复
	for path, expectedContent := range testFiles {
		fullPath := filepath.Join(tmpDir, path)
		data, err := os.ReadFile(fullPath)
		if err != nil {
			t.Errorf("Read decrypted file %s: %v", path, err)
			continue
		}
		if string(data) != expectedContent {
			t.Errorf("File %s content mismatch: got %q, want %q", path, data, expectedContent)
		}
	}
}

func TestProcessorDryRun(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-dryrun-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建测试文件
	for i := 0; i < 5; i++ {
		path := filepath.Join(tmpDir, "file"+string(rune('0'+i))+".txt")
		os.WriteFile(path, []byte("content"), 0644)
	}

	key := crypto.DeriveKey("dryrun-key")
	proc := NewProcessor(tmpDir, key, 2, true) // dryRun = true
	
	err = proc.Process(context.Background(), true)
	if err != nil {
		t.Fatalf("Dry run failed: %v", err)
	}

	// 验证文件未修改
	for i := 0; i < 5; i++ {
		path := filepath.Join(tmpDir, "file"+string(rune('0'+i))+".txt")
		data, _ := os.ReadFile(path)
		if string(data) != "content" {
			t.Errorf("File %s should not be modified in dry run", path)
		}
	}
}

func TestProcessorAlreadyEncrypted(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-already-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	path := filepath.Join(tmpDir, "test.txt")
	os.WriteFile(path, []byte("original"), 0644)

	key := crypto.DeriveKey("already-key")
	proc := NewProcessor(tmpDir, key, 1, false)
	
	// 第一次加密
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("First encryption failed: %v", err)
	}

	// 第二次加密应该跳过
	proc2 := NewProcessor(tmpDir, key, 1, false)
	if err := proc2.Process(context.Background(), true); err != nil {
		t.Fatalf("Second encryption failed: %v", err)
	}

	// 验证内容仍可解密
	proc3 := NewProcessor(tmpDir, key, 1, false)
	if err := proc3.Process(context.Background(), false); err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}

	data, _ := os.ReadFile(path)
	if string(data) != "original" {
		t.Errorf("Content mismatch after re-encrypt: %q", data)
	}
}

func TestProcessorWrongKey(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-wrongkey-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	path := filepath.Join(tmpDir, "test.txt")
	os.WriteFile(path, []byte("secret"), 0644)

	key1 := crypto.DeriveKey("correct-key")
	key2 := crypto.DeriveKey("wrong-key")

	// 用正确密钥加密
	proc := NewProcessor(tmpDir, key1, 1, false)
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// 用错误密钥解密 - Process 不返回错误，但会记录在 stats 中
	proc2 := NewProcessor(tmpDir, key2, 1, false)
	err = proc2.Process(context.Background(), false)
	// Process 返回 nil (不因单个文件失败而返回错误)
	// 但 stats 应该记录错误
	stats := proc2.GetStats()
	if stats.Errors != 1 {
		t.Errorf("Expected 1 error in stats, got %d", stats.Errors)
	}

	// 文件应该保持加密状态
	data, _ := os.ReadFile(path)
	if !crypto.IsLockedFile(data) {
		t.Error("File should remain encrypted after failed decryption")
	}
}

func TestProcessorStats(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-stats-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建 10 个文件
	for i := 0; i < 10; i++ {
		path := filepath.Join(tmpDir, "file"+string(rune('0'+i))+".txt")
		content := "x" // 1 byte each
		os.WriteFile(path, []byte(content), 0644)
	}

	key := crypto.DeriveKey("stats-key")
	proc := NewProcessor(tmpDir, key, 4, false)
	
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	stats := proc.GetStats()
	if stats.TotalFiles != 10 {
		t.Errorf("Expected 10 total files, got %d", stats.TotalFiles)
	}
	if stats.ProcessedFiles != 10 {
		t.Errorf("Expected 10 processed files, got %d", stats.ProcessedFiles)
	}
	if stats.Errors != 0 {
		t.Errorf("Expected 0 errors, got %d", stats.Errors)
	}
	if stats.TotalBytes != 10 {
		t.Errorf("Expected 10 total bytes, got %d", stats.TotalBytes)
	}
}

func TestProcessorContextCancel(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-cancel-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建大量文件
	for i := 0; i < 100; i++ {
		path := filepath.Join(tmpDir, "file"+string(rune(i))+".txt")
		os.WriteFile(path, []byte("content"), 0644)
	}

	key := crypto.DeriveKey("cancel-key")
	proc := NewProcessor(tmpDir, key, 4, false)

	// 创建可取消的 context，立即取消
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = proc.Process(ctx, true)
	if err == nil {
		t.Error("Expected error from cancelled context")
	}
}

func TestProcessorSymlink(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-symlink-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建普通文件
	realFile := filepath.Join(tmpDir, "real.txt")
	os.WriteFile(realFile, []byte("real content"), 0644)

	// 创建符号链接
	linkFile := filepath.Join(tmpDir, "link.txt")
	os.Symlink(realFile, linkFile)

	key := crypto.DeriveKey("symlink-key")
	proc := NewProcessor(tmpDir, key, 1, false)
	
	err = proc.Process(context.Background(), true)
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}

	// 真实文件应该被加密
	data, _ := os.ReadFile(realFile)
	if !crypto.IsLockedFile(data) {
		t.Error("Real file should be encrypted")
	}

	// 符号链接不应被处理（保持为链接）
	info, err := os.Lstat(linkFile)
	if err != nil {
		t.Fatalf("Stat link: %v", err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		t.Error("Symlink should remain a symlink")
	}
}

func TestProcessorLargeFile(t *testing.T) {
	tmpDir, err := os.MkdirTemp("", "file-locker-large-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	defer os.RemoveAll(tmpDir)

	// 创建 10MB 文件
	path := filepath.Join(tmpDir, "large.dat")
	data := make([]byte, 10*1024*1024)
	for i := range data {
		data[i] = byte(i % 256)
	}
	os.WriteFile(path, data, 0644)

	key := crypto.DeriveKey("large-key")
	proc := NewProcessor(tmpDir, key, 2, false)
	
	start := time.Now()
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Encrypt large file failed: %v", err)
	}
	encryptTime := time.Since(start)

	// 解密
	start = time.Now()
	proc2 := NewProcessor(tmpDir, key, 2, false)
	if err := proc2.Process(context.Background(), false); err != nil {
		t.Fatalf("Decrypt large file failed: %v", err)
	}
	decryptTime := time.Since(start)

	// 验证内容
	decrypted, _ := os.ReadFile(path)
	if string(decrypted) != string(data) {
		t.Error("Large file content mismatch after decrypt")
	}

	t.Logf("Large file (10MB): encrypt=%v, decrypt=%v", encryptTime, decryptTime)
}