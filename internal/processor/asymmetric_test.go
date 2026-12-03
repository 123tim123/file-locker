package processor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"file-locker/internal/crypto"
)

// testRSAKey 生成处理器测试用的RSA密钥对 (2048位，生成较快)
func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, crypto.MinRSAKeyBits)
	if err != nil {
		t.Fatalf("Generate RSA key: %v", err)
	}
	return priv
}

// writeTestFiles 在临时目录下创建测试文件，返回 (目录, 文件相对路径 -> 内容)
func writeTestFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	tmpDir, err := os.MkdirTemp("", "file-locker-asym-*")
	if err != nil {
		t.Fatalf("Create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(tmpDir) })

	for path, content := range files {
		fullPath := filepath.Join(tmpDir, path)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			t.Fatalf("Create dir for %s: %v", path, err)
		}
		if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
			t.Fatalf("Write test file %s: %v", path, err)
		}
	}
	return tmpDir
}

// checkFiles 校验文件内容与期望一致
func checkFiles(t *testing.T, dir string, expected map[string]string) {
	t.Helper()
	for path, content := range expected {
		data, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Errorf("Read file %s: %v", path, err)
			continue
		}
		if string(data) != content {
			t.Errorf("File %s content mismatch: got %q, want %q", path, data, content)
		}
	}
}

// checkAllLocked 校验目录下所有文件都已是加密文件
func checkAllLocked(t *testing.T, dir string, paths []string) {
	t.Helper()
	for _, path := range paths {
		data, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Errorf("Read file %s: %v", path, err)
			continue
		}
		if !crypto.IsLockedFile(data) {
			t.Errorf("File %s should be encrypted", path)
		}
	}
}

func TestProcessorAsymmetricEncryptDecrypt(t *testing.T) {
	priv := testRSAKey(t)
	files := map[string]string{
		"file1.txt":             "Hello World",
		"subdir/file2.txt":      "Nested file content",
		"subdir/deep/empty.txt": "",
		"binary.dat":            string(make([]byte, 1000)),
	}
	dir := writeTestFiles(t, files)

	// 加密: 只提供公钥
	ctx := context.Background()
	encProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(&priv.PublicKey, nil), 4, false)
	if err := encProc.Process(ctx, true); err != nil {
		t.Fatalf("Asymmetric encryption failed: %v", err)
	}
	if stats := encProc.GetStats(); stats.Errors != 0 {
		t.Fatalf("Encryption finished with %d errors", stats.Errors)
	}
	checkAllLocked(t, dir, []string{"file1.txt", "subdir/file2.txt", "subdir/deep/empty.txt", "binary.dat"})

	// 解密: 只提供私钥
	decProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, priv), 4, false)
	if err := decProc.Process(ctx, false); err != nil {
		t.Fatalf("Asymmetric decryption failed: %v", err)
	}
	if stats := decProc.GetStats(); stats.Errors != 0 {
		t.Fatalf("Decryption finished with %d errors", stats.Errors)
	}
	checkFiles(t, dir, files)
}

func TestProcessorAsymmetricWrongKey(t *testing.T) {
	priv := testRSAKey(t)
	dir := writeTestFiles(t, map[string]string{"secret.txt": "secret"})

	encProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(&priv.PublicKey, nil), 1, false)
	if err := encProc.Process(context.Background(), true); err != nil {
		t.Fatalf("Encryption failed: %v", err)
	}

	// 用不匹配的私钥解密: 记录错误，文件保持加密状态
	other := testRSAKey(t)
	decProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, other), 1, false)
	if err := decProc.Process(context.Background(), false); err != nil {
		t.Fatalf("Decryption failed: %v", err)
	}
	if stats := decProc.GetStats(); stats.Errors != 1 {
		t.Errorf("Expected 1 error in stats, got %d", stats.Errors)
	}
	checkAllLocked(t, dir, []string{"secret.txt"})

	// 用正确私钥仍可解密
	okProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, priv), 1, false)
	if err := okProc.Process(context.Background(), false); err != nil {
		t.Fatalf("Decryption with correct key failed: %v", err)
	}
	checkFiles(t, dir, map[string]string{"secret.txt": "secret"})
}

// prepareMixedDir 创建一个同时包含对称 (v1) 和非对称 (v2) 加密文件的目录
func prepareMixedDir(t *testing.T, key []byte, pub *rsa.PublicKey) (dir string, files map[string]string) {
	t.Helper()
	files = map[string]string{
		"sym.txt":  "encrypted with symmetric key",
		"asym.txt": "encrypted with public key",
	}
	dir = writeTestFiles(t, files)

	symData, err := crypto.Encrypt([]byte(files["sym.txt"]), key)
	if err != nil {
		t.Fatalf("Symmetric encrypt: %v", err)
	}
	asymData, err := crypto.EncryptAsymmetric([]byte(files["asym.txt"]), pub)
	if err != nil {
		t.Fatalf("Asymmetric encrypt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sym.txt"), symData, 0644); err != nil {
		t.Fatalf("Write sym.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "asym.txt"), asymData, 0644); err != nil {
		t.Fatalf("Write asym.txt: %v", err)
	}
	return dir, files
}

// 同一目录下同时存在对称和非对称加密文件时，两种方式互不干扰
func TestProcessorMixedDirectorySymmetricUnlock(t *testing.T) {
	priv := testRSAKey(t)
	key := crypto.DeriveKey("mixed-key")
	dir, files := prepareMixedDir(t, key, &priv.PublicKey)

	// 对称解密: sym.txt 被解密，asym.txt 报错并保持加密
	proc := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(key), 2, false)
	if err := proc.Process(context.Background(), false); err != nil {
		t.Fatalf("Symmetric decryption failed: %v", err)
	}
	if stats := proc.GetStats(); stats.Errors != 1 {
		t.Errorf("Expected 1 error in stats, got %d", stats.Errors)
	}
	if !hasError(proc, crypto.ErrAsymmetricFile) {
		t.Error("Symmetric decryption of asymmetric file should report ErrAsymmetricFile")
	}
	checkFiles(t, dir, map[string]string{"sym.txt": files["sym.txt"]})
	checkAllLocked(t, dir, []string{"asym.txt"})
}

func TestProcessorMixedDirectoryAsymmetricUnlock(t *testing.T) {
	priv := testRSAKey(t)
	key := crypto.DeriveKey("mixed-key")
	dir, files := prepareMixedDir(t, key, &priv.PublicKey)

	// 非对称解密: asym.txt 被解密，sym.txt 报错并保持加密
	proc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, priv), 2, false)
	if err := proc.Process(context.Background(), false); err != nil {
		t.Fatalf("Asymmetric decryption failed: %v", err)
	}
	if stats := proc.GetStats(); stats.Errors != 1 {
		t.Errorf("Expected 1 error in stats, got %d", stats.Errors)
	}
	if !hasError(proc, crypto.ErrSymmetricFile) {
		t.Error("Asymmetric decryption of symmetric file should report ErrSymmetricFile")
	}
	checkAllLocked(t, dir, []string{"sym.txt"})
	checkFiles(t, dir, map[string]string{"asym.txt": files["asym.txt"]})
}

// 用公钥加密时，目录里已有的对称加密文件会被跳过且不受影响
func TestProcessorAsymmetricSkipsLockedFiles(t *testing.T) {
	priv := testRSAKey(t)
	key := crypto.DeriveKey("skip-key")
	dir, files := prepareMixedDir(t, key, &priv.PublicKey)

	// 再放一个未加密文件，以及一个未加密的对称文件用于本轮加密
	if err := os.WriteFile(filepath.Join(dir, "plain.txt"), []byte("plain"), 0644); err != nil {
		t.Fatalf("Write plain.txt: %v", err)
	}

	proc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(&priv.PublicKey, nil), 2, false)
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Asymmetric encryption failed: %v", err)
	}
	// sym.txt 和 asym.txt 已加密被跳过 (记为错误)，只加密了 plain.txt
	if stats := proc.GetStats(); stats.Errors != 2 {
		t.Errorf("Expected 2 already-encrypted errors, got %d", stats.Errors)
	}
	checkAllLocked(t, dir, []string{"sym.txt", "asym.txt", "plain.txt"})

	// 三个文件各自仍能用对应的密钥解密
	symProc := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(key), 1, false)
	symProc.Process(context.Background(), false)
	checkFiles(t, dir, map[string]string{"sym.txt": files["sym.txt"]})

	asymProc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, priv), 1, false)
	asymProc.Process(context.Background(), false)
	checkFiles(t, dir, map[string]string{
		"asym.txt":  files["asym.txt"],
		"plain.txt": "plain",
	})
}

// hasError 检查处理器的错误详情中是否包含指定错误
func hasError(p *Processor, target error) bool {
	for _, err := range p.GetStats().ErrorDetails {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func TestProcessorAsymmetricLargeFile(t *testing.T) {
	priv := testRSAKey(t)
	data := make([]byte, 5*1024*1024)
	for i := range data {
		data[i] = byte(i % 256)
	}
	dir := writeTestFiles(t, map[string]string{"large.dat": string(data)})

	if err := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(&priv.PublicKey, nil), 2, false).Process(context.Background(), true); err != nil {
		t.Fatalf("Asymmetric encrypt large file failed: %v", err)
	}
	if err := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(nil, priv), 2, false).Process(context.Background(), false); err != nil {
		t.Fatalf("Asymmetric decrypt large file failed: %v", err)
	}
	decrypted, _ := os.ReadFile(filepath.Join(dir, "large.dat"))
	if !bytes.Equal(decrypted, data) {
		t.Error("Large file content mismatch after asymmetric decrypt")
	}
}

func TestProcessorAsymmetricDryRun(t *testing.T) {
	priv := testRSAKey(t)
	files := map[string]string{"a.txt": "a", "b.txt": "b"}
	dir := writeTestFiles(t, files)

	proc := NewProcessorWithCipher(dir, crypto.NewAsymmetricCipher(&priv.PublicKey, nil), 2, true)
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Asymmetric dry run failed: %v", err)
	}
	checkFiles(t, dir, files)
}
