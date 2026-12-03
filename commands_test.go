package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"file-locker/internal/crypto"
)

// testKey 生成命令层测试用的RSA密钥对 (2048位，生成较快)
func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, crypto.MinRSAKeyBits)
	if err != nil {
		t.Fatalf("Generate RSA key: %v", err)
	}
	return priv
}

// encodePublicKeyPEM 编码公钥，失败时终止测试
func encodePublicKeyPEM(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	data, err := crypto.EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatalf("Encode public key: %v", err)
	}
	return data
}

// encodePrivateKeyPEM 编码私钥，失败时终止测试
func encodePrivateKeyPEM(t *testing.T, priv *rsa.PrivateKey) []byte {
	t.Helper()
	data, err := crypto.EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("Encode private key: %v", err)
	}
	return data
}

// writeTestFile 将内容写入临时目录下的文件，返回文件路径
func writeTestFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("Write %s: %v", name, err)
	}
	return path
}

func TestWriteKeyPair(t *testing.T) {
	dir := t.TempDir()
	priv := testKey(t)
	privPath := filepath.Join(dir, "mykey_private.pem")
	pubPath := filepath.Join(dir, "mykey_public.pem")

	if err := writeKeyPair(priv, privPath, pubPath); err != nil {
		t.Fatalf("writeKeyPair failed: %v", err)
	}

	// 私钥仅所有者可读写 (0600)
	privInfo, err := os.Stat(privPath)
	if err != nil {
		t.Fatalf("Stat private key: %v", err)
	}
	if perm := privInfo.Mode().Perm(); perm != 0600 {
		t.Errorf("Private key permissions = %o, want 600", perm)
	}

	// 公钥可读且不超过 0644
	pubInfo, err := os.Stat(pubPath)
	if err != nil {
		t.Fatalf("Stat public key: %v", err)
	}
	if perm := pubInfo.Mode().Perm(); perm&0400 == 0 || perm&^0644 != 0 {
		t.Errorf("Public key permissions = %o, want 644", perm)
	}

	// 文件内容可解析且与原密钥一致
	privPEM, err := os.ReadFile(privPath)
	if err != nil {
		t.Fatalf("Read private key: %v", err)
	}
	parsedPriv, err := crypto.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("Parse private key: %v", err)
	}
	if !parsedPriv.Equal(priv) {
		t.Error("Written private key does not match generated key")
	}
	pubPEM, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatalf("Read public key: %v", err)
	}
	parsedPub, err := crypto.ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("Parse public key: %v", err)
	}
	if !parsedPub.Equal(&priv.PublicKey) {
		t.Error("Written public key does not match generated key")
	}

	// 不会覆盖已存在的密钥文件
	if err := writeKeyPair(priv, privPath, pubPath); err == nil {
		t.Error("writeKeyPair should refuse to overwrite existing files")
	}
	after, _ := os.ReadFile(privPath)
	if !bytes.Equal(after, privPEM) {
		t.Error("Existing private key should not be modified")
	}
}

func TestWriteKeyPairRefusesWhenPublicExists(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "k_private.pem")
	pubPath := filepath.Join(dir, "k_public.pem")
	if err := os.WriteFile(pubPath, []byte("existing"), 0644); err != nil {
		t.Fatalf("Write existing public key: %v", err)
	}

	if err := writeKeyPair(testKey(t), privPath, pubPath); err == nil {
		t.Error("writeKeyPair should fail when the public key file exists")
	}
	// 私钥不应被写入，已有公钥不应被改动
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Errorf("Private key should not be created, stat err = %v", err)
	}
	if data, _ := os.ReadFile(pubPath); string(data) != "existing" {
		t.Errorf("Existing public key was modified: %q", data)
	}
}

func TestWriteKeyPairCleansUpOnFailure(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "k_private.pem")
	pubPath := filepath.Join(dir, "missing-dir", "k_public.pem") // 目录不存在，公钥写入必然失败

	if err := writeKeyPair(testKey(t), privPath, pubPath); err == nil {
		t.Error("writeKeyPair should fail when the public key cannot be written")
	}
	// 不留下只有私钥的残缺密钥对
	if _, err := os.Stat(privPath); !os.IsNotExist(err) {
		t.Errorf("Private key should be removed after failed key pair write, stat err = %v", err)
	}
}

func TestResolveCipher(t *testing.T) {
	priv := testKey(t)
	pubPath := writeTestFile(t, "pub.pem", encodePublicKeyPEM(t, &priv.PublicKey))
	privPath := writeTestFile(t, "priv.pem", encodePrivateKeyPEM(t, priv))
	keyFilePath := writeTestFile(t, "key.txt", []byte("file-key\n"))

	fingerprint := crypto.PublicKeyFingerprint(&priv.PublicKey)
	wantPubDesc := "Public key fingerprint: " + fingerprint[:16] + "..."

	// 对称加密: -key
	cipher, desc, err := resolveCipher(true, "secret", "", "")
	if err != nil {
		t.Fatalf("resolveCipher(-key) failed: %v", err)
	}
	if _, ok := cipher.(*crypto.SymmetricCipher); !ok {
		t.Errorf("-key: expected *SymmetricCipher, got %T", cipher)
	}
	wantDesc := "Key fingerprint: " + crypto.KeyToHex(crypto.DeriveKey("secret"))[:16] + "..."
	if desc != wantDesc {
		t.Errorf("-key description = %q, want %q", desc, wantDesc)
	}

	// 对称解密: -key-file (内容首尾空白会被去除)
	cipher, _, err = resolveCipher(false, "", keyFilePath, "")
	if err != nil {
		t.Fatalf("resolveCipher(-key-file) failed: %v", err)
	}
	data, err := cipher.Encrypt([]byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt with -key-file cipher: %v", err)
	}
	fileKeyCipher := crypto.NewSymmetricCipher(crypto.DeriveKey("file-key"))
	if _, err := fileKeyCipher.Decrypt(data); err != nil {
		t.Errorf("-key-file should derive key from trimmed file content: %v", err)
	}

	// 非对称加密: -pubkey
	cipher, desc, err = resolveCipher(true, "", "", pubPath)
	if err != nil {
		t.Fatalf("resolveCipher(-pubkey) failed: %v", err)
	}
	if _, ok := cipher.(*crypto.AsymmetricCipher); !ok {
		t.Errorf("-pubkey: expected *AsymmetricCipher, got %T", cipher)
	}
	if desc != wantPubDesc {
		t.Errorf("-pubkey description = %q, want %q", desc, wantPubDesc)
	}
	// 公钥加密器能加密、不能解密
	data, err = cipher.Encrypt([]byte("payload"))
	if err != nil {
		t.Fatalf("Encrypt with -pubkey cipher: %v", err)
	}
	if _, err := cipher.Decrypt(data); !errors.Is(err, crypto.ErrInvalidPrivateKey) {
		t.Errorf("-pubkey cipher should not be able to decrypt, got %v", err)
	}

	// 非对称解密: -privkey，指纹与公钥一致便于核对
	cipher, desc, err = resolveCipher(false, "", "", privPath)
	if err != nil {
		t.Fatalf("resolveCipher(-privkey) failed: %v", err)
	}
	if desc != wantPubDesc {
		t.Errorf("-privkey description = %q, want %q (same as public key)", desc, wantPubDesc)
	}
	if _, err := cipher.Decrypt(data); err != nil {
		t.Errorf("-privkey cipher should decrypt -pubkey output: %v", err)
	}
	if _, err := cipher.Encrypt([]byte("payload")); !errors.Is(err, crypto.ErrInvalidPublicKey) {
		t.Errorf("-privkey cipher should not be able to encrypt, got %v", err)
	}
}

func TestResolveCipherErrors(t *testing.T) {
	priv := testKey(t)
	pubPath := writeTestFile(t, "pub.pem", encodePublicKeyPEM(t, &priv.PublicKey))
	privPath := writeTestFile(t, "priv.pem", encodePrivateKeyPEM(t, priv))
	keyFilePath := writeTestFile(t, "key.txt", []byte("file-key"))
	missingPath := filepath.Join(t.TempDir(), "missing.pem")

	cases := []struct {
		name       string
		encrypt    bool
		key        string
		keyFile    string
		asymKey    string
		wantErr    error  // errors.Is 匹配，nil 表示只要求出错
		wantSubstr string // 错误信息应包含的提示
	}{
		{name: "key + pubkey", encrypt: true, key: "secret", asymKey: pubPath},
		{name: "key-file + pubkey", encrypt: true, keyFile: keyFilePath, asymKey: pubPath},
		{name: "key + privkey", key: "secret", asymKey: privPath},
		{name: "key-file + privkey", keyFile: keyFilePath, asymKey: privPath},
		{name: "no key for lock", encrypt: true, wantSubstr: "-pubkey"},
		{name: "no key for unlock", wantSubstr: "-privkey"},
		{name: "missing pubkey file", encrypt: true, asymKey: missingPath},
		{name: "missing privkey file", asymKey: missingPath},
		{name: "missing key file", keyFile: missingPath},
		{name: "private key used as pubkey", encrypt: true, asymKey: privPath, wantErr: crypto.ErrInvalidPublicKey},
		{name: "public key used as privkey", asymKey: pubPath, wantErr: crypto.ErrInvalidPrivateKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cipher, _, err := resolveCipher(tc.encrypt, tc.key, tc.keyFile, tc.asymKey)
			if err == nil {
				t.Fatalf("Expected error, got cipher %T", cipher)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("Expected error %v, got %v", tc.wantErr, err)
			}
			if tc.wantSubstr != "" && !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Errorf("Error %q should mention %q", err, tc.wantSubstr)
			}
		})
	}
}

func TestShortFingerprint(t *testing.T) {
	if got := shortFingerprint("0123456789abcdef0123456789abcdef"); got != "0123456789abcdef..." {
		t.Errorf("shortFingerprint = %q", got)
	}
	if got := shortFingerprint("short"); got != "short" {
		t.Errorf("shortFingerprint should not truncate short input, got %q", got)
	}
	if got := shortFingerprint(""); got != "" {
		t.Errorf("shortFingerprint of empty = %q", got)
	}
}
