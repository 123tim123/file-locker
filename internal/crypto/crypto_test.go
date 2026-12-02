package crypto

import (
	"testing"
)

func TestDeriveKey(t *testing.T) {
	key1 := DeriveKey("test-key")
	key2 := DeriveKey("test-key")
	key3 := DeriveKey("different-key")

	if len(key1) != KeySize {
		t.Errorf("Expected key size %d, got %d", KeySize, len(key1))
	}

	// 相同输入产生相同密钥
	for i := range key1 {
		if key1[i] != key2[i] {
			t.Error("Same input should produce same key")
			break
		}
	}

	// 不同输入产生不同密钥
	different := false
	for i := range key1 {
		if key1[i] != key3[i] {
			different = true
			break
		}
	}
	if !different {
		t.Error("Different input should produce different key")
	}
}

func TestEncryptDecrypt(t *testing.T) {
	key := DeriveKey("test-encryption-key")
	plaintext := []byte("Hello, World! This is a test message for encryption.")

	// 加密
	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// 验证密文不同于明文
	if string(ciphertext) == string(plaintext) {
		t.Error("Ciphertext should not equal plaintext")
	}

	// 验证文件头
	if !IsLockedFile(ciphertext) {
		t.Error("Encrypted data should be recognized as locked file")
	}

	// 解密
	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	// 验证解密结果
	if string(decrypted) != string(plaintext) {
		t.Errorf("Decrypted data mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestEncryptDecryptLarge(t *testing.T) {
	key := DeriveKey("large-data-key")
	// 1MB 测试数据
	plaintext := make([]byte, 1024*1024)
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt large data failed: %v", err)
	}

	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decrypt large data failed: %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Error("Large data decrypt mismatch")
	}
}

func TestWrongKeyFails(t *testing.T) {
	key1 := DeriveKey("correct-key")
	key2 := DeriveKey("wrong-key")
	plaintext := []byte("test data")

	ciphertext, err := Encrypt(plaintext, key1)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	_, err = Decrypt(ciphertext, key2)
	if err == nil {
		t.Error("Decrypt with wrong key should fail")
	}
	if err != ErrDecryptFailed {
		t.Errorf("Expected ErrDecryptFailed, got %v", err)
	}
}

func TestCorruptedDataFails(t *testing.T) {
	key := DeriveKey("test-key")
	plaintext := []byte("test data")

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// 破坏密文
	corrupted := make([]byte, len(ciphertext))
	copy(corrupted, ciphertext)
	corrupted[len(corrupted)-1] ^= 0xFF // 翻转最后一位

	_, err = Decrypt(corrupted, key)
	if err == nil {
		t.Error("Decrypt corrupted data should fail")
	}
}

func TestEmptyData(t *testing.T) {
	key := DeriveKey("empty-key")
	plaintext := []byte{}

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("Encrypt empty data failed: %v", err)
	}

	decrypted, err := Decrypt(ciphertext, key)
	if err != nil {
		t.Fatalf("Decrypt empty data failed: %v", err)
	}

	if len(decrypted) != 0 {
		t.Error("Empty data should decrypt to empty")
	}
}

func TestIsLockedFile(t *testing.T) {
	key := DeriveKey("test-key")
	plaintext := []byte("test")
	
	// 普通数据
	if IsLockedFile(plaintext) {
		t.Error("Plain text should not be recognized as locked")
	}

	// 加密后的数据
	ciphertext, _ := Encrypt(plaintext, key)
	if !IsLockedFile(ciphertext) {
		t.Error("Encrypted data should be recognized as locked")
	}

	// 太短的数据
	short := []byte{1, 2, 3}
	if IsLockedFile(short) {
		t.Error("Too short data should not be recognized as locked")
	}
}

func TestKeyHexConversion(t *testing.T) {
	key := DeriveKey("hex-test-key")
	hexStr := KeyToHex(key)
	
	if len(hexStr) != KeySize*2 {
		t.Errorf("Hex string length should be %d, got %d", KeySize*2, len(hexStr))
	}

	restored, err := HexToKey(hexStr)
	if err != nil {
		t.Fatalf("HexToKey failed: %v", err)
	}

	for i := range key {
		if key[i] != restored[i] {
			t.Error("Hex conversion round-trip failed")
			break
		}
	}
}

func TestInvalidKeySize(t *testing.T) {
	// 短密钥
	shortKey := make([]byte, 16)
	_, err := Encrypt([]byte("test"), shortKey)
	if err != ErrInvalidKey {
		t.Errorf("Expected ErrInvalidKey for short key, got %v", err)
	}

	// 长密钥
	longKey := make([]byte, 64)
	_, err = Encrypt([]byte("test"), longKey)
	if err != ErrInvalidKey {
		t.Errorf("Expected ErrInvalidKey for long key, got %v", err)
	}
}

func TestVersionCheck(t *testing.T) {
	key := DeriveKey("version-test")
	plaintext := []byte("test")
	
	ciphertext, _ := Encrypt(plaintext, key)
	
	// 修改版本号
	corrupted := make([]byte, len(ciphertext))
	copy(corrupted, ciphertext)
	corrupted[NonceSize+4] = 99 // 非支持的版本
	
	_, err := Decrypt(corrupted, key)
	if err == nil {
		t.Error("Unsupported version should fail")
	}
}

func BenchmarkEncrypt(b *testing.B) {
	key := DeriveKey("benchmark-key")
	data := make([]byte, 1024*1024) // 1MB
	for i := range data {
		data[i] = byte(i)
	}

	b.ResetTimer()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		_, _ = Encrypt(data, key)
	}
}

func BenchmarkDecrypt(b *testing.B) {
	key := DeriveKey("benchmark-key")
	data := make([]byte, 1024*1024)
	for i := range data {
		data[i] = byte(i)
	}
	ciphertext, _ := Encrypt(data, key)

	b.ResetTimer()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		_, _ = Decrypt(ciphertext, key)
	}
}