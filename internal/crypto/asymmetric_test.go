package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// gcmTagSize GCM认证标签长度
const gcmTagSize = 16

var (
	testKeyPair     *rsa.PrivateKey
	testKeyPairOnce sync.Once
)

// sharedTestKey 返回所有测试共享的RSA密钥对 (2048位，生成较快)
func sharedTestKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	testKeyPairOnce.Do(func() {
		priv, err := rsa.GenerateKey(rand.Reader, MinRSAKeyBits)
		if err != nil {
			t.Fatalf("Generate test key: %v", err)
		}
		testKeyPair = priv
	})
	return testKeyPair
}

// encryptedKeyLen 从v2文件头读取封装密钥长度
func encryptedKeyLen(data []byte) int {
	return int(binary.BigEndian.Uint16(data[NonceSize+5 : NonceSize+7]))
}

func TestGenerateKeyPair(t *testing.T) {
	for _, bits := range []int{1024, 0, -1, MaxRSAKeyBits + 1} {
		if _, err := GenerateKeyPair(bits); err == nil {
			t.Errorf("GenerateKeyPair(%d) should fail", bits)
		}
	}

	priv, err := GenerateKeyPair(MinRSAKeyBits)
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if got := priv.N.BitLen(); got != MinRSAKeyBits {
		t.Errorf("Key size = %d, want %d", got, MinRSAKeyBits)
	}
	if err := priv.Validate(); err != nil {
		t.Errorf("Generated key is invalid: %v", err)
	}
}

func TestKeyPEMRoundTrip(t *testing.T) {
	priv := sharedTestKey(t)

	privPEM, err := EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodePrivateKeyPEM failed: %v", err)
	}
	if !bytes.HasPrefix(privPEM, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Errorf("Unexpected private key PEM header: %q", firstLine(privPEM))
	}

	parsedPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKeyPEM failed: %v", err)
	}
	if !parsedPriv.Equal(priv) {
		t.Error("Private key round-trip mismatch")
	}

	pubPEM, err := EncodePublicKeyPEM(&priv.PublicKey)
	if err != nil {
		t.Fatalf("EncodePublicKeyPEM failed: %v", err)
	}
	if !bytes.HasPrefix(pubPEM, []byte("-----BEGIN PUBLIC KEY-----")) {
		t.Errorf("Unexpected public key PEM header: %q", firstLine(pubPEM))
	}

	parsedPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM failed: %v", err)
	}
	if !parsedPub.Equal(&priv.PublicKey) {
		t.Error("Public key round-trip mismatch")
	}
}

// openssl genrsa / openssl rsa -RSAPublicKey_out 输出的是PKCS#1格式
func TestParsePKCS1PEM(t *testing.T) {
	priv := sharedTestKey(t)

	pkcs1Priv := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	parsed, err := ParsePrivateKeyPEM(pkcs1Priv)
	if err != nil {
		t.Errorf("Parse PKCS#1 private key failed: %v", err)
	} else if !parsed.Equal(priv) {
		t.Error("PKCS#1 private key round-trip mismatch")
	}

	pkcs1Pub := pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&priv.PublicKey)})
	parsedPub, err := ParsePublicKeyPEM(pkcs1Pub)
	if err != nil {
		t.Errorf("Parse PKCS#1 public key failed: %v", err)
	} else if !parsedPub.Equal(&priv.PublicKey) {
		t.Error("PKCS#1 public key round-trip mismatch")
	}
}

func TestParseInvalidPEM(t *testing.T) {
	priv := sharedTestKey(t)
	privPEM, _ := EncodePrivateKeyPEM(priv)
	pubPEM, _ := EncodePublicKeyPEM(&priv.PublicKey)

	// 非RSA密钥
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("Generate ECDSA key: %v", err)
	}
	ecPrivDER, _ := x509.MarshalPKCS8PrivateKey(ecKey)
	ecPubDER, _ := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)

	privateKeyCases := map[string][]byte{
		"not pem":             []byte("not a pem file"),
		"empty":               nil,
		"ecdsa key":           pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecPrivDER}),
		"public key as priv":  pubPEM,
		"corrupted der":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"corrupted pkcs1 der": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"encrypted pkcs8":     pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"encrypted legacy": pem.EncodeToMemory(&pem.Block{
			Type: "RSA PRIVATE KEY", Bytes: []byte{1, 2, 3},
			Headers: map[string]string{"DEK-Info": "AES-256-CBC,0000000000000000"},
		}),
	}
	for name, data := range privateKeyCases {
		if _, err := ParsePrivateKeyPEM(data); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Errorf("ParsePrivateKeyPEM(%s): expected ErrInvalidPrivateKey, got %v", name, err)
		}
	}

	publicKeyCases := map[string][]byte{
		"not pem":             []byte("not a pem file"),
		"empty":               nil,
		"ecdsa key":           pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecPubDER}),
		"private key as pub":  privPEM,
		"corrupted der":       pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}),
		"corrupted pkcs1 der": pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: []byte{1, 2, 3}}),
		"certificate":         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	}
	for name, data := range publicKeyCases {
		if _, err := ParsePublicKeyPEM(data); !errors.Is(err, ErrInvalidPublicKey) {
			t.Errorf("ParsePublicKeyPEM(%s): expected ErrInvalidPublicKey, got %v", name, err)
		}
	}
}

func TestAsymmetricEncryptDecrypt(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := []byte("Hello, World! This is a test message for asymmetric encryption.")

	ciphertext, err := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}

	// 密文不同于明文，且被识别为已加密文件
	if bytes.Equal(ciphertext, plaintext) {
		t.Error("Ciphertext should not equal plaintext")
	}
	if !IsLockedFile(ciphertext) {
		t.Error("Asymmetric encrypted data should be recognized as locked file")
	}

	// 文件头布局: 版本号 = 2, 封装密钥长度 = RSA模数长度
	if v := ciphertext[NonceSize+4]; v != AsymmetricVersion {
		t.Errorf("Version = %d, want %d", v, AsymmetricVersion)
	}
	if got := encryptedKeyLen(ciphertext); got != priv.Size() {
		t.Errorf("Encrypted key length = %d, want %d", got, priv.Size())
	}
	if ciphertext[NonceSize+7] != 0 {
		t.Errorf("Reserved byte should be 0, got %d", ciphertext[NonceSize+7])
	}
	wantLen := HeaderSize + priv.Size() + len(plaintext) + gcmTagSize
	if len(ciphertext) != wantLen {
		t.Errorf("Ciphertext length = %d, want %d", len(ciphertext), wantLen)
	}

	decrypted, err := DecryptAsymmetric(ciphertext, priv)
	if err != nil {
		t.Fatalf("DecryptAsymmetric failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Errorf("Decrypted data mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestAsymmetricEncryptIsRandomized(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := []byte("same plaintext")

	first, err := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}
	second, err := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}

	// 每个文件使用随机数据密钥和Nonce，相同明文的密文必须不同
	if bytes.Equal(first, second) {
		t.Error("Two encryptions of the same plaintext should differ")
	}
	if bytes.Equal(first[:NonceSize], second[:NonceSize]) {
		t.Error("Nonces should differ between encryptions")
	}
}

func TestAsymmetricEmptyData(t *testing.T) {
	priv := sharedTestKey(t)

	ciphertext, err := EncryptAsymmetric([]byte{}, &priv.PublicKey)
	if err != nil {
		t.Fatalf("Encrypt empty data failed: %v", err)
	}
	decrypted, err := DecryptAsymmetric(ciphertext, priv)
	if err != nil {
		t.Fatalf("Decrypt empty data failed: %v", err)
	}
	if len(decrypted) != 0 {
		t.Errorf("Empty data should decrypt to empty, got %d bytes", len(decrypted))
	}
}

func TestAsymmetricEncryptDecryptLarge(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := make([]byte, 1024*1024) // 1MB
	for i := range plaintext {
		plaintext[i] = byte(i % 256)
	}

	ciphertext, err := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if err != nil {
		t.Fatalf("Encrypt large data failed: %v", err)
	}
	decrypted, err := DecryptAsymmetric(ciphertext, priv)
	if err != nil {
		t.Fatalf("Decrypt large data failed: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Error("Large data decrypt mismatch")
	}
}

func TestAsymmetricWrongKeyFails(t *testing.T) {
	priv := sharedTestKey(t)
	ciphertext, err := EncryptAsymmetric([]byte("secret"), &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}

	other, err := rsa.GenerateKey(rand.Reader, MinRSAKeyBits)
	if err != nil {
		t.Fatalf("Generate other key: %v", err)
	}
	if _, err := DecryptAsymmetric(ciphertext, other); !errors.Is(err, ErrDecryptFailed) {
		t.Errorf("Decrypt with wrong private key: expected ErrDecryptFailed, got %v", err)
	}
}

func TestAsymmetricRequiresPrivateKey(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := []byte("secret")
	ciphertext, err := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}

	// 只有公钥无法解密
	if _, err := DecryptAsymmetric(ciphertext, nil); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("Decrypt with nil private key: expected ErrInvalidPrivateKey, got %v", err)
	}
	pubOnly := NewAsymmetricCipher(&priv.PublicKey, nil)
	if _, err := pubOnly.Decrypt(ciphertext); !errors.Is(err, ErrInvalidPrivateKey) {
		t.Errorf("Decrypt with public-key-only cipher: expected ErrInvalidPrivateKey, got %v", err)
	}

	// 没有公钥无法加密
	if _, err := EncryptAsymmetric(plaintext, nil); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("Encrypt with nil public key: expected ErrInvalidPublicKey, got %v", err)
	}
	if _, err := EncryptAsymmetric(plaintext, &rsa.PublicKey{}); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("Encrypt with empty public key: expected ErrInvalidPublicKey, got %v", err)
	}
	privOnly := NewAsymmetricCipher(nil, priv)
	if _, err := privOnly.Encrypt(plaintext); !errors.Is(err, ErrInvalidPublicKey) {
		t.Errorf("Encrypt with private-key-only cipher: expected ErrInvalidPublicKey, got %v", err)
	}
}

func TestAsymmetricRejectsSmallKey(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("Generate small key: %v", err)
	}
	if _, err := EncryptAsymmetric([]byte("test"), &small.PublicKey); !errors.Is(err, ErrKeyTooSmall) {
		t.Errorf("Encrypt with 1024-bit key: expected ErrKeyTooSmall, got %v", err)
	}
}

func TestAsymmetricCorruptedDataFails(t *testing.T) {
	priv := sharedTestKey(t)
	ciphertext, err := EncryptAsymmetric([]byte("test data"), &priv.PublicKey)
	if err != nil {
		t.Fatalf("EncryptAsymmetric failed: %v", err)
	}

	encKeyLen := encryptedKeyLen(ciphertext)
	positions := map[string]int{
		"nonce":           0,
		"encrypted key":   HeaderSize,
		"ciphertext body": HeaderSize + encKeyLen,
		"auth tag":        len(ciphertext) - 1,
	}
	for name, pos := range positions {
		corrupted := make([]byte, len(ciphertext))
		copy(corrupted, ciphertext)
		corrupted[pos] ^= 0xFF
		if _, err := DecryptAsymmetric(corrupted, priv); err == nil {
			t.Errorf("Decrypt with corrupted %s should fail", name)
		}
	}
}

func TestAsymmetricInvalidHeader(t *testing.T) {
	priv := sharedTestKey(t)
	ciphertext, _ := EncryptAsymmetric([]byte("test data"), &priv.PublicKey)

	// 封装密钥长度非法: 0 / 超过上限 / 合法上限但超出文件实际长度
	for _, length := range []int{0, maxEncryptedKeySize + 1, maxEncryptedKeySize} {
		data := make([]byte, len(ciphertext))
		copy(data, ciphertext)
		binary.BigEndian.PutUint16(data[NonceSize+5:NonceSize+7], uint16(length))
		if _, err := DecryptAsymmetric(data, priv); !errors.Is(err, ErrInvalidFile) {
			t.Errorf("Encrypted key length %d: expected ErrInvalidFile, got %v", length, err)
		}
	}

	// 少声明一个字节: 长度合法但内容错位，必须解密失败
	data := make([]byte, len(ciphertext))
	copy(data, ciphertext)
	binary.BigEndian.PutUint16(data[NonceSize+5:NonceSize+7], uint16(encryptedKeyLen(ciphertext)-1))
	if _, err := DecryptAsymmetric(data, priv); err == nil {
		t.Error("Encrypted key length shorter than actual should fail")
	}

	// 截断文件
	if _, err := DecryptAsymmetric(ciphertext[:HeaderSize-1], priv); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("Truncated header: expected ErrInvalidFile, got %v", err)
	}
	if _, err := DecryptAsymmetric(nil, priv); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("Empty data: expected ErrInvalidFile, got %v", err)
	}

	// 魔数不匹配
	data = make([]byte, len(ciphertext))
	copy(data, ciphertext)
	data[NonceSize] = 'X'
	if _, err := DecryptAsymmetric(data, priv); !errors.Is(err, ErrInvalidFile) {
		t.Errorf("Bad magic: expected ErrInvalidFile, got %v", err)
	}

	// 未知版本
	data = make([]byte, len(ciphertext))
	copy(data, ciphertext)
	data[NonceSize+4] = 99
	if _, err := DecryptAsymmetric(data, priv); err == nil {
		t.Error("Unsupported version should fail")
	}
}

// 对称与非对称文件不能混用解密方式，且错误信息要能指引用户
func TestCrossModeDecryptErrors(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := []byte("test data")
	key := DeriveKey("cross-mode-key")

	asymData, _ := EncryptAsymmetric(plaintext, &priv.PublicKey)
	if _, err := Decrypt(asymData, key); !errors.Is(err, ErrAsymmetricFile) {
		t.Errorf("Symmetric Decrypt on asymmetric file: expected ErrAsymmetricFile, got %v", err)
	}

	symData, _ := Encrypt(plaintext, key)
	if _, err := DecryptAsymmetric(symData, priv); !errors.Is(err, ErrSymmetricFile) {
		t.Errorf("Asymmetric Decrypt on symmetric file: expected ErrSymmetricFile, got %v", err)
	}
}

func TestPublicKeyFingerprint(t *testing.T) {
	priv := sharedTestKey(t)

	fp := PublicKeyFingerprint(&priv.PublicKey)
	if len(fp) != 64 {
		t.Errorf("Fingerprint length = %d, want 64", len(fp))
	}
	// 同一公钥指纹稳定
	if PublicKeyFingerprint(&priv.PublicKey) != fp {
		t.Error("Fingerprint should be deterministic")
	}
	// 公钥PEM重新解析后指纹不变
	pubPEM, _ := EncodePublicKeyPEM(&priv.PublicKey)
	parsed, err := ParsePublicKeyPEM(pubPEM)
	if err != nil {
		t.Fatalf("ParsePublicKeyPEM failed: %v", err)
	}
	if PublicKeyFingerprint(parsed) != fp {
		t.Error("Fingerprint should be identical after PEM round-trip")
	}

	other, _ := rsa.GenerateKey(rand.Reader, MinRSAKeyBits)
	if PublicKeyFingerprint(&other.PublicKey) == fp {
		t.Error("Different keys should have different fingerprints")
	}
}

func TestCipherAdapters(t *testing.T) {
	priv := sharedTestKey(t)
	plaintext := []byte("adapter test")
	key := DeriveKey("adapter-key")

	sym := NewSymmetricCipher(key)
	symData, err := sym.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("SymmetricCipher.Encrypt failed: %v", err)
	}
	symDecrypted, err := sym.Decrypt(symData)
	if err != nil || !bytes.Equal(symDecrypted, plaintext) {
		t.Errorf("SymmetricCipher round-trip failed: %v", err)
	}
	// 对称加密器与包级函数行为一致
	if _, err := Decrypt(symData, DeriveKey("wrong")); !errors.Is(err, ErrDecryptFailed) {
		t.Errorf("SymmetricCipher.Decrypt with wrong key: expected ErrDecryptFailed, got %v", err)
	}

	asym := NewAsymmetricCipher(&priv.PublicKey, priv)
	asymData, err := asym.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("AsymmetricCipher.Encrypt failed: %v", err)
	}
	asymDecrypted, err := asym.Decrypt(asymData)
	if err != nil || !bytes.Equal(asymDecrypted, plaintext) {
		t.Errorf("AsymmetricCipher round-trip failed: %v", err)
	}
}

// benchmarkKeySizes 基准测试覆盖的密钥长度
var benchmarkKeySizes = []int{2048, 3072, DefaultRSAKeyBits}

// BenchmarkRSAKeyWrap 每个文件封装/还原数据密钥的RSA开销 (与文件大小无关)
func BenchmarkRSAKeyWrap(b *testing.B) {
	dataKey := make([]byte, KeySize)
	for _, bits := range benchmarkKeySizes {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			b.Fatal(err)
		}
		encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, dataKey, nil)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(fmt.Sprintf("Encrypt%d", bits), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, dataKey, nil)
			}
		})
		b.Run(fmt.Sprintf("Decrypt%d", bits), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, encKey, nil)
			}
		})
	}
}

func BenchmarkEncryptAsymmetric(b *testing.B) {
	data := make([]byte, 1024*1024) // 1MB
	for i := range data {
		data[i] = byte(i)
	}

	for _, bits := range benchmarkKeySizes {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(fmt.Sprintf("RSA%d", bits), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				_, _ = EncryptAsymmetric(data, &priv.PublicKey)
			}
		})
	}
}

func BenchmarkDecryptAsymmetric(b *testing.B) {
	data := make([]byte, 1024*1024) // 1MB
	for i := range data {
		data[i] = byte(i)
	}

	for _, bits := range benchmarkKeySizes {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			b.Fatal(err)
		}
		ciphertext, err := EncryptAsymmetric(data, &priv.PublicKey)
		if err != nil {
			b.Fatal(err)
		}

		b.Run(fmt.Sprintf("RSA%d", bits), func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for i := 0; i < b.N; i++ {
				_, _ = DecryptAsymmetric(ciphertext, priv)
			}
		})
	}
}

func firstLine(data []byte) string {
	if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
		return string(data[:idx])
	}
	return string(data)
}
