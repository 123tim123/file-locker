package crypto

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// AsymmetricVersion 非对称加密文件格式版本
const AsymmetricVersion = 2

// DefaultRSAKeyBits 默认RSA密钥长度
const DefaultRSAKeyBits = 4096

// MinRSAKeyBits 允许的最小RSA密钥长度
const MinRSAKeyBits = 2048

// MaxRSAKeyBits 允许的最大RSA密钥长度
const MaxRSAKeyBits = 8192

// maxEncryptedKeySize 封装后数据密钥的最大长度 (RSA-8192 = 1024 bytes)
const maxEncryptedKeySize = MaxRSAKeyBits / 8

// ErrInvalidPublicKey 无效公钥错误
var ErrInvalidPublicKey = errors.New("invalid public key")

// ErrInvalidPrivateKey 无效私钥错误
var ErrInvalidPrivateKey = errors.New("invalid private key")

// ErrKeyTooSmall RSA密钥长度不足
var ErrKeyTooSmall = errors.New("RSA key too small: minimum 2048 bits required")

// ErrAsymmetricFile 文件使用公钥加密，需要私钥才能解密
var ErrAsymmetricFile = errors.New("file was encrypted with a public key: a private key is required to decrypt")

// ErrSymmetricFile 文件使用对称密钥加密，需要原密钥才能解密
var ErrSymmetricFile = errors.New("file was encrypted with a symmetric key: the original key is required to decrypt")

// GenerateKeyPair 生成新的RSA密钥对
func GenerateKeyPair(bits int) (*rsa.PrivateKey, error) {
	if bits < MinRSAKeyBits || bits > MaxRSAKeyBits {
		return nil, fmt.Errorf("invalid RSA key size %d: must be between %d and %d bits", bits, MinRSAKeyBits, MaxRSAKeyBits)
	}
	return rsa.GenerateKey(rand.Reader, bits)
}

// EncodePrivateKeyPEM 将私钥编码为PKCS#8 PEM ("PRIVATE KEY")
func EncodePrivateKeyPEM(priv *rsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodePublicKeyPEM 将公钥编码为PKIX PEM ("PUBLIC KEY")
func EncodePublicKeyPEM(pub *rsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("encode public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM 解析私钥PEM
// 支持PKCS#8 ("PRIVATE KEY") 和PKCS#1 ("RSA PRIVATE KEY") 两种格式，兼容openssl生成密钥
func ParsePrivateKeyPEM(pemData []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM data found", ErrInvalidPrivateKey)
	}

	var priv *rsa.PrivateKey
	switch block.Type {
	case "PRIVATE KEY":
		key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
		}
		var ok bool
		if priv, ok = key.(*rsa.PrivateKey); !ok {
			return nil, fmt.Errorf("%w: not an RSA key", ErrInvalidPrivateKey)
		}
	case "RSA PRIVATE KEY":
		// 旧式加密PEM (带DEK-Info头)
		if _, encrypted := block.Headers["DEK-Info"]; encrypted {
			return nil, fmt.Errorf("%w: encrypted private keys are not supported", ErrInvalidPrivateKey)
		}
		var err error
		if priv, err = x509.ParsePKCS1PrivateKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPrivateKey, err)
		}
	case "ENCRYPTED PRIVATE KEY":
		return nil, fmt.Errorf("%w: encrypted private keys are not supported", ErrInvalidPrivateKey)
	default:
		return nil, fmt.Errorf("%w: unsupported PEM type %q", ErrInvalidPrivateKey, block.Type)
	}

	return priv, nil
}

// ParsePublicKeyPEM 解析公钥PEM
// 支持PKIX ("PUBLIC KEY") 和PKCS#1 ("RSA PUBLIC KEY") 两种格式，兼容openssl生成密钥
func ParsePublicKeyPEM(pemData []byte) (*rsa.PublicKey, error) {
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM data found", ErrInvalidPublicKey)
	}

	var pub *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
		}
		var ok bool
		if pub, ok = key.(*rsa.PublicKey); !ok {
			return nil, fmt.Errorf("%w: not an RSA key", ErrInvalidPublicKey)
		}
	case "RSA PUBLIC KEY":
		var err error
		if pub, err = x509.ParsePKCS1PublicKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported PEM type %q", ErrInvalidPublicKey, block.Type)
	}

	return pub, nil
}

// PublicKeyFingerprint 计算公钥指纹 (SHA-256 of PKIX DER，十六进制)
// 私钥对应的指纹可由 PublicKeyFingerprint(&priv.PublicKey) 得到，两者一致
func PublicKeyFingerprint(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// EncryptAsymmetric 使用RSA公钥加密数据 (非对称加密)
//
// RSA本身只能加密几百字节，因此采用混合加密: 每次调用随机生成一把32字节数据密钥 (DEK)
// 用于AES-256-GCM加密数据，DEK再用RSA-OAEP(SHA-256)封装后写入文件头。
// 只有持有对应私钥才能还原DEK并解密。
//
// 文件格式: [Nonce:12][Magic:4="FLCK"][Ver:1=2][EncKeyLen:2][Reserved:1][EncDataKey:EncKeyLen][Ciphertext+Tag]
func EncryptAsymmetric(plaintext []byte, pub *rsa.PublicKey) ([]byte, error) {
	if pub == nil || pub.N == nil {
		return nil, ErrInvalidPublicKey
	}
	if pub.N.BitLen() < MinRSAKeyBits {
		return nil, ErrKeyTooSmall
	}

	// 生成随机数据密钥
	dataKey := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, dataKey); err != nil {
		return nil, err
	}

	// 用公钥封装数据密钥
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, dataKey, nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt data key: %w", err)
	}

	// 用数据密钥加密数据
	nonce, ciphertext, err := encryptAESGCM(plaintext, dataKey)
	if err != nil {
		return nil, err
	}

	// 构建文件头: Nonce(12) + Magic(4) + Version(1) + EncKeyLen(2) + Reserved(1)
	header := make([]byte, HeaderSize)
	copy(header[0:NonceSize], nonce)
	copy(header[NonceSize:NonceSize+4], MagicBytes[:])
	header[NonceSize+4] = AsymmetricVersion
	binary.BigEndian.PutUint16(header[NonceSize+5:NonceSize+7], uint16(len(encKey)))
	// 最后1字节保留，已初始化为0

	// 组合: Header + EncDataKey + Ciphertext
	result := make([]byte, 0, HeaderSize+len(encKey)+len(ciphertext))
	result = append(result, header...)
	result = append(result, encKey...)
	result = append(result, ciphertext...)

	return result, nil
}

// DecryptAsymmetric 使用RSA私钥解密数据 (非对称加密)
func DecryptAsymmetric(ciphertext []byte, priv *rsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, ErrInvalidPrivateKey
	}

	version, nonce, err := parseHeader(ciphertext)
	if err != nil {
		return nil, err
	}

	// 检查版本
	if version == Version {
		return nil, ErrSymmetricFile
	}
	if version != AsymmetricVersion {
		return nil, fmt.Errorf("unsupported file version: %d", version)
	}

	// 解析封装密钥长度
	encKeyLen := int(binary.BigEndian.Uint16(ciphertext[NonceSize+5 : NonceSize+7]))
	if encKeyLen == 0 || encKeyLen > maxEncryptedKeySize {
		return nil, ErrInvalidFile
	}
	if len(ciphertext) < HeaderSize+encKeyLen {
		return nil, ErrInvalidFile
	}

	encKey := ciphertext[HeaderSize : HeaderSize+encKeyLen]
	body := ciphertext[HeaderSize+encKeyLen:]

	// 用私钥还原数据密钥 (密钥不匹配或数据被篡改时OAEP解密失败)
	dataKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, encKey, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	if len(dataKey) != KeySize {
		return nil, ErrDecryptFailed
	}

	return decryptAESGCM(nonce, body, dataKey)
}

// SymmetricCipher 对称加密器 (AES-256-GCM)
type SymmetricCipher struct {
	key []byte
}

// NewSymmetricCipher 创建对称加密器，key必须为32字节 (可由DeriveKey派生)
func NewSymmetricCipher(key []byte) *SymmetricCipher {
	return &SymmetricCipher{key: key}
}

// Encrypt 加密数据
func (c *SymmetricCipher) Encrypt(plaintext []byte) ([]byte, error) {
	return Encrypt(plaintext, c.key)
}

// Decrypt 解密数据
func (c *SymmetricCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	return Decrypt(ciphertext, c.key)
}

// AsymmetricCipher 非对称加密器 (RSA-OAEP + AES-256-GCM混合加密)
// 加密只需公钥，解密只需私钥，不用的那个可以传nil
type AsymmetricCipher struct {
	publicKey  *rsa.PublicKey
	privateKey *rsa.PrivateKey
}

// NewAsymmetricCipher 创建非对称加密器
func NewAsymmetricCipher(publicKey *rsa.PublicKey, privateKey *rsa.PrivateKey) *AsymmetricCipher {
	return &AsymmetricCipher{publicKey: publicKey, privateKey: privateKey}
}

// Encrypt 使用公钥加密数据
func (c *AsymmetricCipher) Encrypt(plaintext []byte) ([]byte, error) {
	return EncryptAsymmetric(plaintext, c.publicKey)
}

// Decrypt 使用私钥解密数据
func (c *AsymmetricCipher) Decrypt(ciphertext []byte) ([]byte, error) {
	return DecryptAsymmetric(ciphertext, c.privateKey)
}
