package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// KeySize 密钥大小 (32 bytes = 256 bits)
const KeySize = 32

// NonceSize Nonce大小 (12 bytes = 96 bits, GCM标准)
const NonceSize = 12

// HeaderSize 文件头大小: Nonce(12) + 标识符(4) + 版本(1) + 保留(3) = 20 bytes
const HeaderSize = 20

// MagicBytes 文件标识符 "FLCK"
var MagicBytes = [4]byte{0x46, 0x4C, 0x43, 0x4B}

// Version 对称加密文件格式版本
const Version = 1

// ErrInvalidKey 无效密钥错误
var ErrInvalidKey = errors.New("invalid key: must be 32 bytes after SHA256")

// ErrInvalidFile 无效文件格式错误
var ErrInvalidFile = errors.New("invalid file format: not a locked file")

// ErrDecryptFailed 解密失败错误
var ErrDecryptFailed = errors.New("decryption failed: wrong key or corrupted file")

// DeriveKey 从用户输入的key派生32字节密钥
func DeriveKey(userKey string) []byte {
	hash := sha256.Sum256([]byte(userKey))
	return hash[:]
}

// Encrypt 加密数据 (对称加密)
//
// 文件格式: [Nonce:12][Magic:4="FLCK"][Ver:1=1][Reserved:3][Ciphertext+Tag]
func Encrypt(plaintext []byte, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}

	nonce, ciphertext, err := encryptAESGCM(plaintext, key)
	if err != nil {
		return nil, err
	}

	// 构建文件头: Nonce(12) + Magic(4) + Version(1) + Reserved(3)
	header := make([]byte, HeaderSize)
	copy(header[0:NonceSize], nonce)
	copy(header[NonceSize:NonceSize+4], MagicBytes[:])
	header[NonceSize+4] = Version
	// 保留3字节已初始化为0

	// 组合: Header + Ciphertext
	result := make([]byte, HeaderSize+len(ciphertext))
	copy(result[0:HeaderSize], header)
	copy(result[HeaderSize:], ciphertext)

	return result, nil
}

// Decrypt 解密数据 (对称加密)
func Decrypt(ciphertext []byte, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}

	version, nonce, err := parseHeader(ciphertext)
	if err != nil {
		return nil, err
	}

	// 检查版本
	if version == AsymmetricVersion {
		return nil, ErrAsymmetricFile
	}
	if version != Version {
		return nil, fmt.Errorf("unsupported file version: %d", version)
	}

	return decryptAESGCM(nonce, ciphertext[HeaderSize:], key)
}

// IsLockedFile 检查文件是否已被加密 (对称或非对称)
func IsLockedFile(data []byte) bool {
	if len(data) < HeaderSize {
		return false
	}
	var magic [4]byte
	copy(magic[:], data[NonceSize:NonceSize+4])
	return magic == MagicBytes
}

// KeyToHex 将密钥转为十六进制字符串
func KeyToHex(key []byte) string {
	return hex.EncodeToString(key)
}

// HexToKey 从十六进制字符串恢复密钥
func HexToKey(hexStr string) ([]byte, error) {
	return hex.DecodeString(hexStr)
}

// encryptAESGCM 使用AES-256-GCM加密，返回随机Nonce和密文 (密文末尾含16字节认证标签)
func encryptAESGCM(plaintext, key []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}

	nonce = make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}

	return nonce, gcm.Seal(nil, nonce, plaintext, nil), nil
}

// decryptAESGCM 使用AES-256-GCM解密，认证失败返回ErrDecryptFailed
func decryptAESGCM(nonce, ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	return plaintext, nil
}

// parseHeader 校验文件头，返回版本号和Nonce (对称与非对称格式的前17字节布局相同)
func parseHeader(data []byte) (version byte, nonce []byte, err error) {
	if len(data) < HeaderSize {
		return 0, nil, ErrInvalidFile
	}

	header := data[:HeaderSize]

	// 检查Magic Bytes
	var magic [4]byte
	copy(magic[:], header[NonceSize:NonceSize+4])
	if magic != MagicBytes {
		return 0, nil, ErrInvalidFile
	}

	return header[NonceSize+4], header[:NonceSize], nil
}
