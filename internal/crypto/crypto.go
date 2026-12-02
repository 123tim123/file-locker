package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

// Version 当前版本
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

// Encrypt 加密数据
func Encrypt(plaintext []byte, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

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

// Decrypt 解密数据
func Decrypt(ciphertext []byte, key []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}

	if len(ciphertext) < HeaderSize {
		return nil, ErrInvalidFile
	}

	// 验证文件头
	header := ciphertext[:HeaderSize]
	
	// 检查Magic Bytes
	var magic [4]byte
	copy(magic[:], header[NonceSize:NonceSize+4])
	if magic != MagicBytes {
		return nil, ErrInvalidFile
	}

	// 检查版本
	version := header[NonceSize+4]
	if version != Version {
		return nil, errors.New("unsupported file version")
	}

	// 提取nonce
	nonce := header[:NonceSize]
	actualCiphertext := ciphertext[HeaderSize:]

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, actualCiphertext, nil)
	if err != nil {
		return nil, ErrDecryptFailed
	}

	return plaintext, nil
}

// IsLockedFile 检查文件是否已被加密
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