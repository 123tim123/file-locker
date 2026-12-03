package processor

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"file-locker/internal/crypto"
)

// Stats 处理统计信息
type Stats struct {
	TotalFiles    int64
	ProcessedFiles int64
	TotalBytes    int64
	ProcessedBytes int64
	Errors        int64
	StartTime     time.Time
	mu            sync.Mutex
	ErrorDetails  []error
}

// Cipher 加密器接口，由具体的加密方式实现 (对称: crypto.SymmetricCipher, 非对称: crypto.AsymmetricCipher)
type Cipher interface {
	Encrypt(plaintext []byte) ([]byte, error)
	Decrypt(ciphertext []byte) ([]byte, error)
}

// Processor 文件处理器
type Processor struct {
	rootPath    string
	cipher      Cipher
	workerCount int
	stats       *Stats
	dryRun      bool
	extensions  map[string]bool // 非空时只处理这些扩展名 (小写、带点) 的文件
}

// NewProcessor 创建新的处理器 (对称加密，key为32字节派生密钥)
func NewProcessor(rootPath string, key []byte, workerCount int, dryRun bool) *Processor {
	return NewProcessorWithCipher(rootPath, crypto.NewSymmetricCipher(key), workerCount, dryRun)
}

// NewProcessorWithCipher 创建使用指定加密器的处理器
// 可选传入扩展名列表 (如 "jpg"、".PDF") 只处理指定类型的文件，不传则处理全部文件
func NewProcessorWithCipher(rootPath string, cipher Cipher, workerCount int, dryRun bool, extensions ...string) *Processor {
	if workerCount <= 0 {
		workerCount = runtime.NumCPU()
	}
	var extFilter map[string]bool
	if len(extensions) > 0 {
		extFilter = make(map[string]bool, len(extensions))
		for _, ext := range extensions {
			// 跳过空串和孤立的点，避免意外匹配到无扩展名的文件
			if normalized := normalizeExt(ext); normalized != "" && normalized != "." {
				extFilter[normalized] = true
			}
		}
	}
	return &Processor{
		rootPath:    rootPath,
		cipher:      cipher,
		workerCount: workerCount,
		dryRun:      dryRun,
		extensions:  extFilter,
		stats: &Stats{
			StartTime: time.Now(),
		},
	}
}

// ParseExtensions 解析逗号分隔的扩展名列表 (如 "jpg, .png, PDF")，
// 统一为小写、带点格式并去重；没有有效项时返回错误
func ParseExtensions(spec string) ([]string, error) {
	seen := make(map[string]bool)
	var result []string
	for _, part := range strings.Split(spec, ",") {
		ext := normalizeExt(part)
		if ext == "" || ext == "." {
			continue
		}
		if !seen[ext] {
			seen[ext] = true
			result = append(result, ext)
		}
	}
	if len(result) == 0 {
		return nil, fmt.Errorf("no valid file types in %q (example: -types jpg,png,pdf)", spec)
	}
	return result, nil
}

// normalizeExt 统一扩展名格式: 去除空白、转小写、补前导点
func normalizeExt(ext string) string {
	ext = strings.ToLower(strings.TrimSpace(ext))
	if ext != "" && ext[0] != '.' {
		ext = "." + ext
	}
	return ext
}

// Process 加密/解密处理入口
func (p *Processor) Process(ctx context.Context, encrypt bool) error {
	// 检查 context 是否已取消
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	// 收集所有文件
	files, err := p.collectFiles()
	if err != nil {
		return fmt.Errorf("collect files: %w", err)
	}

	p.stats.TotalFiles = int64(len(files))
	for _, f := range files {
		p.stats.TotalBytes += f.Size
	}

	if p.dryRun {
		fmt.Printf("[DRY RUN] Would process %d files (%.2f MB)\n", len(files), float64(p.stats.TotalBytes)/1024/1024)
		return nil
	}

	// 创建工作池
	fileChan := make(chan FileTask, len(files))
	resultChan := make(chan FileResult, len(files))

	// 启动工作协程
	var wg sync.WaitGroup
	for i := 0; i < p.workerCount; i++ {
		wg.Add(1)
		go p.worker(ctx, fileChan, resultChan, encrypt, &wg)
	}

	// 发送任务
	go func() {
		defer close(fileChan)
		for _, f := range files {
			select {
			case fileChan <- f:
			case <-ctx.Done():
				return
			}
		}
	}()

	// 收集结果
	go func() {
		wg.Wait()
		close(resultChan)
	}()

	// 处理结果
	for result := range resultChan {
		atomic.AddInt64(&p.stats.ProcessedFiles, 1)
		atomic.AddInt64(&p.stats.ProcessedBytes, result.Size)
		if result.Err != nil {
			atomic.AddInt64(&p.stats.Errors, 1)
			p.stats.mu.Lock()
			p.stats.ErrorDetails = append(p.stats.ErrorDetails, fmt.Errorf("%s: %w", result.Path, result.Err))
			p.stats.mu.Unlock()
			fmt.Printf("ERROR: %s: %v\n", result.Path, result.Err)
		} else {
			action := "Encrypted"
			if !encrypt {
				action = "Decrypted"
			}
			fmt.Printf("%s: %s (%.2f KB)\n", action, result.Path, float64(result.Size)/1024)
		}
	}

	return nil
}

// FileTask 文件任务
type FileTask struct {
	Path string
	Size int64
}

// FileResult 文件处理结果
type FileResult struct {
	Path string
	Size int64
	Err  error
}

// collectFiles 收集所有需要处理的文件
func (p *Processor) collectFiles() ([]FileTask, error) {
	var files []FileTask

	err := filepath.WalkDir(p.rootPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			// 记录错误但继续处理其他文件
			fmt.Printf("Warning: cannot access %s: %v\n", path, err)
			return nil
		}

		// 跳过目录
		if d.IsDir() {
			return nil
		}

		// 扩展名过滤: 指定了文件类型时跳过不匹配的文件
		if len(p.extensions) > 0 && !p.extensions[strings.ToLower(filepath.Ext(path))] {
			return nil
		}

		// 获取文件信息
		info, err := d.Info()
		if err != nil {
			return nil
		}

		// 跳过符号链接
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}

		files = append(files, FileTask{
			Path: path,
			Size: info.Size(),
		})
		return nil
	})

	return files, err
}

// worker 工作协程
func (p *Processor) worker(ctx context.Context, tasks <-chan FileTask, results chan<- FileResult, encrypt bool, wg *sync.WaitGroup) {
	defer wg.Done()

	for {
		select {
		case task, ok := <-tasks:
			if !ok {
				return
			}

			var err error
			if encrypt {
				err = p.encryptFile(task.Path)
			} else {
				err = p.decryptFile(task.Path)
			}

			results <- FileResult{
				Path: task.Path,
				Size: task.Size,
				Err:  err,
			}

		case <-ctx.Done():
			return
		}
	}
}

// encryptFile 加密单个文件
func (p *Processor) encryptFile(path string) error {
	// 读取文件
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}

	// 检查是否已经加密
	if crypto.IsLockedFile(data) {
		return fmt.Errorf("already encrypted")
	}

	// 加密
	encrypted, err := p.cipher.Encrypt(data)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}

	// 写回文件 (原子写入: 先写临时文件再重命名)
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, encrypted, 0644); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}

// decryptFile 解密单个文件
func (p *Processor) decryptFile(path string) error {
	// 读取文件
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}

	// 检查是否为加密文件
	if !crypto.IsLockedFile(data) {
		return fmt.Errorf("not a locked file")
	}

	// 解密
	decrypted, err := p.cipher.Decrypt(data)
	if err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}

	// 写回文件
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, decrypted, 0644); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return fmt.Errorf("rename temp file: %w", err)
	}

	return nil
}

// GetStats 获取统计信息
func (p *Processor) GetStats() *Stats {
	return p.stats
}

// PrintStats 打印统计信息
func (p *Processor) PrintStats() {
	stats := p.GetStats()
	elapsed := time.Since(stats.StartTime)
	
	fmt.Printf("\n=== Processing Complete ===\n")
	fmt.Printf("Total files:     %d\n", stats.TotalFiles)
	fmt.Printf("Processed:       %d\n", stats.ProcessedFiles)
	fmt.Printf("Errors:          %d\n", stats.Errors)
	fmt.Printf("Total size:      %.2f MB\n", float64(stats.TotalBytes)/1024/1024)
	fmt.Printf("Processed size:  %.2f MB\n", float64(stats.ProcessedBytes)/1024/1024)
	fmt.Printf("Time elapsed:    %v\n", elapsed.Round(time.Millisecond))
	
	if stats.ProcessedFiles > 0 && elapsed > 0 {
		speed := float64(stats.ProcessedBytes) / elapsed.Seconds() / 1024 / 1024
		fmt.Printf("Average speed:   %.2f MB/s\n", speed)
	}
	
	if len(stats.ErrorDetails) > 0 {
		fmt.Printf("\nErrors detail:\n")
		for _, e := range stats.ErrorDetails {
			fmt.Printf("  - %v\n", e)
		}
	}
}