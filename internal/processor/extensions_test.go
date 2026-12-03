package processor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"file-locker/internal/crypto"
)

func TestProcessorExtensionFilter(t *testing.T) {
	files := map[string]string{
		"doc.txt":     "text file",
		"photo.JPG":   "uppercase extension",
		"image.jpg":   "image",
		"report.pdf":  "pdf",
		"archive.zip": "zip",
		"noext":       "no extension",
	}
	dir := writeTestFiles(t, files)
	key := crypto.DeriveKey("filter-key")

	// 只加密 jpg 和 pdf (可变参数形式 "jpg"、"pdf"，不带点)
	proc := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(key), 4, false, "jpg", "pdf")
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Encrypt with filter failed: %v", err)
	}

	// 只收集到匹配过滤条件的 3 个文件 (.JPG 大写也算)
	if stats := proc.GetStats(); stats.TotalFiles != 3 {
		t.Errorf("Expected 3 files matching filter, got %d", stats.TotalFiles)
	}

	// 匹配的文件已加密，且大小写不敏感
	for _, name := range []string{"photo.JPG", "image.jpg", "report.pdf"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("Read %s: %v", name, err)
		}
		if !crypto.IsLockedFile(data) {
			t.Errorf("%s should be encrypted", name)
		}
	}

	// 不匹配的文件保持原样
	for name, want := range map[string]string{
		"doc.txt":     files["doc.txt"],
		"archive.zip": files["archive.zip"],
		"noext":       files["noext"],
	} {
		data, _ := os.ReadFile(filepath.Join(dir, name))
		if string(data) != want {
			t.Errorf("%s should not be modified, got %q", name, data)
		}
	}

	// 用相同过滤条件解密，恢复且不影响其他文件
	proc2 := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(key), 4, false, ".jpg", ".pdf")
	if err := proc2.Process(context.Background(), false); err != nil {
		t.Fatalf("Decrypt with filter failed: %v", err)
	}
	if stats := proc2.GetStats(); stats.Errors != 0 {
		t.Fatalf("Decrypt finished with %d errors", stats.Errors)
	}
	checkFiles(t, dir, files)
}

func TestProcessorNoFilterProcessesAll(t *testing.T) {
	files := map[string]string{
		"a.txt": "a",
		"b.jpg": "b",
		"c.pdf": "c",
		"noext": "d",
	}
	dir := writeTestFiles(t, files)

	// 不传扩展名: 处理全部文件
	proc := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(crypto.DeriveKey("nofilter-key")), 4, false)
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Encrypt without filter failed: %v", err)
	}
	if stats := proc.GetStats(); stats.TotalFiles != int64(len(files)) {
		t.Errorf("Expected %d files without filter, got %d", len(files), stats.TotalFiles)
	}
	checkAllLocked(t, dir, []string{"a.txt", "b.jpg", "c.pdf", "noext"})
}

func TestProcessorExtensionFilterDryRun(t *testing.T) {
	files := map[string]string{
		"keep.txt": "keep",
		"lock.jpg": "lock",
	}
	dir := writeTestFiles(t, files)

	// dry-run 同样遵循过滤条件，且不修改任何文件
	proc := NewProcessorWithCipher(dir, crypto.NewSymmetricCipher(crypto.DeriveKey("dryrun-key")), 2, true, "jpg")
	if err := proc.Process(context.Background(), true); err != nil {
		t.Fatalf("Dry run with filter failed: %v", err)
	}
	if stats := proc.GetStats(); stats.TotalFiles != 1 {
		t.Errorf("Expected 1 file matching filter in dry run, got %d", stats.TotalFiles)
	}
	checkFiles(t, dir, files)
}

func TestParseExtensions(t *testing.T) {
	cases := []struct {
		spec string
		want []string
	}{
		{"jpg", []string{".jpg"}},
		{"jpg,png,pdf", []string{".jpg", ".png", ".pdf"}},
		{".jpg,.png", []string{".jpg", ".png"}},
		{" jpg , PNG , .Pdf ", []string{".jpg", ".png", ".pdf"}},
		{"jpg,JPG,png", []string{".jpg", ".png"}}, // 大小写去重
		{"jpg,,png,", []string{".jpg", ".png"}},   // 忽略空项
	}
	for _, tc := range cases {
		got, err := ParseExtensions(tc.spec)
		if err != nil {
			t.Errorf("ParseExtensions(%q) failed: %v", tc.spec, err)
			continue
		}
		if len(got) != len(tc.want) {
			t.Errorf("ParseExtensions(%q) = %v, want %v", tc.spec, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("ParseExtensions(%q)[%d] = %q, want %q", tc.spec, i, got[i], tc.want[i])
			}
		}
	}

	for _, spec := range []string{"", " , ", ",,,"} {
		if got, err := ParseExtensions(spec); err == nil {
			t.Errorf("ParseExtensions(%q) should fail, got %v", spec, got)
		}
	}
}
