# File Locker Makefile
BINARY_NAME=file-locker
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
BUILD_TIME=$(shell date -u '+%Y-%m-%d_%H:%M:%S')
GIT_COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
LDFLAGS=-ldflags="-s -w -X main.version=$(VERSION) -X main.buildTime=$(BUILD_TIME) -X main.gitCommit=$(GIT_COMMIT)"

.PHONY: build cross-build release test lint clean install uninstall help

# 默认目标
help:
	@echo "File Locker Build System"
	@echo ""
	@echo "Usage: make <target>"
	@echo ""
	@echo "Targets:"
	@echo "  build         Build for current platform"
	@echo "  cross-build   Build for all platforms (Linux, macOS, Windows)"
	@echo "  release       Create release archives"
	@echo "  test          Run tests with race detection"
	@echo "  bench         Run benchmarks"
	@echo "  lint          Run linters"
	@echo "  install       Install to /usr/local/bin (Linux/macOS)"
	@echo "  uninstall     Remove from /usr/local/bin"
	@echo "  clean         Clean build artifacts"
	@echo "  help          Show this help"

# 构建当前平台
build:
	@echo "Building $(BINARY_NAME) v$(VERSION)..."
	@go build $(LDFLAGS) -o $(BINARY_NAME) .
	@echo "Done: ./$(BINARY_NAME)"

# 交叉编译所有平台
cross-build: clean
	@echo "Cross-building for all platforms..."
	@mkdir -p dist
	@GOOS=linux   GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_linux_amd64 .
	@GOOS=linux   GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_linux_arm64 .
	@GOOS=darwin  GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_darwin_amd64 .
	@GOOS=darwin  GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_darwin_arm64 .
	@GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_windows_amd64.exe .
	@GOOS=windows GOARCH=arm64 go build $(LDFLAGS) -o dist/$(BINARY_NAME)_windows_arm64.exe .
	@echo "Cross-build complete. Binaries in dist/"

# 创建发布包
release: cross-build
	@echo "Creating release archives..."
	@cd dist && \
	for f in $(BINARY_NAME)_*; do \
	  if [[ "$$f" == *.exe ]]; then \
	    zip -q "$$f.zip" "$$f"; \
	    echo "Created $$f.zip"; \
	  else \
	    tar -czf "$$f.tar.gz" "$$f"; \
	    echo "Created $$f.tar.gz"; \
	  fi; \
	done
	@echo "Release archives created in dist/"

# 运行测试
test:
	@echo "Running tests..."
	@go test -v -race -count=1 ./...

# 运行基准测试
bench:
	@echo "Running benchmarks..."
	@go test -bench=. -benchmem -run=^$ ./internal/...

# 代码检查
lint:
	@echo "Running linters..."
	@which golangci-lint >/dev/null 2>&1 || (echo "Installing golangci-lint..." && go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest)
	@golangci-lint run --timeout=5m

# 安装到系统 (Linux/macOS)
install: build
	@echo "Installing to /usr/local/bin..."
	@sudo cp $(BINARY_NAME) /usr/local/bin/
	@echo "Installed: /usr/local/bin/$(BINARY_NAME)"

# 卸载
uninstall:
	@echo "Removing from /usr/local/bin..."
	@sudo rm -f /usr/local/bin/$(BINARY_NAME)
	@echo "Uninstalled"

# 清理构建产物
clean:
	@echo "Cleaning..."
	@rm -f $(BINARY_NAME)
	@rm -rf dist/
	@go clean -cache
	@echo "Clean complete"

# 开发模式：监视文件变化并重新构建 (需要 entr)
dev:
	@which entr >/dev/null 2>&1 || (echo "Please install entr: brew install entr / apt install entr" && exit 1)
	@find . -name "*.go" | entr -c make build

# 生成文档
docs:
	@echo "Generating docs..."
	@mkdir -p docs
	@./$(BINARY_NAME) help > docs/cli-help.txt 2>&1 || true
	@./$(BINARY_NAME) lock -help > docs/lock-help.txt 2>&1 || true
	@./$(BINARY_NAME) unlock -help > docs/unlock-help.txt 2>&1 || true
	@echo "Docs generated in docs/"

# 验证构建
verify: build
	@echo "Verifying binary..."
	@./$(BINARY_NAME) version
	@./$(BINARY_NAME) help
	@./$(BINARY_NAME) lock -help
	@./$(BINARY_NAME) unlock -help
	@echo "Verification complete"