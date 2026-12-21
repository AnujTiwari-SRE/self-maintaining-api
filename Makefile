GO ?= go
build:
	$(GO) build -trimpath -ldflags="-s -w" -o sma .
test:
	$(GO) vet ./... && $(GO) test ./...
release: test
	mkdir -p dist
	GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o dist/sma-linux-amd64 .
	GOOS=darwin GOARCH=arm64 $(GO) build -trimpath -ldflags="-s -w" -o dist/sma-darwin-arm64 .
	GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags="-s -w" -o dist/sma-windows-amd64.exe .
	cd dist && sha256sum sma-* > checksums.txt && cat checksums.txt
