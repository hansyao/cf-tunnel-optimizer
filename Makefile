SHELL := /bin/bash
TARGET := aarch64-unknown-linux-musl
OUT := target/$(TARGET)/release

.PHONY: build test arm64 check package
build:
	cargo build --locked --release
	cd probe && CGO_ENABLED=0 go build -buildvcs=false -mod=readonly -trimpath -ldflags='-s -w' -o ../target/release/cf-tunnel-probe .

arm64:
	cargo build --locked --release --target $(TARGET)
	cd probe && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -mod=readonly -trimpath -ldflags='-s -w' -o ../$(OUT)/cf-tunnel-probe .
	cd $(OUT) && sha256sum cf-tunnel-optimizer cf-tunnel-probe

package: arm64
	bash deploy/pack.sh

check:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings
	cd probe && go vet ./... && test -z "$$(gofmt -l .)"
	for script in deploy/*.sh; do bash -n "$$script" || exit 1; done
	node --check src/app.js

test:
	cargo test --locked
	cd probe && go test -mod=readonly ./...
	cargo build --locked
	python3 -B -m unittest discover -s tests -v