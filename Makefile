.PHONY: generate build test test-kernel

# Recompile bpf/xdpguard.c into internal/guard (needs clang and libbpf-dev).
generate:
	go generate ./...

build:
	go build -o xdpguard ./cmd/xdpguard

# Unit tests; the kernel tests skip without root.
test:
	go test ./...

# Runs the eBPF program in the kernel on crafted packets (BPF_PROG_TEST_RUN).
test-kernel:
	go test -c -o guard.test ./internal/guard
	sudo ./guard.test -test.v
