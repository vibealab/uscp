.PHONY: all build clean test

BINARY_SERVER=uscpd
BINARY_CLIENT=uscpc
BUILD_DIR=local

all: build

build: build-server build-client

build-server:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY_SERVER) ./cmd/uscpd

build-client:
	@mkdir -p $(BUILD_DIR)
	go build -o $(BUILD_DIR)/$(BINARY_CLIENT) ./cmd/uscpc

clean:
	rm -rf $(BUILD_DIR)
	rm -rf uscp_root

test: build
	@echo "Starting test server..."
	./$(BUILD_DIR)/$(BINARY_SERVER) -port 9001 -rootdir ./uscp_root &
	@sleep 2
	@echo "Creating test file..."
	echo "Hello, USCP!" > /tmp/test.txt
	@echo "Uploading test file..."
	./$(BUILD_DIR)/$(BINARY_CLIENT) /tmp/test.txt 127.0.0.1:9001:/test.txt
	@echo "Downloading test file..."
	./$(BUILD_DIR)/$(BINARY_CLIENT) 127.0.0.1:9001:/test.txt /tmp/test_downloaded.txt
	@echo "Verifying..."
	@diff /tmp/test.txt /tmp/test_downloaded.txt && echo "SUCCESS: Files match!" || echo "FAILED: Files differ!"
	@pkill $(BINARY_SERVER) || true

install: build
	cp $(BUILD_DIR)/$(BINARY_SERVER) /usr/local/bin/
	cp $(BUILD_DIR)/$(BINARY_CLIENT) /usr/local/bin/
