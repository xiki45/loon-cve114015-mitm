SDKROOT ?= $(shell xcrun --sdk iphoneos --show-sdk-path)
OPENSSL_BUILD ?= ../build-ios
OPENSSL_SOURCE ?= ../openssl-3.5.6
BUILD_DIR ?= ../build-ios-plugin
CC ?= clang

IOS_FLAGS = -target arm64-apple-ios15.0 -isysroot $(SDKROOT) \
	-fobjc-arc -fmodules -fmodules-cache-path=$(BUILD_DIR)/ModuleCache \
	-O2 -fno-common -Iinclude -I$(OPENSSL_BUILD)/include \
	-I$(OPENSSL_SOURCE)/include -Wno-nullability-completeness
LD_FLAGS = -dynamiclib -dead_strip -Wl,-install_name,@rpath/$(notdir $@)

COMMON_OBJECTS = $(BUILD_DIR)/CVE114015Common.o \
	$(BUILD_DIR)/CVE114015CertHooks.o
TUNNEL_OBJECTS = $(COMMON_OBJECTS) $(BUILD_DIR)/CVE114015TunnelHooks.o \
	$(BUILD_DIR)/CVE114015TLSServerCore.o
UI_OBJECTS = $(COMMON_OBJECTS) $(BUILD_DIR)/CVE114015UIHooks.o
OPENSSL_LIBS = $(OPENSSL_BUILD)/libssl.a $(OPENSSL_BUILD)/libcrypto.a

.PHONY: all clean

all: $(BUILD_DIR)/CVE114015Tunnel.dylib \
	$(BUILD_DIR)/CVE114015UI.dylib

$(BUILD_DIR)/%.o: src/%.m
	mkdir -p $(BUILD_DIR)
	$(CC) $(IOS_FLAGS) -c -o $@ $<

$(BUILD_DIR)/%.o: src/%.mm
	mkdir -p $(BUILD_DIR)
	$(CC) $(IOS_FLAGS) -std=c++17 -c -o $@ $<

$(BUILD_DIR)/CVE114015Tunnel.dylib: $(TUNNEL_OBJECTS) tunnel-exports.txt
	$(CC) $(IOS_FLAGS) $(LD_FLAGS) \
		-Wl,-exported_symbols_list,tunnel-exports.txt \
		-o $@ $(TUNNEL_OBJECTS) $(OPENSSL_LIBS) \
		-framework Foundation -framework Security -lc++

$(BUILD_DIR)/CVE114015UI.dylib: $(UI_OBJECTS) ui-exports.txt
	$(CC) $(IOS_FLAGS) $(LD_FLAGS) \
		-Wl,-exported_symbols_list,ui-exports.txt \
		-o $@ $(UI_OBJECTS) -framework Foundation -framework UIKit

clean:
	rm -rf $(BUILD_DIR)
