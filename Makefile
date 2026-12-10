#DumpGuard BOF Makefile, cross-compile for Windows using MinGW

CC = x86_64-w64-mingw32-gcc
LD = x86_64-w64-mingw32-ld

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build

CFLAGS = -c -O2 -fno-asynchronous-unwind-tables -fno-ident -fpack-struct=8
CFLAGS += -fno-stack-protector -masm=intel -DBOF -fno-builtin -fno-tree-loop-distribute-patterns
CFLAGS += -Wall -Wno-unused-function
CFLAGS += -I$(INC_DIR) -I$(SRC_DIR)

SRCS = $(SRC_DIR)/dgb_buffer.c $(SRC_DIR)/dgb_api.c $(SRC_DIR)/dgb_asn1_core.c $(SRC_DIR)/dgb_tssspasn1.c $(SRC_DIR)/dgb_spnegoasn1.c $(SRC_DIR)/dgb_krb5asn1.c $(SRC_DIR)/dgb_crypto.c $(SRC_DIR)/dgb_krb_flow.c $(SRC_DIR)/dgb_ntlm_extract.c $(SRC_DIR)/dgb_server.c $(SRC_DIR)/dgb_triage.c $(SRC_DIR)/dgb_addcomputer.c $(SRC_DIR)/dgb_kerbtgs.c $(SRC_DIR)/dumpguard.c

BOF_OUTPUT = dumpguard.x64.o

.PHONY: all clean

#single prod build: -DDGB_PROD compiles out the entire debug surface
#(verbose instrumentation, hexdump helpers, kt* experiment knobs) - no debug
#strings, meaningfully smaller. this is the object that ships in build/ and
#the one the CNA loads. any debug knob typed against it aborts with a
#one-line notice
all: $(BUILD_DIR)
	$(CC) $(CFLAGS) -DDGB_PROD -o $(BUILD_DIR)/$(BOF_OUTPUT) $(SRC_DIR)/dgb_unified.c
	@echo "[+] Built $(BUILD_DIR)/$(BOF_OUTPUT)"
	@ls -la $(BUILD_DIR)/$(BOF_OUTPUT)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
	@echo "[+] Cleaned"

symbols: all
	x86_64-w64-mingw32-nm $(BUILD_DIR)/$(BOF_OUTPUT) | head -50
