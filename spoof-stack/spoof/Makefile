# stackspoof — Windows x64 build (MinGW + NASM)
#
#   make            build static lib, test harness and example
#   make test       run the test harness under Wine
#   make demo       run the basic_call example under Wine
#   make clean

CC   = x86_64-w64-mingw32-gcc
AR   = x86_64-w64-mingw32-ar
NASM = nasm

CFLAGS   = -std=c11 -O2 -Wall -Wextra
CPPFLAGS += -I include
BUILD    = build

LIB_SRC := \
  src/core/spoof_call.c \
  src/core/stackspoof.c \
  src/cache/anchor_cache.c \
  src/hash/hash_tables.c \
  src/hash/sphinx_hash.c \
  src/pe/module_info.c \
  src/pe/peb_walk.c \
  src/pe/pe_parser.c \
  src/scan/anchor_validator.c \
  src/scan/gadget_finder.c \
  src/scan/memory_scanner.c

LIB_OBJ := $(patsubst src/%.c,$(BUILD)/%.o,$(LIB_SRC))
ASM_OBJ := $(BUILD)/proxy_trampoline.o
LIB     := $(BUILD)/libstackspoof.a

.PHONY: all clean test demo
all: $(LIB) $(BUILD)/test_harness.exe $(BUILD)/basic_call.exe

$(BUILD)/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

$(ASM_OBJ): asm/proxy_trampoline.asm
	@mkdir -p $(dir $@)
	$(NASM) -f win64 $< -o $@

$(LIB): $(LIB_OBJ) $(ASM_OBJ)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^

$(BUILD)/test_harness.exe: tests/test_harness.c $(LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(LIB) -o $@

$(BUILD)/basic_call.exe: examples/basic_call.c $(LIB)
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(LIB) -o $@

test: all
	wine $(BUILD)/test_harness.exe

demo: all
	wine $(BUILD)/basic_call.exe

clean:
	rm -rf $(BUILD)
