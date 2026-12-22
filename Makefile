# version.dll - Bandizip edition patch (x86-64)
#
#   make            build dist/version.dll
#   make check      build + validate the artifact (tools/check_dll.py)
#   make verify     exercise the matcher against a real Bandizip.exe
#                     (Python model + the compiled C engine, compared)
#   make emulate    differential emulation of the edition block (needs unicorn)
#   make clean
#
# Toolchain: x86_64-w64-mingw32-gcc (mingw-w64).
# BANDIZIP points at the image under test (default: ./Bandizip.exe).

CC      := x86_64-w64-mingw32-gcc
CFLAGS  := -O2 -Wall -Wextra -municode -ffreestanding -Wno-cast-function-type \
           -fno-tree-loop-distribute-patterns
# no CRT startup: the DLL provides its own DllMainCRTStartup
LDFLAGS := -shared -nostartfiles -Wl,-e,DllMainCRTStartup \
           -Wl,--disable-auto-import -Wl,--subsystem,windows:6.0 -s

BANDIZIP ?= Bandizip.exe
BUILD    := build
PYTHON   ?= python3
CROSS    ?= gcc
ENGINE   := $(BUILD)/engine_test

all: dist/version.dll

dist/version.dll: src/version.c src/version.def | dist
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ src/version.c src/version.def

dist:
	mkdir -p dist

check: dist/version.dll
	$(PYTHON) tools/check_dll.py dist/version.dll

# the shipped engine, compiled for the host and run against the image
engine-test: $(BUILD)/patched_engine.exe

$(BUILD)/patched_engine.exe: tools/engine_test/main.c tools/engine_test/windows.h src/version.c
	mkdir -p $(BUILD)
	$(CROSS) -O1 -Wall -I tools/engine_test -o $(ENGINE) tools/engine_test/main.c
	BZPATCH_LOG=$(BUILD)/engine.log $(ENGINE) $(BANDIZIP) $@
	@echo "--- engine report ---"
	@cat $(BUILD)/engine.log

verify: dist/version.dll $(BUILD)/patched_python.exe engine-test
	@cmp $(BUILD)/patched_python.exe $(BUILD)/patched_engine.exe && \
		echo "PASS: the C engine and the Python model produced identical images"

$(BUILD)/patched_python.exe: tools/verify_patch.py src/version.c
	mkdir -p $(BUILD)
	$(PYTHON) tools/verify_patch.py $(BANDIZIP) $@

emulate: | $(BUILD)
	$(PYTHON) tools/emulate_edition.py $(BANDIZIP)

clean:
	rm -rf dist $(BUILD)

.PHONY: all check verify engine-test emulate clean
