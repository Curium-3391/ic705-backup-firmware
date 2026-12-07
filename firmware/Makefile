# Reproducible build & host test Makefile for the IC-705 RB3-B5 read-only backup payload
# Reference toolchain: Arm GNU Toolchain 14.3.Rel1 (arm-none-eabi-gcc 14.3.1 20250623)

ARM_PREFIX ?= arm-none-eabi-
ARM_CC     := $(ARM_PREFIX)gcc
ARM_LD     := $(ARM_PREFIX)ld
ARM_OBJCOPY := $(ARM_PREFIX)objcopy
HOST_CC    ?= cc

# TARGET selects the firmware the payload is linked against. J140 (default) is
# the hardware-verified build and is unchanged. J141, E140 and E141 are
# static-analysis candidates (hardware_verified: false): never flash them
# before full G1-G7 verification on that firmware.
TARGET ?= J140
ifeq ($(TARGET),J140)
BUILD_DIR  ?= build
LD_SCRIPT  := rb3_backup.ld
TARGET_DEPS := rb3_target.h
TARGET_CFLAGS :=
EXPECTED_SHA256 := 882e500c8617f9e116662198ea770979ed1020bd3fe9a0a4ee977bc2ae25d294
else ifneq ($(filter $(TARGET),J141 E140 E141),)
TAG        := $(shell echo $(TARGET) | tr 'A-Z' 'a-z')
BUILD_DIR  ?= build/$(TAG)
LD_SCRIPT  := $(BUILD_DIR)/rb3_backup_$(TAG).ld
TARGET_DEPS := rb3_target.h rb3_target_$(TAG).h
TARGET_CFLAGS := -DRB3_TARGET_$(TARGET)
PAYLOAD_VA := $(shell sed -n 's/^\#define RB3_PAYLOAD_VA *\(0x[0-9A-Fa-f]*\).*/\1/p' rb3_target_$(TAG).h)
# Candidate payload hashes (Arm GNU Toolchain 14.3.Rel1), as committed in
# docs/patches/705<tag>_rb3_b5.json; reproducible, NOT hardware verified.
EXPECTED_SHA256_J141 := ac3f9c103a34824062b196936b2a0009752b1829c2fa8c64cee04572e750fdbf
EXPECTED_SHA256_E140 := bc9a4a6a95a22ef2dbd0a3931e010fc37501f3032b28902d3e9fe5e088b47980
EXPECTED_SHA256_E141 := d518e5b742c55f1c5579e76bd1c69b7877b1d7288669aecd3ca073a31513dcaf
EXPECTED_SHA256 := $(EXPECTED_SHA256_$(TARGET))
ifeq ($(PAYLOAD_VA),)
$(error rb3_target_$(TAG).h has no RB3_PAYLOAD_VA)
endif
else
$(error TARGET must be one of J140 J141 E140 E141)
endif

ARM_CFLAGS := -mcpu=cortex-a9 -marm -mfloat-abi=soft -mno-unaligned-access \
              -std=c99 -Os -ffreestanding -fno-builtin -fno-stack-protector \
              -fno-common -fno-asynchronous-unwind-tables -fno-unwind-tables \
              -Wall -Wextra -Werror $(TARGET_CFLAGS)

HOST_CFLAGS := -std=c99 -O2 -Wall -Wextra -Werror

OBJS := $(BUILD_DIR)/entry.o $(BUILD_DIR)/sha256.o $(BUILD_DIR)/core.o $(BUILD_DIR)/hal.o

.PHONY: all verify-hash host-test clean

all: $(BUILD_DIR)/rb3_backup_fw.bin

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/entry.o: rb3_backup_entry.S $(TARGET_DEPS) | $(BUILD_DIR)
	$(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

$(BUILD_DIR)/sha256.o: rb3_backup_sha256.c rb3_backup_sha256.h | $(BUILD_DIR)
	$(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

$(BUILD_DIR)/core.o: rb3_backup_core.c rb3_backup_core.h rb3_backup_sha256.h $(TARGET_DEPS) | $(BUILD_DIR)
	$(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

$(BUILD_DIR)/hal.o: rb3_backup_j140_hal.c rb3_backup_core.h $(TARGET_DEPS) | $(BUILD_DIR)
	$(ARM_CC) $(ARM_CFLAGS) -c $< -o $@

$(BUILD_DIR)/rb3_backup_fw.elf: $(OBJS) $(LD_SCRIPT) rb3_backup.ld rb3_backup_symbols.ld
	$(ARM_LD) -L . -T $(LD_SCRIPT) $(OBJS) -o $@

# Candidate targets: the verified rb3_backup.ld with exactly three edits (its
# symbol map and the payload origin), each checked to have applied once.
$(BUILD_DIR)/rb3_backup_$(TAG).ld: rb3_backup.ld rb3_backup_symbols_$(TAG).ld rb3_target_$(TAG).h | $(BUILD_DIR)
	sed -e 's/^INCLUDE rb3_backup_symbols\.ld$$/INCLUDE rb3_backup_symbols_$(TAG).ld/' \
	    -e 's/RB3_CODE (rwx) : ORIGIN = 0x2036A000,/RB3_CODE (rwx) : ORIGIN = $(PAYLOAD_VA),/' \
	    -e 's/^    \.text 0x2036A000 :/    .text $(PAYLOAD_VA) :/' $< > $@.tmp
	test "$$(grep -c '^INCLUDE rb3_backup_symbols_$(TAG)\.ld$$' $@.tmp)" = 1
	test "$$(grep -c 'RB3_CODE (rwx) : ORIGIN = $(PAYLOAD_VA),' $@.tmp)" = 1
	test "$$(grep -c '^    \.text $(PAYLOAD_VA) :' $@.tmp)" = 1
	test "$$(grep -c '^INCLUDE' $@.tmp)" = 1
	mv $@.tmp $@

$(BUILD_DIR)/rb3_backup_fw.bin: $(BUILD_DIR)/rb3_backup_fw.elf
	$(ARM_OBJCOPY) -O binary $< $@

verify-hash: $(BUILD_DIR)/rb3_backup_fw.bin
	@test -n "$(EXPECTED_SHA256)" || { echo "No published payload hash for TARGET=$(TARGET) (candidate build)"; exit 1; }
	@echo "$(EXPECTED_SHA256)  $(BUILD_DIR)/rb3_backup_fw.bin" | shasum -a 256 -c -

host-test: | $(BUILD_DIR)
	$(HOST_CC) $(HOST_CFLAGS) $(TARGET_CFLAGS) rb3_backup_core.c rb3_backup_sha256.c rb3_backup_state_test.c -o $(BUILD_DIR)/rb3_state_test
	$(BUILD_DIR)/rb3_state_test $(BUILD_DIR)/sd_test
	python3 ../tools/verify_b5_backup.py $(BUILD_DIR)/sd_test

clean:
	rm -rf $(BUILD_DIR)
