CC       = cc
CFLAGS   = -Wall -Wextra -std=c99 -D_GNU_SOURCE -O2 -DTR4MPASS_VERSION=\"0.3.0\"
LDFLAGS  =

# Library discovery via pkg-config (warn but do not fail if missing)
PKG_LIBS = libimobiledevice-1.0 libirecovery-1.0 libusb-1.0 \
           libplist-2.0 openssl libcurl libssh2

CFLAGS  += $(foreach lib,$(PKG_LIBS),$(shell pkg-config --cflags $(lib) 2>/dev/null)) -I/usr/local/include -I/usr/include/libusb-1.0
CFLAGS  += $(EXTRA_CFLAGS)
LDFLAGS += $(foreach lib,$(PKG_LIBS),$(shell pkg-config --libs   $(lib) 2>/dev/null)) -L/usr/local/lib -limobiledevice-1.0 -lirecovery-1.0

# ------------------------------------------------------------------ #
# Feature probes for optional library symbols.                       #
#                                                                    #
# libplist 2.3 added plist_mem_free() and a 4-arg plist_from_memory. #
# Older libirecovery lacked IRECV_SEND_OPT_DFU_NOTIFY_FINISH.        #
# We probe by compiling a canary; on success we emit -D flags so the #
# include/compat/*.h shims pick the right branch. Results are also   #
# written to .build-flags for `tr4mpass doctor` (task 005) to        #
# surface at runtime.                                                #
# ------------------------------------------------------------------ #

PROBE_CFLAGS := $(shell pkg-config --cflags libplist-2.0 libirecovery-1.0 2>/dev/null)

# `#` is a make comment even inside $(shell ...), so emit the `#include`
# via printf's octal escape (\043).
HAVE_PLIST_MEM_FREE  := $(shell printf '\043include <plist/plist.h>\nint main(void){plist_mem_free((void*)0);return 0;}\n' | $(CC) $(PROBE_CFLAGS) -x c -c - -o /dev/null 2>/dev/null && echo 1 || echo 0)
HAVE_PLIST_FROM_MEM4 := $(shell printf '\043include <plist/plist.h>\nint main(void){plist_t p=0; plist_from_memory("",0,&p,(plist_format_t*)0);return 0;}\n' | $(CC) $(PROBE_CFLAGS) -x c -c - -o /dev/null 2>/dev/null && echo 1 || echo 0)
HAVE_IRECV_NOTIFY    := $(shell printf '\043include <libirecovery.h>\nint main(void){return (int)IRECV_SEND_OPT_DFU_NOTIFY_FINISH;}\n' | $(CC) $(PROBE_CFLAGS) -x c -c - -o /dev/null 2>/dev/null && echo 1 || echo 0)

ifeq ($(HAVE_PLIST_MEM_FREE),1)
    CFLAGS += -DTP_PLIST_HAS_MEM_FREE=1
endif
ifeq ($(HAVE_PLIST_FROM_MEM4),1)
    CFLAGS += -DTP_PLIST_HAS_FMT_ARG=1
endif
ifeq ($(HAVE_IRECV_NOTIFY),1)
    CFLAGS += -DTP_IRECV_HAS_NOTIFY_FINISH=1
endif

SRCS     = src/main.c src/device/chip_db.c src/device/device.c \
           src/bypass/path_a.c src/bypass/path_a_preflight.c src/bypass/stage.c src/bypass/rollback.c \
           src/exploit/dfu_proto.c src/exploit/exploit_backend.c src/exploit/checkm8.c src/exploit/boot.c \
           src/state/state.c src/ipsw/ipsw.c src/diag/health.c src/report/report.c src/setup/setup.c \
           src/trust/bootargs.c src/trust/img4.c src/trust/trustcache.c src/trust/manifest.c \
           src/trust/nonce.c src/trust/tss.c src/trust/patch.c \
           src/ssh/ssh.c src/ssh/ssh_pin.c \
           src/activation/record.c src/activation/record_verify.c src/activation/error_codes.c src/activation/session_online.c \
           src/activation/cert_extract.c src/activation/signer.c \
           src/util/cli.c src/util/log.c src/util/logfile.c src/util/redact.c src/util/json.c \
           src/util/exitcodes.c src/util/config.c src/util/retry.c src/util/fs.c
OBJS     = $(SRCS:.c=.o) build/payload.o
TARGET   = build/tr4mpass

all: .build-flags payloads $(TARGET)

$(TARGET): .chip-db-canary $(OBJS)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

build/payload.o: build/payload.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Iinclude -c $< -o $@

%.o: %.c
	$(CC) $(CFLAGS) -Iinclude -c -o $@ $<

# .build-flags is a diagnostic file consumed by `tr4mpass doctor`.
# It records which optional symbols the probes detected on this host.
.build-flags:
	@printf 'HAVE_PLIST_MEM_FREE=%s\n'      '$(HAVE_PLIST_MEM_FREE)'  >  $@
	@printf 'HAVE_PLIST_FROM_MEM4=%s\n'     '$(HAVE_PLIST_FROM_MEM4)' >> $@
	@printf 'HAVE_IRECV_NOTIFY_FINISH=%s\n' '$(HAVE_IRECV_NOTIFY)'    >> $@

clean:
	find src -name '*.o' -delete
	rm -f $(TARGET) $(TEST_TARGET) $(MOCK_TARGET) .build-flags $(CHIP_DB_CANARY_BIN)
	find tests -name '*.o' -delete 2>/dev/null || true

lint:
	@./scripts/lint.sh

# ------------------------------------------------------------------ #
# Chip DB integrity canary (T5, issue #53).                          #
#                                                                    #
# Rebuilt and re-run on every $(TARGET) build. If any well-known     #
# row in include/device/chip_db_table*.h diverges from tests/        #
# chip_db_canary.c's expected (name, marketing, checkm8) tuple, the  #
# probe exits non-zero and the whole build fails -- guarding against #
# a repeat of the 0x8947/0x8960 mislabel bug where the CLI announced #
# the wrong device family. Bypass with STRICT_CHIP_DB=0 only when a  #
# distro-packaged chip table has legitimately diverged.              #
# ------------------------------------------------------------------ #
STRICT_CHIP_DB    ?= 1
CHIP_DB_CANARY_BIN = tests/chip_db_canary.bin

.chip-db-canary: tests/chip_db_canary.c src/device/chip_db.c include/device/chip_db.h
	@$(CC) -Wall -Wextra -std=c99 -D_GNU_SOURCE -O2 -Iinclude \
	    tests/chip_db_canary.c src/device/chip_db.c -o $(CHIP_DB_CANARY_BIN)
	@./$(CHIP_DB_CANARY_BIN)

.PHONY: all clean test test-mocks .chip-db-canary .build-flags

# ------------------------------------------------------------------ #
# Test target: compile only hardware-independent units                #
# No mocks, no real library linkage required for the SUT code.        #
# ------------------------------------------------------------------ #

TEST_UNITS  = src/device/chip_db.c src/bypass/bypass.c src/util/log.c \
              src/util/env_config.c src/trust/trustcache.c src/trust/manifest.c

# Sections linked by both `make test` (hw-independent) and `make test-mocks`.
TEST_SECT_CORE = tests/test_main.c tests/test_parsing.c tests/test_chip_db.c \
                 tests/test_bypass_probe.c tests/test_constants.c \
                 tests/test_cert_extract.c tests/test_signer.c \
                 tests/test_env_config.c tests/test_trustcache.c \
                 tests/test_manifest.c

# Sections that require the mocked hardware libraries -- only used by
# `make test-mocks`.  Include stub definitions of their entry points in
# TEST_SECT_STUBS so the hw-independent target still links.
TEST_SECT_MOCK = tests/test_ramdisk.c tests/test_ssh_jailbreak.c

# Aggregate for the mock build: real section bodies.
TEST_SECT     = $(TEST_SECT_CORE) $(TEST_SECT_MOCK)
TEST_TARGET   = tests/run_tests
TEST_CFLAGS   = $(CFLAGS) -Iinclude -Itests -DUNIT_TEST
TEST_LIBS     = $(shell pkg-config --libs openssl libplist-2.0 2>/dev/null || echo -lcrypto -lplist-2.0)

test: $(TEST_TARGET)
	@echo "=== Running hw-independent tests ==="
	./$(TEST_TARGET)

# The hw-independent target replaces the mock-only sections with empty
# stubs so run_tests still finds run_ramdisk_tests / run_ssh_jailbreak_tests.
$(TEST_TARGET): $(TEST_SECT_CORE) $(TEST_UNITS) tests/mock_section_stubs.c
	$(CC) $(TEST_CFLAGS) -o $@ $^ $(TEST_LIBS)

# ------------------------------------------------------------------ #
# Mock test target: full suite against mocked hardware libraries.     #
#                                                                    #
# Links the test sections + all tests/mocks/*.c + the production     #
# sources we want to exercise (everything under src/ except main.c   #
# and the hardware-specific checkm8/dfu exploit code).  The real     #
# hardware libs (libimobiledevice/libirecovery/libusb/libssh2/curl)  #
# are NOT linked -- the mocks satisfy those symbols.  libplist,      #
# openssl, and pthread remain real.                                  #
# ------------------------------------------------------------------ #

MOCK_SRCS    = $(shell find tests/mocks -name '*.c')
# Phase 3: pick up end-to-end integration test sources.  `find` is
# guarded so `make` still works before the directory exists.
INT_SRCS      = $(shell find tests/integration -name '*.c' 2>/dev/null)
# Production sources to include in the mock build.  We exclude:
#   - src/main.c (has its own main())
#   - src/exploit/* and src/device/usb_dfu.c (direct DFU/checkm8 h/w code)
MOCK_SUT_SRCS = src/bypass/path_a.c src/bypass/path_a_compat.c src/bypass/path_b.c src/bypass/path_b_identity.c \
                src/bypass/path_a_preflight.c src/bypass/stage.c \
                src/activation/session_online.c src/activation/record.c \
                src/activation/record_verify.c src/activation/signer.c \
                src/trust/tss.c src/trust/nonce.c src/trust/img4.c \
                src/trust/manifest.c src/trust/bootargs.c src/trust/trustcache.c src/trust/patch.c \
                src/device/chip_db.c \
                src/bypass/bypass.c src/activation/cert_extract.c src/activation/error_codes.c \
                src/state/state.c src/ssh/ssh.c src/ssh/ssh_pin.c \
                src/util/env_config.c src/util/logfile.c src/util/config.c \
                src/util/log.c src/util/exitcodes.c src/util/fs.c src/util/redact.c
MOCK_ALL_SRCS = $(TEST_SECT) $(MOCK_SRCS) $(INT_SRCS) $(MOCK_SUT_SRCS)
MOCK_TARGET   = tests/run_mock_tests

# Only link libs that the SUT still needs at runtime and we did NOT mock.
MOCK_PKG_LIBS = libplist-2.0 openssl
# Headers-only pkg-config libs: symbols are mocked so we do NOT link them,
# but SUT sources still #include their public headers, so we need the
# include paths at compile time. libusb-1.0 lives under
# <prefix>/include/libusb-1.0/ on every distro; without the -I flag the
# `#include <libusb.h>` in include/device/device.h cannot be resolved.
MOCK_HEADER_LIBS = libusb-1.0 libimobiledevice-1.0 libirecovery-1.0 libssh2 libcurl
MOCK_CFLAGS   = -Wall -Wextra -std=c99 -D_GNU_SOURCE -O2 \
                $(shell pkg-config --cflags libusb-1.0 2>/dev/null || echo -I/usr/include/libusb-1.0) \
                $(shell pkg-config --cflags $(MOCK_PKG_LIBS) $(MOCK_HEADER_LIBS) 2>/dev/null) \
                -Iinclude -Itests -Itests/integration -Itests/mocks \
                -DTEST_MODE -DUNIT_TEST
ifeq ($(HAVE_PLIST_MEM_FREE),1)
    MOCK_CFLAGS += -DTP_PLIST_HAS_MEM_FREE=1
endif
ifeq ($(HAVE_PLIST_FROM_MEM4),1)
    MOCK_CFLAGS += -DTP_PLIST_HAS_FMT_ARG=1
endif
ifeq ($(HAVE_IRECV_NOTIFY),1)
    MOCK_CFLAGS += -DTP_IRECV_HAS_NOTIFY_FINISH=1
endif
MOCK_LDFLAGS  = $(shell pkg-config --libs $(MOCK_PKG_LIBS) 2>/dev/null)

test-mocks: $(MOCK_TARGET)
	@pkg-config --exists libusb-1.0 || { echo "libusb-1.0 dev headers required" >&2; exit 1; }
	./$(MOCK_TARGET)

$(MOCK_TARGET): $(MOCK_ALL_SRCS)
	$(CC) $(MOCK_CFLAGS) -o $@ $^ $(MOCK_LDFLAGS)

# --- Additional targets ---
payloads:
	@test -f build/payload.c || ./payload/fetch.sh

build/test_preflight: tests/test_preflight.c src/device/chip_db.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Iinclude $^ -o $@

build/test_nonce_fidelity: tests/test_nonce_fidelity.c
	@mkdir -p build
	$(CC) $(CFLAGS) -Iinclude $< -o $@ $(shell pkg-config --libs libplist-2.0 2>/dev/null)

test-preflight: build/test_preflight
	./build/test_preflight

test-fidelity: build/test_nonce_fidelity
	./build/test_nonce_fidelity

install-udev:
	install -m 0644 etc/udev/99-dfu.rules /etc/udev/rules.d/
	udevadm control --reload-rules && udevadm trigger
	@echo "add yourself to plugdev: usermod -aG plugdev $$USER"

SAN_FLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -g

.PHONY: san analyze tidy check

san:
	$(MAKE) clean
	$(MAKE) CFLAGS="$(CFLAGS) $(SAN_FLAGS)" LDFLAGS="$(SAN_FLAGS)" all

analyze:
	$(CC) $(CFLAGS) -fanalyzer -Iinclude -c src/exploit/*.c src/trust/*.c -o /dev/null 2>&1 | head -60

tidy:
	clang-tidy -p . src/exploit/checkm8.c src/activation/session_online.c -- \
	  -Iinclude $(CFLAGS) 2>&1 | head -60

certs:
	./certs/fetch.sh

check: analyze test san
	@echo "check complete"

.PHONY: patch-gen patch-apply health certs check

patch-gen:
	@test -n "$(OLD)" -a -n "$(NEW)" -a -n "$(BUILD)" || \
	  { echo "usage: make patch-gen OLD=… NEW=… BUILD=… [PRODUCT=…]"; exit 1; }
	./$(TARGET) patch-gen "$(OLD)" "$(NEW)" "$(BUILD)" "$(PRODUCT)" \
	  patches/$(BUILD).plist

patch-apply:
	@test -n "$(TARGET_BIN)" -a -n "$(BUILD)" || \
	  { echo "usage: make patch-apply TARGET_BIN=… BUILD=…"; exit 1; }
	./$(TARGET) patch-apply --target "$(TARGET_BIN)" --build "$(BUILD)" --dry-run

health: $(TARGET)
	./$(TARGET) health
