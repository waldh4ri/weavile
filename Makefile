# Makefile for Weavile - Build & Regression Test Stack (Linux / WSL2)
CC          ?= gcc
MUSL_CC     ?= musl-gcc
WARN_FLAGS  := -Wall -Wextra -Werror
SRC         := src/weavile.c
BUILD_DIR   := out
STATIC_BIN  := $(BUILD_DIR)/weavile
ASAN_BIN    := $(BUILD_DIR)/weavile-asan
GLIBC_BIN   := $(BUILD_DIR)/weavile-glibc
CLANG       ?= clang
FUZZ_BIN    := $(BUILD_DIR)/weavile-fuzz
FUZZ_REPLAY := $(BUILD_DIR)/weavile-fuzz-replay
FUZZ_CORPUS := $(BUILD_DIR)/fuzz-corpus
FUZZ_SECONDS ?= 120

.PHONY: all build build-static build-asan build-glibc test test-fast test-safety test-fuzz test-pr test-kernels test-distros test-all \
        fuzz fuzz-build fuzz-replay fuzz-corpus clean

all: build

build: build-static build-asan build-glibc

build-static: $(SRC)
	mkdir -p $(BUILD_DIR)
	$(MUSL_CC) -O3 -static $(WARN_FLAGS) -pthread $(SRC) -o $(STATIC_BIN)
	strip $(STATIC_BIN)
	@ls -lh $(STATIC_BIN)

build-asan: $(SRC)
	mkdir -p $(BUILD_DIR)
	$(CC) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer $(WARN_FLAGS) -pthread $(SRC) -o $(ASAN_BIN)

build-glibc: $(SRC)
	mkdir -p $(BUILD_DIR)
	$(CC) -O3 $(WARN_FLAGS) -pthread $(SRC) -o $(GLIBC_BIN)

test: test-fast

test-fast: build
	pytest -m fast -v --junitxml=$(BUILD_DIR)/junit-fast.xml

test-safety: build
	pytest -m safety -v --junitxml=$(BUILD_DIR)/junit-safety.xml

test-fuzz: build
	pytest -m fuzz -v --junitxml=$(BUILD_DIR)/junit-fuzz.xml

test-pr: build
	pytest -m "fast or safety or fuzz" -v --junitxml=$(BUILD_DIR)/junit-pr.xml

test-kernels: build-static
	pytest -m kernel_matrix -v --junitxml=$(BUILD_DIR)/junit-kernels.xml

test-distros: build-static
	pytest -m distro_matrix -v --junitxml=$(BUILD_DIR)/junit-distros.xml

test-all: build
	pytest -v --junitxml=$(BUILD_DIR)/junit-all.xml

# Coverage-guided fuzzing (libFuzzer, needs clang). FUZZ_SECONDS=0 runs until stopped.
fuzz-build: fuzz/weavile_fuzz.c $(SRC)
	mkdir -p $(BUILD_DIR)
	$(CLANG) -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined $(WARN_FLAGS) -pthread fuzz/weavile_fuzz.c -o $(FUZZ_BIN)

# The same harness with gcc, run on files: corpus replay and crash reproduction (make fuzz-replay FILES="crash-...")
fuzz-replay: fuzz/weavile_fuzz.c $(SRC)
	mkdir -p $(BUILD_DIR)
	$(CC) -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer $(WARN_FLAGS) -pthread \
		-DWEAVILE_FUZZ_STANDALONE fuzz/weavile_fuzz.c -o $(FUZZ_REPLAY)
	$(if $(FILES),$(FUZZ_REPLAY) $(FILES))

fuzz-corpus:
	rm -rf $(FUZZ_CORPUS)
	sh fuzz/make_corpus.sh $(FUZZ_CORPUS)

fuzz: fuzz-build fuzz-corpus
	$(FUZZ_BIN) -max_total_time=$(FUZZ_SECONDS) -max_len=4194304 -timeout=30 -rss_limit_mb=4096 -close_fd_mask=3 \
		-artifact_prefix=$(BUILD_DIR)/ $(FUZZ_CORPUS)

clean:
	rm -rf $(BUILD_DIR) /var/tmp/weavile_pytest_*
