# CQL codec library: build, tests, fuzzer. No CMake on the dev machine, so plain make.
#   make            build the static library and the test binary
#   make test       run all tests against ../fixtures
#   make test-asan  same, built with ASan + UBSan
#   make fuzz       build the libFuzzer harness (needs clang++)
#   make fuzz-run   build it, seed a corpus from ../fixtures, fuzz for FUZZ_SECONDS
CXX      ?= g++
FUZZ_CXX ?= clang++
CXXFLAGS ?= -O2 -g
WARN     := -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
STD      := -std=c++20
INC      := -Isrc
BUILD    ?= build
FIXTURES ?= $(abspath ../fixtures)
FUZZ_SECONDS ?= 60

LIB_SRCS  := $(wildcard src/cql_codec/*.cc)
LIB_HDRS  := $(wildcard src/cql_codec/*.h)
TEST_SRCS := $(wildcard test/*.cc)
LIB_OBJS  := $(LIB_SRCS:%.cc=$(BUILD)/%.o)
TEST_OBJS := $(TEST_SRCS:%.cc=$(BUILD)/%.o)

.PHONY: all test test-asan fuzz fuzz-run clean
all: $(BUILD)/libcql_codec.a $(BUILD)/codec_test

$(BUILD)/%.o: %.cc $(LIB_HDRS) $(wildcard test/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/libcql_codec.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/codec_test: $(TEST_OBJS) $(BUILD)/libcql_codec.a
	$(CXX) $(STD) $(CXXFLAGS) $(LDFLAGS) $^ -o $@

test: $(BUILD)/codec_test
	$(BUILD)/codec_test $(FIXTURES)

test-asan:
	$(MAKE) BUILD=$(BUILD)/asan CXXFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
		LDFLAGS="-fsanitize=address,undefined" test

# The fuzzer is built against clang's own libc++: clang 18 cannot parse the C++20 headers
# of the system libstdc++ (GCC 16). Set FUZZ_STDLIB= to use the default standard library.
FUZZ_LIBDIR := $(dir $(shell $(FUZZ_CXX) -print-file-name=libc++.so 2>/dev/null))
FUZZ_STDLIB ?= -stdlib=libc++ -Wl,-rpath,$(FUZZ_LIBDIR)
FUZZ_FLAGS := -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined $(FUZZ_STDLIB)
$(BUILD)/decoder_fuzz: fuzz/decoder_fuzz.cc $(LIB_SRCS) $(LIB_HDRS)
	@mkdir -p $(BUILD)
	$(FUZZ_CXX) $(STD) $(FUZZ_FLAGS) $(INC) fuzz/decoder_fuzz.cc $(LIB_SRCS) -o $@

fuzz: $(BUILD)/decoder_fuzz

# Seed corpus: each fixture stream, prefixed with the harness's mode byte.
fuzz-run: $(BUILD)/decoder_fuzz
	@mkdir -p $(BUILD)/corpus
	python3 fuzz/make_corpus.py $(FIXTURES) $(BUILD)/corpus
	$(BUILD)/decoder_fuzz -max_total_time=$(FUZZ_SECONDS) -max_len=8192 $(BUILD)/corpus

clean:
	rm -rf $(BUILD)
