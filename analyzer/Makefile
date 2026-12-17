# CQL statement analyzer: build, tests, fuzzer. Same conventions as ../codec/Makefile.
#   make            build the static library and the test binary
#   make test       run all tests against ../fixtures
#   make test-asan  same, built with ASan + UBSan
#   make test-tsan  the cache tests, built with ThreadSanitizer
#   make corpus     print every distinct statement of the fixture corpus with its analysis
#   make fuzz       build the libFuzzer harness (needs clang++)
#   make fuzz-run   build it, seed a corpus, fuzz for FUZZ_SECONDS
CXX      ?= g++
FUZZ_CXX ?= clang++
CXXFLAGS ?= -O2 -g
WARN     := -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
STD      := -std=c++20
CODEC    := ../codec/src
INC      := -Isrc -I$(CODEC)
BUILD    ?= build
FIXTURES ?= $(abspath ../fixtures)
FUZZ_SECONDS ?= 60

LIB_SRCS   := $(wildcard src/cql_analyzer/*.cc)
LIB_HDRS   := $(wildcard src/cql_analyzer/*.h)
CODEC_SRCS := $(wildcard $(CODEC)/cql_codec/*.cc)
CODEC_HDRS := $(wildcard $(CODEC)/cql_codec/*.h)
TEST_SRCS  := $(wildcard test/*.cc)
LIB_OBJS   := $(LIB_SRCS:%.cc=$(BUILD)/%.o)
CODEC_OBJS := $(CODEC_SRCS:$(CODEC)/%.cc=$(BUILD)/codec/%.o)
TEST_OBJS  := $(TEST_SRCS:%.cc=$(BUILD)/%.o)

.PHONY: all test test-asan test-tsan corpus fuzz fuzz-run clean
all: $(BUILD)/libcql_analyzer.a $(BUILD)/analyzer_test

$(BUILD)/%.o: %.cc $(LIB_HDRS) $(CODEC_HDRS) $(wildcard test/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

# The codec is compiled here from its sources; ../codec is not touched.
$(BUILD)/codec/%.o: $(CODEC)/%.cc $(CODEC_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/libcql_analyzer.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libcql_codec.a: $(CODEC_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/analyzer_test: $(TEST_OBJS) $(BUILD)/libcql_analyzer.a $(BUILD)/libcql_codec.a
	$(CXX) $(STD) $(CXXFLAGS) $(LDFLAGS) $^ -pthread -o $@

test: $(BUILD)/analyzer_test
	$(BUILD)/analyzer_test $(FIXTURES)

test-asan:
	$(MAKE) BUILD=$(BUILD)/asan CXXFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
		LDFLAGS="-fsanitize=address,undefined" test

corpus: $(BUILD)/analyzer_test
	CQL_ANALYZER_DUMP=1 $(BUILD)/analyzer_test $(FIXTURES) fixture_corpus

# The fuzzer is built against clang's own libc++ (see ../codec/Makefile for why).
FUZZ_LIBDIR := $(dir $(shell $(FUZZ_CXX) -print-file-name=libc++.so 2>/dev/null))
FUZZ_STDLIB ?= -stdlib=libc++ -Wl,-rpath,$(FUZZ_LIBDIR)
FUZZ_FLAGS := -O1 -g -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined $(FUZZ_STDLIB)
$(BUILD)/parser_fuzz: fuzz/parser_fuzz.cc $(LIB_SRCS) $(LIB_HDRS) $(CODEC_HDRS)
	@mkdir -p $(BUILD)
	$(FUZZ_CXX) $(STD) $(FUZZ_FLAGS) $(INC) fuzz/parser_fuzz.cc $(LIB_SRCS) -o $@

fuzz: $(BUILD)/parser_fuzz

# The cache tests under ThreadSanitizer. Built with clang like the fuzzer: the dev machine
# has no libtsan for g++.
$(BUILD)/cache_tsan: test/cache_test.cc test/main.cc test/test.h $(LIB_SRCS) $(LIB_HDRS) $(CODEC_HDRS)
	@mkdir -p $(BUILD)
	$(FUZZ_CXX) $(STD) -O1 -g -fsanitize=thread $(FUZZ_STDLIB) $(INC) test/cache_test.cc test/main.cc \
		$(LIB_SRCS) -pthread -o $@

test-tsan: $(BUILD)/cache_tsan
	$(BUILD)/cache_tsan

# Seed corpus: the hand-written statements of the tests and fuzz/seeds.txt, one per file.
fuzz-run: $(BUILD)/parser_fuzz
	@mkdir -p $(BUILD)/corpus
	python3 fuzz/make_corpus.py $(BUILD)/corpus fuzz/seeds.txt
	$(BUILD)/parser_fuzz -max_total_time=$(FUZZ_SECONDS) -max_len=4096 -timeout=10 \
		-dict=fuzz/cql.dict -artifact_prefix=$(BUILD)/ $(BUILD)/corpus

clean:
	rm -rf $(BUILD)
