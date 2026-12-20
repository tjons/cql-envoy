# CQL authorization policy engine: build, tests, benchmark. Same conventions as
# ../codec/Makefile and ../analyzer/Makefile.
#   make            build the static library and the test binary
#   make test       run all tests against ../fixtures
#   make test-asan  same, built with ASan + UBSan
#   make test-tsan  the threading tests, built with ThreadSanitizer (clang++)
#   make bench      build and run the micro-benchmark
CXX      ?= g++
TSAN_CXX ?= clang++
CXXFLAGS ?= -O2 -g
WARN     := -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
STD      := -std=c++20
CODEC    := ../codec/src
ANALYZER := ../analyzer/src
INC      := -Isrc -I$(ANALYZER) -I$(CODEC)
BUILD    ?= build
FIXTURES ?= $(abspath ../fixtures)

LIB_SRCS      := $(wildcard src/cql_authz/*.cc)
LIB_HDRS      := $(wildcard src/cql_authz/*.h)
CODEC_SRCS    := $(wildcard $(CODEC)/cql_codec/*.cc)
CODEC_HDRS    := $(wildcard $(CODEC)/cql_codec/*.h)
ANALYZER_SRCS := $(wildcard $(ANALYZER)/cql_analyzer/*.cc)
ANALYZER_HDRS := $(wildcard $(ANALYZER)/cql_analyzer/*.h)
TEST_SRCS     := $(wildcard test/*.cc)
LIB_OBJS      := $(LIB_SRCS:%.cc=$(BUILD)/%.o)
CODEC_OBJS    := $(CODEC_SRCS:$(CODEC)/%.cc=$(BUILD)/codec/%.o)
ANALYZER_OBJS := $(ANALYZER_SRCS:$(ANALYZER)/%.cc=$(BUILD)/analyzer/%.o)
TEST_OBJS     := $(TEST_SRCS:%.cc=$(BUILD)/%.o)
DEP_HDRS      := $(LIB_HDRS) $(ANALYZER_HDRS) $(CODEC_HDRS)
DEP_LIBS      := $(BUILD)/libcql_authz.a $(BUILD)/libcql_analyzer.a $(BUILD)/libcql_codec.a

.PHONY: all test test-asan test-tsan bench clean
all: $(BUILD)/libcql_authz.a $(BUILD)/authz_test

$(BUILD)/%.o: %.cc $(DEP_HDRS) $(wildcard test/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

# The codec and the analyzer are compiled here from their sources; ../codec and ../analyzer
# are not touched.
$(BUILD)/codec/%.o: $(CODEC)/%.cc $(CODEC_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/analyzer/%.o: $(ANALYZER)/%.cc $(ANALYZER_HDRS) $(CODEC_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/libcql_authz.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libcql_analyzer.a: $(ANALYZER_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libcql_codec.a: $(CODEC_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/authz_test: $(TEST_OBJS) $(DEP_LIBS)
	$(CXX) $(STD) $(CXXFLAGS) $(LDFLAGS) $^ -pthread -o $@

test: $(BUILD)/authz_test
	$(BUILD)/authz_test $(FIXTURES)

test-asan:
	$(MAKE) BUILD=$(BUILD)/asan CXXFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
		LDFLAGS="-fsanitize=address,undefined" test

# ThreadSanitizer. Built with clang and its own libc++, like the analyzer's: the dev machine
# has no libtsan for g++. Everything is compiled into one binary with -fsanitize=thread.
TSAN_LIBDIR := $(dir $(shell $(TSAN_CXX) -print-file-name=libc++.so 2>/dev/null))
TSAN_STDLIB ?= -stdlib=libc++ -Wl,-rpath,$(TSAN_LIBDIR)
$(BUILD)/authz_tsan: test/thread_test.cc test/main.cc test/test.h $(LIB_SRCS) $(ANALYZER_SRCS) $(CODEC_SRCS) $(DEP_HDRS)
	@mkdir -p $(BUILD)
	$(TSAN_CXX) $(STD) -O1 -g -fsanitize=thread $(TSAN_STDLIB) $(INC) test/thread_test.cc test/main.cc \
		$(LIB_SRCS) $(ANALYZER_SRCS) $(CODEC_SRCS) -pthread -o $@

test-tsan: $(BUILD)/authz_tsan
	$(BUILD)/authz_tsan

$(BUILD)/authz_bench: bench/bench.cc $(DEP_LIBS) $(DEP_HDRS)
	@mkdir -p $(BUILD)
	$(CXX) $(STD) -O2 -g $(WARN) $(INC) bench/bench.cc $(DEP_LIBS) -pthread -o $@

bench: $(BUILD)/authz_bench
	$(BUILD)/authz_bench

clean:
	rm -rf $(BUILD)
