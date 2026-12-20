# CQL topology rewriter: build and tests. Plain make, like ../codec (no CMake here).
#   make            build the static library and the test binary
#   make test       run all tests against ../fixtures
#   make test-asan  same, built with ASan + UBSan
#   make test-tsan  same, built with TSan (needs clang++)
# The codec sources are compiled from ../codec/src into this directory's build tree.
CXX      ?= g++
CXXFLAGS ?= -O2 -g
WARN     := -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
STD      := -std=c++20
CODEC    ?= ../codec/src
INC      := -Isrc -I$(CODEC)
BUILD    ?= build
FIXTURES ?= $(abspath ../fixtures)

LIB_SRCS   := $(wildcard src/cql_topology/*.cc)
LIB_HDRS   := $(wildcard src/cql_topology/*.h) $(wildcard $(CODEC)/cql_codec/*.h)
CODEC_SRCS := $(wildcard $(CODEC)/cql_codec/*.cc)
TEST_SRCS  := $(wildcard test/*.cc)
LIB_OBJS   := $(LIB_SRCS:%.cc=$(BUILD)/%.o)
CODEC_OBJS := $(CODEC_SRCS:$(CODEC)/%.cc=$(BUILD)/codec/%.o)
TEST_OBJS  := $(TEST_SRCS:%.cc=$(BUILD)/%.o)

.PHONY: all test test-asan test-tsan clean
all: $(BUILD)/libcql_topology.a $(BUILD)/topology_test

$(BUILD)/%.o: %.cc $(LIB_HDRS) $(wildcard test/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/codec/%.o: $(CODEC)/%.cc $(LIB_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/libcql_topology.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libcql_codec.a: $(CODEC_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/topology_test: $(TEST_OBJS) $(BUILD)/libcql_topology.a $(BUILD)/libcql_codec.a
	$(CXX) $(STD) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -pthread

test: $(BUILD)/topology_test
	$(BUILD)/topology_test $(FIXTURES)

test-asan:
	$(MAKE) BUILD=$(BUILD)/asan CXXFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
		LDFLAGS="-fsanitize=address,undefined" test

# TSan run of the whole suite (the shared state is used from several threads). Built in one
# step with clang and its libc++, like the codec's fuzzer: this machine has no libtsan for
# g++. Set TSAN_CXX / TSAN_STDLIB to use another toolchain.
TSAN_CXX    ?= clang++
TSAN_LIBDIR := $(dir $(shell $(TSAN_CXX) -print-file-name=libc++.so 2>/dev/null))
TSAN_STDLIB ?= -stdlib=libc++ -Wl,-rpath,$(TSAN_LIBDIR)
$(BUILD)/topology_test_tsan: $(LIB_SRCS) $(CODEC_SRCS) $(TEST_SRCS) $(LIB_HDRS) $(wildcard test/*.h)
	@mkdir -p $(BUILD)
	$(TSAN_CXX) $(STD) -O1 -g -fsanitize=thread $(TSAN_STDLIB) $(INC) $(LIB_SRCS) $(CODEC_SRCS) $(TEST_SRCS) -o $@ -pthread

test-tsan: $(BUILD)/topology_test_tsan
	$(BUILD)/topology_test_tsan $(FIXTURES)

clean:
	rm -rf $(BUILD)
