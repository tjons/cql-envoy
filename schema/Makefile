# CQL schema cache: build and tests. Plain make, like ../codec (no CMake here).
#   make            build the static library and the test binary
#   make test       run all tests against ../fixtures
#   make test-asan  same, built with ASan + UBSan
#   make test-tsan  same, built with TSan (needs clang++)
# The codec sources are compiled from ../codec/src into this directory's build tree. The
# library itself needs nothing else. The fixture test also uses the statement analyzer
# (../analyzer/src) to name the key columns of prepared statements, as the filter will;
# build with ANALYZER= to leave it out (the test then goes by the bind-marker names). With
# the analyzer present the tests also build the policy engine (../authz/src) and drive it
# through the adapter; AUTHZ= leaves that out.
CXX      ?= g++
CXXFLAGS ?= -O2 -g
WARN     := -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
STD      := -std=c++20
CODEC    ?= ../codec/src
BUILD    ?= build
ANALYZER ?= ../analyzer/src
INC      := -Isrc -I$(CODEC)
AUTHZ    ?= ../authz/src
ifneq ($(ANALYZER),)
INC      += -I$(ANALYZER) -DCQL_SCHEMA_WITH_ANALYZER
ANALYZER_SRCS := $(wildcard $(ANALYZER)/cql_analyzer/*.cc)
ANALYZER_HDRS := $(wildcard $(ANALYZER)/cql_analyzer/*.h)
ANALYZER_OBJS := $(ANALYZER_SRCS:$(ANALYZER)/%.cc=$(BUILD)/analyzer/%.o)
# The policy engine (needs the analyzer), for the adapter in src/cql_schema/authz_source.h
# and the tests that drive the engine from the cache. AUTHZ= leaves it out.
ifneq ($(AUTHZ),)
INC      += -I$(AUTHZ) -DCQL_SCHEMA_WITH_AUTHZ
ANALYZER_SRCS += $(wildcard $(AUTHZ)/cql_authz/*.cc)
ANALYZER_HDRS += $(wildcard $(AUTHZ)/cql_authz/*.h)
ANALYZER_OBJS += $(patsubst $(AUTHZ)/%.cc,$(BUILD)/authz/%.o,$(wildcard $(AUTHZ)/cql_authz/*.cc))
endif
endif
FIXTURES ?= $(abspath ../fixtures)

LIB_SRCS   := $(wildcard src/cql_schema/*.cc)
LIB_HDRS   := $(wildcard src/cql_schema/*.h) $(wildcard $(CODEC)/cql_codec/*.h)
CODEC_SRCS := $(wildcard $(CODEC)/cql_codec/*.cc)
TEST_SRCS  := $(wildcard test/*.cc)
LIB_OBJS   := $(LIB_SRCS:%.cc=$(BUILD)/%.o)
CODEC_OBJS := $(CODEC_SRCS:$(CODEC)/%.cc=$(BUILD)/codec/%.o)
TEST_OBJS  := $(TEST_SRCS:%.cc=$(BUILD)/%.o)

.PHONY: all test test-asan test-tsan clean
all: $(BUILD)/libcql_schema.a $(BUILD)/schema_test

$(BUILD)/%.o: %.cc $(LIB_HDRS) $(ANALYZER_HDRS) $(wildcard test/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/codec/%.o: $(CODEC)/%.cc $(LIB_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/analyzer/%.o: $(ANALYZER)/%.cc $(LIB_HDRS) $(ANALYZER_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/authz/%.o: $(AUTHZ)/%.cc $(LIB_HDRS) $(ANALYZER_HDRS)
	@mkdir -p $(dir $@)
	$(CXX) $(STD) $(CXXFLAGS) $(WARN) $(INC) -c $< -o $@

$(BUILD)/libcql_schema.a: $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/libcql_codec.a: $(CODEC_OBJS)
	$(AR) rcs $@ $^

$(BUILD)/schema_test: $(TEST_OBJS) $(ANALYZER_OBJS) $(BUILD)/libcql_schema.a $(BUILD)/libcql_codec.a
	$(CXX) $(STD) $(CXXFLAGS) $(LDFLAGS) $^ -o $@ -pthread

test: $(BUILD)/schema_test
	$(BUILD)/schema_test $(FIXTURES)

test-asan:
	$(MAKE) BUILD=$(BUILD)/asan CXXFLAGS="-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=undefined" \
		LDFLAGS="-fsanitize=address,undefined" test

# TSan run of the whole suite (the shared state is used from several threads). Built in one
# step with clang and its libc++, like the codec's fuzzer: this machine has no libtsan for
# g++. Set TSAN_CXX / TSAN_STDLIB to use another toolchain.
TSAN_CXX    ?= clang++
TSAN_LIBDIR := $(dir $(shell $(TSAN_CXX) -print-file-name=libc++.so 2>/dev/null))
TSAN_STDLIB ?= -stdlib=libc++ -Wl,-rpath,$(TSAN_LIBDIR)
$(BUILD)/schema_test_tsan: $(LIB_SRCS) $(CODEC_SRCS) $(ANALYZER_SRCS) $(TEST_SRCS) $(LIB_HDRS) $(ANALYZER_HDRS) $(wildcard test/*.h)
	@mkdir -p $(BUILD)
	$(TSAN_CXX) $(STD) -O1 -g -fsanitize=thread $(TSAN_STDLIB) $(INC) $(LIB_SRCS) $(CODEC_SRCS) $(ANALYZER_SRCS) $(TEST_SRCS) -o $@ -pthread

test-tsan: $(BUILD)/schema_test_tsan
	$(BUILD)/schema_test_tsan $(FIXTURES)

clean:
	rm -rf $(BUILD)
