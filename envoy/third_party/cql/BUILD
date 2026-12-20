load("@rules_cc//cc:defs.bzl", "cc_library")

licenses(["notice"])  # Apache 2

package(default_visibility = ["//visibility:public"])

# The Envoy-independent CQL libraries of the cql-envoy repository (codec/, topology/,
# analyzer/). Their sources are not kept here: envoy/overlay.sh of that repository copies
#   codec/src/cql_codec       -> third_party/cql/cql_codec
#   topology/src/cql_topology -> third_party/cql/cql_topology
#   analyzer/src/cql_analyzer -> third_party/cql/cql_analyzer
#
# They are plain cc_library targets on purpose. The sources are C++20 standard library code that
# was written against g++ -Wall -Wextra, not against Envoy's warning set, so they are built with
# the toolchain's default warnings and without -Werror. `includes` makes "cql_codec/x.h" resolve
# and puts the headers on the system include path, which keeps Envoy's -Werror build of the
# filter from failing on a warning inside one of these headers.

cc_library(
    name = "cql_codec",
    srcs = glob(["cql_codec/*.cc"]),
    hdrs = glob(["cql_codec/*.h"]),
    includes = ["."],
)

cc_library(
    name = "cql_topology",
    srcs = glob(["cql_topology/*.cc"]),
    hdrs = glob(["cql_topology/*.h"]),
    includes = ["."],
    deps = [":cql_codec"],
)

cc_library(
    name = "cql_analyzer",
    srcs = glob(["cql_analyzer/*.cc"]),
    hdrs = glob(["cql_analyzer/*.h"]),
    includes = ["."],
    deps = [":cql_codec"],
)
