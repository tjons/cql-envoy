load(
    "//bazel:envoy_build_system.bzl",
    "envoy_cc_contrib_extension",
    "envoy_cc_library",
    "envoy_contrib_package",
)

licenses(["notice"])  # Apache 2

envoy_contrib_package()

# CQL (Cassandra native protocol) proxy L7 network filter.
# Public docs: docs/root/configuration/listeners/network_filters/cql_proxy_filter.rst

# Request records and the scanner for the few fields read from streamed bodies.
# Envoy-independent.
envoy_cc_library(
    name = "requests_lib",
    srcs = ["cql_requests.cc"],
    hdrs = ["cql_requests.h"],
    deps = [
        "//third_party/cql:cql_codec",
    ],
)

# Protocol state of one connection. Depends only on the Envoy-independent CQL libraries, which
# envoy/overlay.sh of the cql-envoy repository copies into //third_party/cql.
envoy_cc_library(
    name = "session_lib",
    srcs = ["cql_session.cc"],
    hdrs = ["cql_session.h"],
    deps = [
        ":requests_lib",
        ":topology_config_lib",
        "//envoy/common:pure_lib",
        "//third_party/cql:cql_analyzer",
        "//third_party/cql:cql_codec",
        "//third_party/cql:cql_topology",
    ],
)

# Checks a topology configuration and builds the rewriter's snapshot. Envoy-independent too.
envoy_cc_library(
    name = "topology_config_lib",
    srcs = ["cql_topology_config.cc"],
    hdrs = ["cql_topology_config.h"],
    deps = [
        "//third_party/cql:cql_topology",
    ],
)

# The %CQL_...% commands of the per-request access log.
envoy_cc_library(
    name = "access_log_lib",
    srcs = ["cql_access_log.cc"],
    hdrs = ["cql_access_log.h"],
    deps = [
        ":session_lib",
        "//envoy/common:time_interface",
        "//envoy/formatter:substitution_formatter_interface",
        "//source/common/common:hex_lib",
        "//source/common/common:macros",
        "//source/common/common:utility_lib",
        "//source/common/protobuf:utility_lib",
        "@abseil-cpp//absl/container:flat_hash_map",
        "@abseil-cpp//absl/strings",
        "@abseil-cpp//absl/types:span",
    ],
)

envoy_cc_library(
    name = "filter",
    srcs = ["cql_filter.cc"],
    hdrs = ["cql_filter.h"],
    deps = [
        ":access_log_lib",
        ":session_lib",
        "//envoy/access_log:access_log_interface",
        "//envoy/buffer:buffer_interface",
        "//envoy/common:time_interface",
        "//envoy/formatter:substitution_formatter_interface",
        "//envoy/network:connection_interface",
        "//envoy/network:filter_interface",
        "//envoy/stats:stats_interface",
        "//envoy/stats:stats_macros",
        "//envoy/upstream:host_description_interface",
        "//source/common/buffer:buffer_lib",
        "//source/common/common:minimal_logger_lib",
        "//source/common/protobuf:utility_lib",
        "@abseil-cpp//absl/strings",
    ],
)

envoy_cc_contrib_extension(
    name = "config",
    srcs = ["config.cc"],
    hdrs = ["config.h"],
    deps = [
        ":filter",
        ":topology_config_lib",
        "//envoy/registry",
        "//envoy/server:filter_config_interface",
        "//envoy/singleton:instance_interface",
        "//envoy/singleton:manager_interface",
        "//source/common/access_log:access_log_lib",
        "//source/common/protobuf:utility_lib",
        "//source/extensions/filters/network/common:factory_base_lib",
        "//third_party/cql:cql_topology",
        "@envoy_api//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg_cc_proto",
    ],
)
