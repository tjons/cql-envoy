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

# Protocol state of one connection. Depends only on the Envoy-independent CQL libraries, which
# envoy/overlay.sh of the cql-envoy repository copies into //third_party/cql.
envoy_cc_library(
    name = "session_lib",
    srcs = ["cql_session.cc"],
    hdrs = ["cql_session.h"],
    deps = [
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

envoy_cc_library(
    name = "filter",
    srcs = ["cql_filter.cc"],
    hdrs = ["cql_filter.h"],
    deps = [
        ":session_lib",
        "//envoy/buffer:buffer_interface",
        "//envoy/network:connection_interface",
        "//envoy/network:filter_interface",
        "//envoy/stats:stats_interface",
        "//envoy/stats:stats_macros",
        "//envoy/upstream:host_description_interface",
        "//source/common/buffer:buffer_lib",
        "//source/common/common:minimal_logger_lib",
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
        "//source/common/protobuf:utility_lib",
        "//source/extensions/filters/network/common:factory_base_lib",
        "//third_party/cql:cql_topology",
        "@envoy_api//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg_cc_proto",
    ],
)
