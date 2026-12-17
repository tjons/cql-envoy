load(
    "//bazel:envoy_build_system.bzl",
    "envoy_cc_test",
    "envoy_cc_test_library",
    "envoy_contrib_package",
)

licenses(["notice"])  # Apache 2

envoy_contrib_package()

# Captured driver connections. envoy/overlay.sh of the cql-envoy repository copies a small
# subset of that repository's fixtures/ directory here.
filegroup(
    name = "fixtures",
    srcs = glob(["fixtures/**"]),
)

envoy_cc_test_library(
    name = "cql_test_utils_lib",
    srcs = ["cql_test_utils.cc"],
    hdrs = ["cql_test_utils.h"],
    deps = [
        "//third_party/cql:cql_codec",
        "//third_party/cql:cql_topology",
    ],
)

envoy_cc_test_library(
    name = "cql_integration_lib",
    hdrs = ["cql_integration.h"],
    deps = [
        "//contrib/cql_proxy/filters/network/source:config",
        "//source/common/tcp_proxy",
        "//source/extensions/filters/network/tcp_proxy:config",
        "//test/integration:integration_lib",
        "@abseil-cpp//absl/strings",
    ],
)

# A filter with mocked callbacks, for the unit tests.
envoy_cc_test_library(
    name = "cql_filter_harness_lib",
    hdrs = ["cql_filter_harness.h"],
    deps = [
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//source/common/buffer:buffer_lib",
        "//source/common/network:utility_lib",
        "//source/common/stats:isolated_store_lib",
        "//test/mocks/network:network_mocks",
        "//test/mocks/upstream:host_mocks",
        "//test/test_common:environment_lib",
    ],
)

envoy_cc_test(
    name = "cql_filter_test",
    srcs = ["cql_filter_test.cc"],
    data = [":fixtures"],
    deps = [
        ":cql_filter_harness_lib",
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//source/common/buffer:buffer_lib",
        "//source/common/stats:isolated_store_lib",
        "//test/mocks/network:network_mocks",
        "//test/test_common:environment_lib",
    ],
)

# Topology rewriting for mirrored mode.
envoy_cc_test(
    name = "cql_topology_test",
    srcs = ["cql_topology_test.cc"],
    data = [":fixtures"],
    deps = [
        ":cql_filter_harness_lib",
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//contrib/cql_proxy/filters/network/source:topology_config_lib",
    ],
)

envoy_cc_test(
    name = "config_test",
    srcs = ["config_test.cc"],
    deps = [
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:config",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//envoy/registry",
        "//source/common/buffer:buffer_lib",
        "//test/mocks/network:network_mocks",
        "//test/mocks/server:factory_context_mocks",
        "//test/test_common:utility_lib",
        "@envoy_api//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg_cc_proto",
    ],
)

envoy_cc_test(
    name = "cql_integration_test",
    size = "large",
    srcs = ["cql_integration_test.cc"],
    data = [":fixtures"],
    deps = [
        ":cql_integration_lib",
        ":cql_test_utils_lib",
        "//test/test_common:environment_lib",
        "//test/test_common:utility_lib",
    ],
)

# The experiment of PLAN.md section 3: withhold a request, answer it locally, keep the
# connection.
envoy_cc_test(
    name = "cql_reject_integration_test",
    size = "large",
    srcs = ["cql_reject_integration_test.cc"],
    deps = [
        ":cql_integration_lib",
        ":cql_test_utils_lib",
        "//test/test_common:environment_lib",
        "//test/test_common:utility_lib",
    ],
)

envoy_cc_test(
    name = "cql_topology_integration_test",
    size = "large",
    srcs = ["cql_topology_integration_test.cc"],
    deps = [
        ":cql_integration_lib",
        ":cql_test_utils_lib",
        "//test/test_common:environment_lib",
        "//test/test_common:network_utility_lib",
        "//test/test_common:utility_lib",
    ],
)
