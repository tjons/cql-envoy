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
        "//contrib/cql_proxy/filters/network/source:access_log_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//contrib/cql_proxy/filters/network/source:node_events_lib",
        "//envoy/access_log:access_log_interface",
        "//envoy/common:base_includes",
        "//envoy/common:time_interface",
        "//source/common/buffer:buffer_lib",
        # Envoy's own format commands register themselves from this library. The server binary
        # and the integration test library link it; a unit test has to ask for it.
        "//source/common/formatter:formatter_extension_lib",
        "//source/common/formatter:substitution_formatter_lib",
        "//source/common/network:utility_lib",
        "//test/common/stats:stat_test_utility_lib",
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

# Request records, latency statistics and the per-request access log.
envoy_cc_test(
    name = "cql_requests_test",
    srcs = ["cql_requests_test.cc"],
    data = [":fixtures"],
    deps = [
        ":cql_filter_harness_lib",
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//contrib/cql_proxy/filters/network/source:requests_lib",
        "//contrib/cql_proxy/filters/network/source:session_lib",
        "//contrib/cql_proxy/filters/network/source:topology_config_lib",
    ],
)

# The %CQL_...% access log commands inside Envoy's formatters.
envoy_cc_test(
    name = "cql_access_log_test",
    srcs = ["cql_access_log_test.cc"],
    deps = [
        "//contrib/cql_proxy/filters/network/source:access_log_lib",
        "//source/common/formatter:formatter_extension_lib",
        "//source/common/formatter:substitution_format_string_lib",
        "//source/common/formatter:substitution_formatter_lib",
        "//test/mocks/stream_info:stream_info_mocks",
        "//test/test_common:utility_lib",
    ],
)

# The node map from service discovery, the events the filter sends itself, routing by local
# address.
envoy_cc_test(
    name = "cql_node_events_test",
    srcs = ["cql_node_events_test.cc"],
    deps = [
        ":cql_filter_harness_lib",
        ":cql_test_utils_lib",
        "//contrib/cql_proxy/filters/network/source:filter",
        "//contrib/cql_proxy/filters/network/source:node_map_lib",
        "//contrib/cql_proxy/filters/network/source:session_lib",
        "//contrib/cql_proxy/filters/network/source:topology_config_lib",
    ],
)

# The watch on the cluster that holds the nodes.
envoy_cc_test(
    name = "cql_topology_watcher_test",
    srcs = ["cql_topology_watcher_test.cc"],
    deps = [
        "//contrib/cql_proxy/filters/network/source:node_map_lib",
        "//contrib/cql_proxy/filters/network/source:topology_config_lib",
        "//contrib/cql_proxy/filters/network/source:topology_watcher_lib",
        "//source/common/stats:isolated_store_lib",
        "//test/common/upstream:utility_lib",
        "//test/mocks/event:event_mocks",
        "//test/mocks/thread_local:thread_local_mocks",
        "//test/mocks/upstream:cluster_manager_mocks",
        "//test/mocks/upstream:thread_local_cluster_mocks",
        "//test/test_common:utility_lib",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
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
        "//source/common/formatter:formatter_extension_lib",
        "//source/extensions/access_loggers/file:config",
        "//test/common/upstream:utility_lib",
        "//test/mocks/network:network_mocks",
        "//test/mocks/server:factory_context_mocks",
        "//test/mocks/upstream:cluster_manager_mocks",
        "//test/test_common:utility_lib",
        "@envoy_api//contrib/envoy/extensions/filters/network/cql_proxy/v3alpha:pkg_cc_proto",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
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

envoy_cc_test(
    name = "cql_access_log_integration_test",
    size = "large",
    srcs = ["cql_access_log_integration_test.cc"],
    deps = [
        ":cql_integration_lib",
        ":cql_test_utils_lib",
        "//source/extensions/access_loggers/file:config",
        "//test/test_common:environment_lib",
        "//test/test_common:network_utility_lib",
        "//test/test_common:utility_lib",
    ],
)

# The node map from an EDS cluster whose endpoints change.
envoy_cc_test(
    name = "cql_discovery_integration_test",
    size = "large",
    srcs = ["cql_discovery_integration_test.cc"],
    deps = [
        ":cql_integration_lib",
        ":cql_test_utils_lib",
        "//source/extensions/clusters/eds:eds_lib",
        "//test/config:utility_lib",
        "//test/test_common:environment_lib",
        "//test/test_common:network_utility_lib",
        "//test/test_common:utility_lib",
        "@envoy_api//envoy/config/bootstrap/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/cluster/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/core/v3:pkg_cc_proto",
        "@envoy_api//envoy/config/endpoint/v3:pkg_cc_proto",
    ],
)
