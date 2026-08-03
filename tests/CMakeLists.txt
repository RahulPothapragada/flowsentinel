find_package(GTest REQUIRED)
include(GoogleTest)

add_executable(test_smoke test_smoke.cpp)
target_link_libraries(test_smoke
    PRIVATE
        GTest::gtest_main
)
gtest_discover_tests(test_smoke)

add_executable(test_config_manager test_config_manager.cpp)
target_link_libraries(test_config_manager
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_config_manager)

add_executable(test_logger test_logger.cpp)
target_link_libraries(test_logger
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_logger)

add_executable(test_types test_types.cpp)
target_link_libraries(test_types
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_types)

add_executable(test_sliding_window test_sliding_window.cpp)
target_link_libraries(test_sliding_window
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_sliding_window)

add_executable(test_packet_capture test_packet_capture.cpp)
target_link_libraries(test_packet_capture
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_packet_capture)

add_executable(test_decoder test_decoder.cpp)
target_link_libraries(test_decoder
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_decoder)

add_executable(test_icmp_flood test_icmp_flood.cpp)
target_link_libraries(test_icmp_flood
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_icmp_flood)

add_executable(test_syn_flood test_syn_flood.cpp)
target_link_libraries(test_syn_flood
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_syn_flood)

add_executable(test_udp_flood test_udp_flood.cpp)
target_link_libraries(test_udp_flood
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_udp_flood)

add_executable(test_sctp_flood test_sctp_flood.cpp)
target_link_libraries(test_sctp_flood
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_sctp_flood)

add_executable(test_health_endpoint test_health_endpoint.cpp)
target_link_libraries(test_health_endpoint
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_health_endpoint)

add_executable(test_alert_manager test_alert_manager.cpp)
target_link_libraries(test_alert_manager
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_alert_manager)

add_executable(test_nftables_controller test_nftables_controller.cpp)
target_link_libraries(test_nftables_controller
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_nftables_controller)

add_executable(test_ban_registry test_ban_registry.cpp)
target_link_libraries(test_ban_registry
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_ban_registry)

add_executable(test_webhook_notifier test_webhook_notifier.cpp)
target_link_libraries(test_webhook_notifier
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_webhook_notifier)

add_executable(test_threat_intel_loader test_threat_intel_loader.cpp)
target_link_libraries(test_threat_intel_loader
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_threat_intel_loader)

add_executable(test_http_nft_backend test_http_nft_backend.cpp)
target_link_libraries(test_http_nft_backend
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_http_nft_backend)

add_executable(test_dns_whitelist_resolver test_dns_whitelist_resolver.cpp)
target_link_libraries(test_dns_whitelist_resolver
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_dns_whitelist_resolver)

add_executable(test_traffic_anomaly test_traffic_anomaly.cpp)
target_link_libraries(test_traffic_anomaly
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_traffic_anomaly)

add_executable(test_threshold_manager test_threshold_manager.cpp)
target_link_libraries(test_threshold_manager
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_threshold_manager)

add_executable(test_prometheus_exporter test_prometheus_exporter.cpp)
target_link_libraries(test_prometheus_exporter
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_prometheus_exporter)

add_executable(test_xdp_program test_xdp_program.cpp)
target_compile_definitions(test_xdp_program PRIVATE
    FLOWSENTINEL_BPF_OBJECT_PATH="${CMAKE_BINARY_DIR}/flowsentinel_filter.bpf.o"
)
target_link_libraries(test_xdp_program
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_xdp_program)

add_executable(test_xdp_backend test_xdp_backend.cpp)
target_compile_definitions(test_xdp_backend PRIVATE
    FLOWSENTINEL_BPF_OBJECT_PATH="${CMAKE_BINARY_DIR}/flowsentinel_filter.bpf.o"
)
target_link_libraries(test_xdp_backend
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_xdp_backend)

add_executable(test_rest_server test_rest_server.cpp)
target_link_libraries(test_rest_server
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_rest_server)

add_executable(test_geoip_enricher test_geoip_enricher.cpp)
target_link_libraries(test_geoip_enricher
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_geoip_enricher)

add_executable(test_rolling_pcap_buffer test_rolling_pcap_buffer.cpp)
target_link_libraries(test_rolling_pcap_buffer
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_rolling_pcap_buffer)

add_executable(test_forensics_manager test_forensics_manager.cpp)
target_link_libraries(test_forensics_manager
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_forensics_manager)

add_executable(test_xdp_live_attach test_xdp_live_attach.cpp)
target_compile_definitions(test_xdp_live_attach PRIVATE
    FLOWSENTINEL_BPF_OBJECT_PATH="${CMAKE_BINARY_DIR}/flowsentinel_filter.bpf.o"
)
target_link_libraries(test_xdp_live_attach
    PRIVATE
        flowsentinel_core
        GTest::gtest_main
)
gtest_discover_tests(test_xdp_live_attach)

# --- System / acceptance test ---
# Builds a helper that synthesises a pcap, then a shell script runs the
# real flowsentinel binary against it and asserts on log output. This is
# the tier-3 test in docs/testing_guide.md.
add_executable(make_test_pcap system/make_test_pcap.cpp)
target_link_libraries(make_test_pcap PRIVATE PkgConfig::PCAP)

add_test(
    NAME SystemSmoke
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/smoke.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemIcmpFlood
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/icmp_flood.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemSynFlood
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/syn_flood.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemUdpFlood
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/udp_flood.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemSctpFlood
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/sctp_flood.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemEnforceMode
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/enforce_mode.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

# Integration test that exercises the real libmnl/libnftnl netlink path
# against the kernel. Skips itself (exit 0) when CAP_NET_ADMIN or the
# nft binary is unavailable so CI without privileges still passes.
add_test(
    NAME SystemNetlinkBackend
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/netlink_backend.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

# Offline mode with worker_threads>1 — guards against regressions in the
# offline-mode clamping that CapturePool::open_offline does.
add_test(
    NAME SystemMultiWorker
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/multi_worker.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

# Static validation of the hardened systemd unit + threat-model
# alignment. Skips when systemd-analyze is unavailable.
add_test(
    NAME SystemSystemdUnit
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/systemd_unit.sh
)

add_test(
    NAME SystemForensicsDump
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/forensics_dump.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemRestApi
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/rest_api.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
)

add_test(
    NAME SystemFsctl
    COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/system/fsctl.sh
            $<TARGET_FILE:flowsentinel>
            $<TARGET_FILE:make_test_pcap>
            $<TARGET_FILE:fsctl>
)
