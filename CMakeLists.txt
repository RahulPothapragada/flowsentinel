cmake_minimum_required(VERSION 3.22)
project(flowsentinel
    VERSION 0.1.0
    DESCRIPTION "Linux network threat detection and automated mitigation daemon"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

add_compile_options(
    -Wall
    -Wextra
    -Wpedantic
    -Wshadow
    -Wconversion
    -Wsign-conversion
    -Wnon-virtual-dtor
    -Wold-style-cast
    -Wcast-align
    -Woverloaded-virtual
    -Wnull-dereference
    -Wdouble-promotion
    -Wformat=2
    -Wunused
    -Werror
)

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(spdlog REQUIRED)
find_package(nlohmann_json REQUIRED)
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
pkg_check_modules(MNL REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(NFTNL REQUIRED IMPORTED_TARGET libnftnl)
pkg_check_modules(BPF REQUIRED IMPORTED_TARGET libbpf)
pkg_check_modules(MAXMINDDB REQUIRED IMPORTED_TARGET libmaxminddb)

# --- BPF object build rule ---------------------------------------------------
# We compile bpf/flowsentinel_filter.c to a BPF ELF object with clang's BPF
# target. Pure custom command — CMake's normal C/C++ pipeline isn't involved
# because the BPF object is loaded at runtime, not linked into the daemon.
find_program(CLANG_BIN clang REQUIRED)
set(BPF_SRC ${CMAKE_SOURCE_DIR}/bpf/flowsentinel_filter.c)
set(BPF_OUT ${CMAKE_BINARY_DIR}/flowsentinel_filter.bpf.o)

# libbpf headers ship the helper macros; the arch-triple include path
# (e.g. /usr/include/aarch64-linux-gnu) supplies the asm/* headers
# referenced by linux/types.h.
execute_process(
    COMMAND uname -m
    OUTPUT_VARIABLE HOST_ARCH
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(HOST_ARCH STREQUAL "x86_64")
    set(BPF_ARCH_INCLUDE /usr/include/x86_64-linux-gnu)
elseif(HOST_ARCH STREQUAL "aarch64" OR HOST_ARCH STREQUAL "arm64")
    set(BPF_ARCH_INCLUDE /usr/include/aarch64-linux-gnu)
else()
    set(BPF_ARCH_INCLUDE /usr/include/${HOST_ARCH}-linux-gnu)
endif()

add_custom_command(
    OUTPUT ${BPF_OUT}
    COMMAND ${CLANG_BIN} -target bpf -O2 -g -Wall -Wextra
            -I${BPF_ARCH_INCLUDE}
            -c ${BPF_SRC} -o ${BPF_OUT}
    DEPENDS ${BPF_SRC}
    COMMENT "Building BPF object ${BPF_OUT}"
    VERBATIM
)
add_custom_target(flowsentinel_bpf ALL DEPENDS ${BPF_OUT})

add_library(flowsentinel_core STATIC
    src/core/config_manager.cpp
    src/core/logger.cpp
    src/utils/sliding_window.cpp
    src/capture/packet_capture.cpp
    src/capture/capture_pool.cpp
    src/decoder/protocol_decoder.cpp
    src/health/health_endpoint.cpp
    src/action/alert_manager.cpp
    src/action/nftables_controller.cpp
    src/action/ban_registry.cpp
    src/action/dns_whitelist_resolver.cpp
    src/action/webhook_notifier.cpp
    src/util/http_client.cpp
    src/intel/threat_intel_loader.cpp
    src/action/shell_nft_backend.cpp
    src/action/netlink_nft_backend.cpp
    src/action/xdp_nft_backend.cpp
    src/action/http_nft_backend.cpp
    src/detection/traffic_anomaly.cpp
    src/engine/threshold_manager.cpp
    src/observability/prometheus_exporter.cpp
    src/xdp/xdp_program.cpp
    src/forensics/rolling_pcap_buffer.cpp
    src/forensics/forensics_manager.cpp
    src/enrich/geoip_enricher.cpp
    src/control/rest_server.cpp
)
target_include_directories(flowsentinel_core PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(flowsentinel_core
    PUBLIC
        nlohmann_json::nlohmann_json
        spdlog::spdlog
        PkgConfig::PCAP
        PkgConfig::MNL
        PkgConfig::NFTNL
        PkgConfig::BPF
        PkgConfig::MAXMINDDB
        Threads::Threads
)
add_dependencies(flowsentinel_core flowsentinel_bpf)

add_executable(flowsentinel src/main.cpp)
target_link_libraries(flowsentinel
    PRIVATE
        flowsentinel_core
        spdlog::spdlog
)

# fsctl — lightweight CLI client for the REST control API (DD-036).
# Standalone: raw POSIX sockets + nlohmann/json, no link against
# flowsentinel_core (nothing from the daemon core is needed to speak HTTP).
add_executable(fsctl src/fsctl/fsctl.cpp)
target_link_libraries(fsctl PRIVATE nlohmann_json::nlohmann_json)

option(FLOWSENTINEL_BUILD_FUZZERS "Build libFuzzer harnesses (requires clang)" OFF)

enable_testing()
add_subdirectory(tests)
if(FLOWSENTINEL_BUILD_FUZZERS)
    add_subdirectory(tests/fuzz)
endif()
