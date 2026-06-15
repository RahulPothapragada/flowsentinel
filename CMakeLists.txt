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
    src/action/shell_nft_backend.cpp
    src/action/netlink_nft_backend.cpp
    src/detection/traffic_anomaly.cpp
    src/engine/threshold_manager.cpp
    src/observability/prometheus_exporter.cpp
)
target_include_directories(flowsentinel_core PUBLIC ${CMAKE_SOURCE_DIR}/include)
target_link_libraries(flowsentinel_core
    PUBLIC
        nlohmann_json::nlohmann_json
        spdlog::spdlog
        PkgConfig::PCAP
        PkgConfig::MNL
        PkgConfig::NFTNL
        Threads::Threads
)

add_executable(flowsentinel src/main.cpp)
target_link_libraries(flowsentinel
    PRIVATE
        flowsentinel_core
        spdlog::spdlog
)

enable_testing()
add_subdirectory(tests)
