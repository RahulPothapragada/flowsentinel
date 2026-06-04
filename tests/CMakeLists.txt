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
