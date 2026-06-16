# Fuzz harnesses. Only built when FLOWSENTINEL_BUILD_FUZZERS=ON. They
# need clang (the only compiler with libFuzzer integration) and use
# -fsanitize=fuzzer,address,undefined for coverage-guided fuzzing with
# memory-error detection. Not built in CI — operator runs on demand via
# scripts/fuzz_decoder.sh.

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(WARNING "FLOWSENTINEL_BUILD_FUZZERS=ON requires clang; skipping fuzz targets")
    return()
endif()

# Compile just the decoder source directly — we don't want to pull in
# the full flowsentinel_core static lib because some of its TUs use
# libbpf macros (LIBBPF_OPTS) that emit GNU statement expressions and
# trip clang's -Werror=gnu-statement-expression-from-macro-expansion.
# The decoder has no dependencies beyond core/types.hpp, so this is
# clean.
add_executable(fuzz_decoder
    decoder_fuzz.cpp
    ${CMAKE_SOURCE_DIR}/src/decoder/protocol_decoder.cpp
)
target_include_directories(fuzz_decoder PRIVATE ${CMAKE_SOURCE_DIR}/include)
target_compile_options(fuzz_decoder PRIVATE
    -fsanitize=fuzzer,address,undefined
    -fno-omit-frame-pointer
    -g
)
target_link_options(fuzz_decoder PRIVATE
    -fsanitize=fuzzer,address,undefined
)
