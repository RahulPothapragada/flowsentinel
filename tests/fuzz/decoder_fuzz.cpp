// libFuzzer harness for the packet decoder.
//
// The decoder is the daemon's only public attack surface for bytes on
// the wire: AF_PACKET / libpcap hand it raw frames captured from the
// NIC and the decoder must produce a sane PacketInfo for the detectors
// (or reject the frame as malformed). Any out-of-bounds read or
// uncaught exception here is a remote-DOS for the daemon — a single
// attacker-shaped packet could crash the process.
//
// This harness feeds arbitrary attacker-controlled byte sequences into
// decode() and relies on AddressSanitizer + UBSan to flag any
// out-of-bounds access. libFuzzer drives input mutation via coverage
// feedback. Build with -DFLOWSENTINEL_BUILD_FUZZERS=ON; CI does NOT
// build or run this — it's an opt-in defensive-engineering tool that
// the operator runs manually (`scripts/fuzz_decoder.sh`).

#include <chrono>
#include <cstddef>
#include <cstdint>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/decoder/protocol_decoder.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // Fixed timestamp; the decoder doesn't branch on it but the API
    // requires a Timestamp. Reusing the same value also keeps the
    // fuzzer focused on the data-driven code paths.
    const flowsentinel::core::Timestamp ts{};
    flowsentinel::core::PacketInfo pi;
    (void)flowsentinel::decoder::decode(ts, data, size, pi);
    return 0;
}
