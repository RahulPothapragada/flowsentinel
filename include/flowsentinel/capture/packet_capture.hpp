#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>

#include "flowsentinel/core/config_manager.hpp"
#include "flowsentinel/core/types.hpp"

// Forward-declare libpcap's opaque handle to keep <pcap/pcap.h> out of
// this public header. Callers don't need to know about libpcap.
struct pcap;
using pcap_t = struct pcap;

namespace flowsentinel {
namespace capture {

// Hot-path interface: capture calls on_packet() once per captured frame.
// Implementations MUST be noexcept, allocation-free, and bounded in time.
// `data` points into libpcap's internal buffer and is only valid for the
// duration of the call.
class PacketHandler {
  public:
    virtual ~PacketHandler() = default;

    virtual void on_packet(const core::Timestamp& ts, const std::uint8_t* data,
                           std::size_t cap_len) noexcept = 0;
};

class CaptureError : public std::runtime_error {
  public:
    using std::runtime_error::runtime_error;
};

// Owns a libpcap handle (RAII) and drives the capture loop.
//
// Construction (live or offline) is the cold-path setup step and may throw
// CaptureError on bad interface, permissions, or BPF filter. After
// construction, run() drives pcap_loop synchronously on the calling
// thread; stop() (signal-safe) breaks the loop.
class PacketCapture {
  public:
    // Open a live capture on the configured network interface.
    // Requires CAP_NET_RAW (and CAP_NET_ADMIN for promiscuous mode).
    static std::unique_ptr<PacketCapture> open_live(const core::CaptureConfig& cfg,
                                                    PacketHandler& handler);

    // Open an offline capture from a pcap savefile. Used by tests to
    // drive the capture loop with deterministic input. Does not require
    // network privileges.
    static std::unique_ptr<PacketCapture> open_offline(const std::string& pcap_file,
                                                       PacketHandler& handler);

    // Wrap an already-opened pcap_t into a PacketCapture. Used by
    // CapturePool which needs to twiddle the underlying socket (e.g.
    // PACKET_FANOUT) BEFORE wrapping. Takes ownership of the handle —
    // the returned PacketCapture's destructor calls pcap_close.
    static std::unique_ptr<PacketCapture> wrap(pcap_t* handle, PacketHandler& handler);

    ~PacketCapture();

    PacketCapture(const PacketCapture&) = delete;
    PacketCapture& operator=(const PacketCapture&) = delete;
    PacketCapture(PacketCapture&&) = delete;
    PacketCapture& operator=(PacketCapture&&) = delete;

    // Drive pcap_loop until stop() is called or (for offline mode) the
    // savefile is exhausted. Throws CaptureError if pcap_loop reports a
    // fatal error.
    void run();

    // Cause an in-progress run() to return. Signal-safe (just sets the
    // libpcap break flag). Idempotent.
    void stop() noexcept;

  private:
    PacketCapture(pcap_t* handle, PacketHandler& handler) noexcept;

    pcap_t* handle_;
    PacketHandler& handler_;
};

}  // namespace capture
}  // namespace flowsentinel
