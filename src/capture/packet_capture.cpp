#include "flowsentinel/capture/packet_capture.hpp"

#include <pcap/pcap.h>

#include <chrono>
#include <string>

namespace flowsentinel {
namespace capture {

namespace {

// Compile and install the BPF filter from cfg.bpf_filter onto an open
// pcap handle. No-op if the filter is empty. Throws CaptureError on
// either pcap_compile or pcap_setfilter failure.
void apply_bpf_filter(pcap_t* handle, const std::string& filter_expr) {
    if (filter_expr.empty()) {
        return;
    }
    struct bpf_program program;
    if (pcap_compile(handle, &program, filter_expr.c_str(), /*optimize=*/1, PCAP_NETMASK_UNKNOWN) ==
        -1) {
        throw CaptureError(std::string("BPF compile failed: ") + pcap_geterr(handle));
    }
    if (pcap_setfilter(handle, &program) == -1) {
        const std::string err = pcap_geterr(handle);
        pcap_freecode(&program);
        throw CaptureError("BPF setfilter failed: " + err);
    }
    pcap_freecode(&program);
}

// C-linkage thunk for pcap_loop. Recovers the PacketCapture* from the
// opaque `user` cookie and forwards to its handler. Marked extern "C"
// because pcap_loop calls it via a C function pointer.
extern "C" void pcap_callback_thunk(u_char* user, const struct pcap_pkthdr* hdr,
                                    const u_char* bytes) {
    auto* handler = reinterpret_cast<PacketHandler*>(user);
    const auto ts = core::Timestamp(std::chrono::seconds(hdr->ts.tv_sec) +
                                    std::chrono::microseconds(hdr->ts.tv_usec));
    handler->on_packet(ts, reinterpret_cast<const std::uint8_t*>(bytes),
                       static_cast<std::size_t>(hdr->caplen));
}

}  // namespace

std::unique_ptr<PacketCapture> PacketCapture::open_live(const core::CaptureConfig& cfg,
                                                        PacketHandler& handler) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_live(cfg.interface.c_str(), cfg.snaplen, cfg.promiscuous ? 1 : 0,
                                    cfg.read_timeout_ms, errbuf);
    if (handle == nullptr) {
        throw CaptureError(std::string("pcap_open_live('") + cfg.interface +
                           "') failed: " + errbuf);
    }
    try {
        apply_bpf_filter(handle, cfg.bpf_filter);
    } catch (...) {
        pcap_close(handle);
        throw;
    }
    return std::unique_ptr<PacketCapture>(new PacketCapture(handle, handler));
}

std::unique_ptr<PacketCapture> PacketCapture::open_offline(const std::string& pcap_file,
                                                           PacketHandler& handler) {
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_offline(pcap_file.c_str(), errbuf);
    if (handle == nullptr) {
        throw CaptureError(std::string("pcap_open_offline('") + pcap_file + "') failed: " + errbuf);
    }
    return std::unique_ptr<PacketCapture>(new PacketCapture(handle, handler));
}

std::unique_ptr<PacketCapture> PacketCapture::wrap(pcap_t* handle, PacketHandler& handler) {
    return std::unique_ptr<PacketCapture>(new PacketCapture(handle, handler));
}

PacketCapture::PacketCapture(pcap_t* handle, PacketHandler& handler) noexcept
    : handle_(handle), handler_(handler) {}

PacketCapture::~PacketCapture() {
    if (handle_ != nullptr) {
        pcap_close(handle_);
        handle_ = nullptr;
    }
}

void PacketCapture::run() {
    // -1 = capture indefinitely (or until savefile EOF for offline mode,
    // or until pcap_breakloop is called). Cookie is &handler_ so the
    // thunk can deliver to it without indirecting through `this`.
    const int rc =
        pcap_loop(handle_, -1, pcap_callback_thunk, reinterpret_cast<u_char*>(&handler_));
    // rc:
    //   0   = packet count reached (n/a, we passed -1)
    //  -1   = error
    //  -2   = pcap_breakloop called (clean stop)
    //  >0   = EOF for savefile (no more packets) — also a clean return
    if (rc == -1) {
        throw CaptureError(std::string("pcap_loop failed: ") + pcap_geterr(handle_));
    }
}

void PacketCapture::stop() noexcept {
    if (handle_ != nullptr) {
        pcap_breakloop(handle_);
    }
}

}  // namespace capture
}  // namespace flowsentinel
