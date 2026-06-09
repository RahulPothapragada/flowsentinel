#include "flowsentinel/detection/syn_flood.hpp"

namespace flowsentinel {
namespace detection {

constexpr std::size_t SynFloodDetector::kDefaultMaxSources;

SynFloodDetector::SynFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                                   std::size_t window_buckets, std::size_t max_tracked_sources)
    : threshold_pps_(threshold_pps),
      window_(window),
      window_buckets_(window_buckets),
      max_tracked_sources_(max_tracked_sources) {
    sources_.reserve(max_tracked_sources_);
}

bool SynFloodDetector::on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept {
    if (pi.protocol != core::Protocol::kTcp) {
        return false;
    }
    // SYN-only: SYN set AND ACK clear. SYN+ACK is the server's reply and
    // must not be counted against the would-be victim.
    const std::uint8_t syn_ack = core::TcpFlag::kSyn | core::TcpFlag::kAck;
    if ((pi.tcp_flags & syn_ack) != core::TcpFlag::kSyn) {
        return false;
    }

    auto it = sources_.find(pi.source_ip);
    if (it == sources_.end()) {
        if (sources_.size() >= max_tracked_sources_) {
            ++untracked_count_;
            return false;
        }
        it = sources_
                 .emplace(std::piecewise_construct, std::forward_as_tuple(pi.source_ip),
                          std::forward_as_tuple(window_, window_buckets_))
                 .first;
    }
    SourceState& state = it->second;
    state.window.record(pi.timestamp);

    const double rate = state.window.rate_per_second(pi.timestamp);
    const bool over_threshold = rate >= static_cast<double>(threshold_pps_);

    if (!over_threshold) {
        state.is_alerting = false;
        return false;
    }

    if (state.is_alerting) {
        return false;
    }

    state.is_alerting = true;
    ++alert_count_;
    out_alert = core::Alert{};
    out_alert.timestamp = pi.timestamp;
    out_alert.source_ip = pi.source_ip;
    out_alert.dest_ip = pi.dest_ip;
    out_alert.observed_rate_pps = static_cast<std::uint32_t>(rate);
    out_alert.threshold_pps = threshold_pps_;
    out_alert.detector_protocol = core::Protocol::kTcp;
    return true;
}

}  // namespace detection
}  // namespace flowsentinel
