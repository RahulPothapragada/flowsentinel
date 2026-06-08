#include "flowsentinel/detection/icmp_flood.hpp"

namespace flowsentinel {
namespace detection {

// C++11 ODR-use definition; C++17 made these implicit inline.
constexpr std::size_t IcmpFloodDetector::kDefaultMaxSources;

IcmpFloodDetector::IcmpFloodDetector(std::uint32_t threshold_pps, std::chrono::milliseconds window,
                                     std::size_t window_buckets, std::size_t max_tracked_sources)
    : threshold_pps_(threshold_pps),
      window_(window),
      window_buckets_(window_buckets),
      max_tracked_sources_(max_tracked_sources) {
    sources_.reserve(max_tracked_sources_);
}

bool IcmpFloodDetector::on_packet(const core::PacketInfo& pi, core::Alert& out_alert) noexcept {
    if (pi.protocol != core::Protocol::kIcmp) {
        return false;
    }

    auto it = sources_.find(pi.source_ip);
    if (it == sources_.end()) {
        if (sources_.size() >= max_tracked_sources_) {
            // Map is at capacity; refuse new sources rather than evict.
            // Operator sees this via untracked_count metric; the
            // alternative (silently OOMing) is worse.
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
        // Rate is back below threshold — re-arm the source so the next
        // upward crossing produces a fresh alert. Edge-triggered.
        state.is_alerting = false;
        return false;
    }

    if (state.is_alerting) {
        // Already alerting for this source; suppress duplicates until
        // the rate drops below threshold and re-arms.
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
    out_alert.detector_protocol = core::Protocol::kIcmp;
    return true;
}

}  // namespace detection
}  // namespace flowsentinel
