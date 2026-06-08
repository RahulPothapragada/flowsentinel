#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

#include "flowsentinel/core/types.hpp"

namespace flowsentinel {
namespace utils {

// Fixed-size bucketed sliding-window counter.
//
// The window of total duration `window` is divided into `num_buckets`
// equal-sized buckets stored in a std::array (no heap). On record(now),
// the head bucket is advanced as time passes; older buckets eventually
// reset to zero. count(now) sums all buckets, giving an approximate
// "events in the last `window`" count, accurate to one bucket-width.
//
// Properties:
//   - Hot-path safe: no allocations after construction, no exceptions,
//     all methods are noexcept.
//   - Trivially copyable (no virtuals, only POD members) so an instance
//     can travel through a ring buffer or be stored by value in a flat
//     map.
//   - O(1) amortized per record and O(num_buckets) per count.
//   - Bounded memory: sizeof(SlidingWindow) is independent of event rate.
//
// Choosing num_buckets is a precision-vs-cost trade-off:
//   - More buckets → finer time resolution at the edge of the window.
//   - Fewer buckets → cheaper count(). 10 is a sane default for 1-10s
//     windows used by the flood detectors.
//
// num_buckets must be in [1, kMaxBuckets]. Out-of-range values are
// clamped silently (config validation upstream is expected to catch
// these at startup).
class SlidingWindow {
  public:
    static constexpr std::size_t kMaxBuckets = 32;

    SlidingWindow(std::chrono::milliseconds window, std::size_t num_buckets) noexcept;

    // Record one event observed at time `now`.
    void record(core::Timestamp now) noexcept;

    // Number of events in the window ending at `now`.
    std::size_t count(core::Timestamp now) noexcept;

    // Events per second over the configured window.
    double rate_per_second(core::Timestamp now) noexcept;

    // Clear all counters and timestamps. The window remains usable.
    void reset() noexcept;

    // Introspection (mostly for tests / metrics).
    std::size_t num_buckets() const noexcept {
        return num_buckets_;
    }
    std::chrono::milliseconds window_duration() const noexcept {
        return std::chrono::duration_cast<std::chrono::milliseconds>(window_ns_);
    }

  private:
    void advance(core::Timestamp now) noexcept;

    std::chrono::nanoseconds window_ns_;
    std::chrono::nanoseconds bucket_ns_;
    std::size_t num_buckets_;
    std::size_t head_index_;
    core::Timestamp head_start_;
    std::array<std::uint32_t, kMaxBuckets> buckets_;
    bool started_;  // false until the first call to advance() — sentinel
                    // values like epoch=0 collide with legitimate input.
};

}  // namespace utils
}  // namespace flowsentinel
