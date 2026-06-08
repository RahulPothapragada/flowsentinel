#include "flowsentinel/utils/sliding_window.hpp"

#include <algorithm>
#include <chrono>

namespace flowsentinel {
namespace utils {

// C++11 requires an out-of-class definition for static constexpr members
// that are ODR-used (e.g. passed by reference). C++17 made these implicit
// inline; in C++11 we still need the line below.
constexpr std::size_t SlidingWindow::kMaxBuckets;

namespace {

// C++11 constexpr functions can only contain a single return statement.
// Express the clamp with a ternary so the compiler stays happy and we
// still get compile-time evaluation in the member initializer list.
constexpr std::size_t clamp_buckets(std::size_t n) noexcept {
    return n == 0 ? std::size_t{1}
                  : (n > SlidingWindow::kMaxBuckets ? SlidingWindow::kMaxBuckets : n);
}

}  // namespace

SlidingWindow::SlidingWindow(std::chrono::milliseconds window, std::size_t num_buckets) noexcept
    : window_ns_(std::chrono::duration_cast<std::chrono::nanoseconds>(window)),
      bucket_ns_(window_ns_ / clamp_buckets(num_buckets)),
      num_buckets_(clamp_buckets(num_buckets)),
      head_index_(0),
      head_start_{},
      buckets_{},
      started_(false) {}

void SlidingWindow::advance(core::Timestamp now) noexcept {
    if (!started_) {
        // First record ever — anchor head_start_ to now.
        head_start_ = now;
        started_ = true;
        return;
    }
    const auto delta = now - head_start_;
    if (delta < bucket_ns_) {
        return;  // still within current head bucket
    }
    if (delta >= window_ns_) {
        // We've been silent for at least one full window — every bucket
        // is logically zero. Fast path: clear all and re-anchor.
        buckets_.fill(0);
        head_index_ = 0;
        head_start_ = now;
        return;
    }
    while ((now - head_start_) >= bucket_ns_) {
        head_index_ = (head_index_ + 1) % num_buckets_;
        head_start_ += bucket_ns_;
        buckets_[head_index_] = 0;
    }
}

void SlidingWindow::record(core::Timestamp now) noexcept {
    advance(now);
    ++buckets_[head_index_];
}

std::size_t SlidingWindow::count(core::Timestamp now) noexcept {
    advance(now);
    std::size_t total = 0;
    for (std::size_t i = 0; i < num_buckets_; ++i) {
        total += buckets_[i];
    }
    return total;
}

double SlidingWindow::rate_per_second(core::Timestamp now) noexcept {
    const auto cnt = static_cast<double>(count(now));
    const double secs = std::chrono::duration<double>(window_ns_).count();
    return secs > 0.0 ? cnt / secs : 0.0;
}

void SlidingWindow::reset() noexcept {
    buckets_.fill(0);
    head_index_ = 0;
    head_start_ = core::Timestamp{};
    started_ = false;
}

}  // namespace utils
}  // namespace flowsentinel
