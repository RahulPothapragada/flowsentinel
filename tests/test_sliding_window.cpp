#include <gtest/gtest.h>

#include <chrono>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/utils/sliding_window.hpp"

using flowsentinel::core::Timestamp;
using flowsentinel::utils::SlidingWindow;
using namespace std::chrono_literals;

namespace {

Timestamp at(std::chrono::milliseconds ms_from_epoch) {
    return Timestamp(ms_from_epoch);
}

}  // namespace

TEST(SlidingWindow, EmptyWindowReportsZero) {
    SlidingWindow w(5000ms, 10);
    EXPECT_EQ(w.count(at(0ms)), 0u);
    EXPECT_DOUBLE_EQ(w.rate_per_second(at(0ms)), 0.0);
}

TEST(SlidingWindow, SingleBucketBurstCountsCorrectly) {
    SlidingWindow w(5000ms, 10);  // 10 buckets of 500ms each
    auto t = at(1000ms);
    for (int i = 0; i < 7; ++i) {
        w.record(t);
    }
    EXPECT_EQ(w.count(t), 7u);
}

TEST(SlidingWindow, EventsAcrossBucketsAreSummed) {
    SlidingWindow w(5000ms, 10);  // buckets of 500ms
    w.record(at(0ms));
    w.record(at(0ms));
    w.record(at(600ms));   // next bucket
    w.record(at(1200ms));  // another bucket
    EXPECT_EQ(w.count(at(1200ms)), 4u);
}

TEST(SlidingWindow, EventsOlderThanWindowAreEvicted) {
    SlidingWindow w(5000ms, 10);  // 5s window
    w.record(at(0ms));
    w.record(at(1000ms));
    w.record(at(2000ms));
    // At t=8s, the 0s and 1s events are outside the 5s window;
    // the 2s event is also out (8 - 5 = 3, 2 < 3).
    EXPECT_EQ(w.count(at(8000ms)), 0u);
}

TEST(SlidingWindow, RecentEventsSurviveOldOnesBeingEvicted) {
    SlidingWindow w(5000ms, 10);
    w.record(at(0ms));     // will be evicted by t=8s
    w.record(at(6000ms));  // within the window at t=8s
    w.record(at(7000ms));  // within the window
    EXPECT_EQ(w.count(at(8000ms)), 2u);
}

TEST(SlidingWindow, RateMatchesCountOverWindow) {
    SlidingWindow w(5000ms, 10);  // 5s
    for (int i = 0; i < 10; ++i) {
        w.record(at(std::chrono::milliseconds(i * 100)));
    }
    // 10 events spread over 1s, queried at t=1s; all within the 5s window.
    EXPECT_EQ(w.count(at(1000ms)), 10u);
    EXPECT_DOUBLE_EQ(w.rate_per_second(at(1000ms)), 10.0 / 5.0);
}

TEST(SlidingWindow, ResetClearsState) {
    SlidingWindow w(5000ms, 10);
    for (int i = 0; i < 5; ++i) {
        w.record(at(std::chrono::milliseconds(i * 200)));
    }
    EXPECT_GT(w.count(at(1000ms)), 0u);
    w.reset();
    EXPECT_EQ(w.count(at(1000ms)), 0u);
    // Window is still usable after reset.
    w.record(at(1500ms));
    EXPECT_EQ(w.count(at(1500ms)), 1u);
}

TEST(SlidingWindow, LongQuietPeriodFastClearsAndResumes) {
    SlidingWindow w(5000ms, 10);
    w.record(at(0ms));
    w.record(at(100ms));
    EXPECT_EQ(w.count(at(100ms)), 2u);
    // Jump way beyond the window — fast-clear path.
    w.record(at(60'000ms));
    EXPECT_EQ(w.count(at(60'000ms)), 1u);
}

TEST(SlidingWindow, ClampsNumBucketsToValidRange) {
    SlidingWindow zero(5000ms, 0);
    EXPECT_GE(zero.num_buckets(), 1u);
    EXPECT_LE(zero.num_buckets(), SlidingWindow::kMaxBuckets);

    SlidingWindow huge(5000ms, 9999);
    EXPECT_EQ(huge.num_buckets(), SlidingWindow::kMaxBuckets);
}

TEST(SlidingWindow, ReportsConfiguredWindowDuration) {
    SlidingWindow w(7500ms, 10);
    EXPECT_EQ(w.window_duration(), 7500ms);
    EXPECT_EQ(w.num_buckets(), 10u);
}

TEST(SlidingWindow, IsTriviallyCopyable) {
    static_assert(std::is_trivially_copyable_v<SlidingWindow>,
                  "SlidingWindow must stay trivially copyable so it can be "
                  "stored by value in flat maps and moved via memcpy");
    SUCCEED();
}
