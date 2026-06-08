#include <gtest/gtest.h>

#include <chrono>

#include "flowsentinel/core/types.hpp"
#include "flowsentinel/utils/sliding_window.hpp"

using flowsentinel::core::Timestamp;
using flowsentinel::utils::SlidingWindow;

namespace {

Timestamp at(std::chrono::milliseconds ms_from_epoch) {
    return Timestamp(ms_from_epoch);
}

}  // namespace

TEST(SlidingWindow, EmptyWindowReportsZero) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(0))), 0u);
    EXPECT_DOUBLE_EQ(w.rate_per_second(at(std::chrono::milliseconds(0))), 0.0);
}

TEST(SlidingWindow, SingleBucketBurstCountsCorrectly) {
    SlidingWindow w(std::chrono::milliseconds(5000),
                    10);  // 10 buckets of std::chrono::milliseconds(500) each
    auto t = at(std::chrono::milliseconds(1000));
    for (int i = 0; i < 7; ++i) {
        w.record(t);
    }
    EXPECT_EQ(w.count(t), 7u);
}

TEST(SlidingWindow, EventsAcrossBucketsAreSummed) {
    SlidingWindow w(std::chrono::milliseconds(5000),
                    10);  // buckets of std::chrono::milliseconds(500)
    w.record(at(std::chrono::milliseconds(0)));
    w.record(at(std::chrono::milliseconds(0)));
    w.record(at(std::chrono::milliseconds(600)));   // next bucket
    w.record(at(std::chrono::milliseconds(1200)));  // another bucket
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(1200))), 4u);
}

TEST(SlidingWindow, EventsOlderThanWindowAreEvicted) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);  // 5s window
    w.record(at(std::chrono::milliseconds(0)));
    w.record(at(std::chrono::milliseconds(1000)));
    w.record(at(std::chrono::milliseconds(2000)));
    // At t=8s, the 0s and 1s events are outside the 5s window;
    // the 2s event is also out (8 - 5 = 3, 2 < 3).
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(8000))), 0u);
}

TEST(SlidingWindow, RecentEventsSurviveOldOnesBeingEvicted) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);
    w.record(at(std::chrono::milliseconds(0)));     // will be evicted by t=8s
    w.record(at(std::chrono::milliseconds(6000)));  // within the window at t=8s
    w.record(at(std::chrono::milliseconds(7000)));  // within the window
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(8000))), 2u);
}

TEST(SlidingWindow, RateMatchesCountOverWindow) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);  // 5s
    for (int i = 0; i < 10; ++i) {
        w.record(at(std::chrono::milliseconds(i * 100)));
    }
    // 10 events spread over 1s, queried at t=1s; all within the 5s window.
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(1000))), 10u);
    EXPECT_DOUBLE_EQ(w.rate_per_second(at(std::chrono::milliseconds(1000))), 10.0 / 5.0);
}

TEST(SlidingWindow, ResetClearsState) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);
    for (int i = 0; i < 5; ++i) {
        w.record(at(std::chrono::milliseconds(i * 200)));
    }
    EXPECT_GT(w.count(at(std::chrono::milliseconds(1000))), 0u);
    w.reset();
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(1000))), 0u);
    // Window is still usable after reset.
    w.record(at(std::chrono::milliseconds(1500)));
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(1500))), 1u);
}

TEST(SlidingWindow, LongQuietPeriodFastClearsAndResumes) {
    SlidingWindow w(std::chrono::milliseconds(5000), 10);
    w.record(at(std::chrono::milliseconds(0)));
    w.record(at(std::chrono::milliseconds(100)));
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(100))), 2u);
    // Jump way beyond the window — fast-clear path.
    w.record(at(std::chrono::milliseconds(60000)));
    EXPECT_EQ(w.count(at(std::chrono::milliseconds(60000))), 1u);
}

TEST(SlidingWindow, ClampsNumBucketsToValidRange) {
    SlidingWindow zero(std::chrono::milliseconds(5000), 0);
    EXPECT_GE(zero.num_buckets(), 1u);
    EXPECT_LE(zero.num_buckets(), SlidingWindow::kMaxBuckets);

    SlidingWindow huge(std::chrono::milliseconds(5000), 9999);
    EXPECT_EQ(huge.num_buckets(), SlidingWindow::kMaxBuckets);
}

TEST(SlidingWindow, ReportsConfiguredWindowDuration) {
    SlidingWindow w(std::chrono::milliseconds(7500), 10);
    EXPECT_EQ(w.window_duration(), std::chrono::milliseconds(7500));
    EXPECT_EQ(w.num_buckets(), 10u);
}

TEST(SlidingWindow, IsTriviallyCopyable) {
    static_assert(std::is_trivially_copyable<SlidingWindow>::value,
                  "SlidingWindow must stay trivially copyable so it can be "
                  "stored by value in flat maps and moved via memcpy");
    SUCCEED();
}
