#pragma once

#include "telemetry_parser.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <limits>

namespace marsh::telemetry {

// Sequence state belongs to one transport connection and is intended to be
// owned by one receiver thread. Construct a new tracker or call Reset() when a
// new connection is established; externally synchronize cross-thread access.
enum class SequenceStatus {
    First,
    InOrder,
    Gap,
    Duplicate,
    Regression,
    InvalidZero
};

struct SequenceCounters {
    std::uint64_t first = 0;
    std::uint64_t inOrder = 0;
    std::uint64_t gaps = 0;
    std::uint64_t duplicates = 0;
    std::uint64_t regressions = 0;
    std::uint64_t invalidZero = 0;
};

class SequenceTracker final {
public:
    SequenceStatus Observe(std::uint64_t sequence) noexcept {
        if (sequence == 0) {
            ++counters_.invalidZero;
            return SequenceStatus::InvalidZero;
        }

        if (!hasLast_) {
            hasLast_ = true;
            last_ = sequence;
            if (sequence == 1) {
                ++counters_.first;
                return SequenceStatus::First;
            }
            ++counters_.gaps;
            return SequenceStatus::Gap;
        }

        if (sequence == last_) {
            ++counters_.duplicates;
            return SequenceStatus::Duplicate;
        }
        if (sequence < last_) {
            ++counters_.regressions;
            return SequenceStatus::Regression;
        }

        // Avoid last_ + 1 overflow when last_ is UINT64_MAX.
        if (last_ != std::numeric_limits<std::uint64_t>::max() && sequence == last_ + 1) {
            last_ = sequence;
            ++counters_.inOrder;
            return SequenceStatus::InOrder;
        }

        last_ = sequence;
        ++counters_.gaps;
        return SequenceStatus::Gap;
    }

    void Reset() noexcept {
        hasLast_ = false;
        last_ = 0;
        counters_ = {};
    }

    const SequenceCounters& Counters() const noexcept { return counters_; }
    bool HasLast() const noexcept { return hasLast_; }
    std::uint64_t Last() const noexcept { return last_; }

private:
    bool hasLast_ = false;
    std::uint64_t last_ = 0;
    SequenceCounters counters_{};
};

// Fixed-capacity, thread-safe FIFO for already-validated, service-owned events.
// Push never waits for capacity; it only takes the short queue mutex. This is
// user-mode support code, not a kernel callback implementation.
template <std::size_t Capacity>
class BoundedEventQueue final {
    static_assert(Capacity > 0, "Queue capacity must be greater than zero");

public:
    bool TryPush(const Event& event) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (count_ == Capacity) {
            ++dropped_;
            return false;
        }

        entries_[tail_] = event;
        tail_ = (tail_ + 1) % Capacity;
        ++count_;
        ++accepted_;
        return true;
    }

    bool TryPop(Event& output) {
        std::lock_guard<std::mutex> lock(mutex_);
        if (count_ == 0) return false;

        output = entries_[head_];
        head_ = (head_ + 1) % Capacity;
        --count_;
        ++popped_;
        return true;
    }

    std::size_t Size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return count_;
    }

    std::uint64_t AcceptedCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return accepted_;
    }

    std::uint64_t DroppedCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return dropped_;
    }

    std::uint64_t PoppedCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return popped_;
    }

private:
    mutable std::mutex mutex_;
    std::array<Event, Capacity> entries_{};
    std::size_t head_ = 0;
    std::size_t tail_ = 0;
    std::size_t count_ = 0;
    std::uint64_t accepted_ = 0;
    std::uint64_t dropped_ = 0;
    std::uint64_t popped_ = 0;
};

} // namespace marsh::telemetry
