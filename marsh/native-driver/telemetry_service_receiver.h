#pragma once

#include "telemetry_receiver_state.h"

#include <cstddef>
#include <cstdint>
#include <limits>

namespace marsh::telemetry {

enum class ReceiveDisposition {
    Queued,
    QueueFull,
    Malformed,
    Duplicate,
    Regression
};

struct ReceiveResult {
    ReceiveDisposition disposition = ReceiveDisposition::Malformed;
    ParseError parseError = ParseError::None;
    SequenceStatus sequenceStatus = SequenceStatus::InvalidZero;
};

struct ServiceReceiverCounters {
    std::uint64_t transportMessages = 0;
    std::uint64_t malformed = 0;
    std::uint64_t queued = 0;
    std::uint64_t duplicates = 0;
    std::uint64_t regressions = 0;
    std::uint64_t sequenceGaps = 0;
    std::uint64_t queueDrops = 0;
};

inline void SaturatingIncrement(std::uint64_t& value) noexcept {
    if (value != (std::numeric_limits<std::uint64_t>::max)()) ++value;
}

// Portable service-side receive core. The transport adapter must validate its
// own message envelope and pass only the exact MFEV payload to Receive().
// Receive() and Counters() are owned by one receiver thread; TryPop() may be
// called by a separate consumer because BoundedEventQueue synchronizes access.
template <std::size_t QueueCapacity>
class ServiceTelemetryReceiver final {
public:
    ReceiveResult Receive(const std::uint8_t* payload, std::size_t length) {
        SaturatingIncrement(counters_.transportMessages);

        Event event{};
        const ParseError parseError = ParseEvent(payload, length, event);
        if (parseError != ParseError::None) {
            SaturatingIncrement(counters_.malformed);
            return { ReceiveDisposition::Malformed, parseError, SequenceStatus::InvalidZero };
        }

        const SequenceStatus sequenceStatus = sequence_.Observe(event.sequence);
        switch (sequenceStatus) {
        case SequenceStatus::Duplicate:
            SaturatingIncrement(counters_.duplicates);
            return { ReceiveDisposition::Duplicate, ParseError::None, sequenceStatus };
        case SequenceStatus::Regression:
            SaturatingIncrement(counters_.regressions);
            return { ReceiveDisposition::Regression, ParseError::None, sequenceStatus };
        case SequenceStatus::InvalidZero:
            SaturatingIncrement(counters_.malformed);
            return { ReceiveDisposition::Malformed, ParseError::InvalidSequence, sequenceStatus };
        case SequenceStatus::Gap:
            SaturatingIncrement(counters_.sequenceGaps);
            break;
        case SequenceStatus::First:
        case SequenceStatus::InOrder:
            break;
        }

        if (!queue_.TryPush(event)) {
            SaturatingIncrement(counters_.queueDrops);
            return { ReceiveDisposition::QueueFull, ParseError::None, sequenceStatus };
        }

        SaturatingIncrement(counters_.queued);
        return { ReceiveDisposition::Queued, ParseError::None, sequenceStatus };
    }

    // Call only after a new transport connection has been established.
    // Queued records from the previous connection remain owned by the queue.
    void ResetConnection() noexcept {
        sequence_.Reset();
    }

    bool TryPop(Event& output) {
        return queue_.TryPop(output);
    }

    std::size_t QueueDepth() const {
        return queue_.Size();
    }

    // Receiver-thread-owned snapshot. Call after synchronization/join if read
    // from another thread; this object intentionally adds no hidden lock.
    const ServiceReceiverCounters& Counters() const noexcept {
        return counters_;
    }

private:
    SequenceTracker sequence_;
    BoundedEventQueue<QueueCapacity> queue_;
    ServiceReceiverCounters counters_{};
};

} // namespace marsh::telemetry
