#include "telemetry_receiver_state.h"

#include <cstdint>
#include <iostream>
#include <limits>

using marsh::telemetry::BoundedEventQueue;
using marsh::telemetry::Event;
using marsh::telemetry::SequenceStatus;
using marsh::telemetry::SequenceTracker;

namespace {
int failures = 0;

void Check(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL: " << name << "\n";
        ++failures;
    } else {
        std::cout << "PASS: " << name << "\n";
    }
}

Event MakeEvent(std::uint64_t sequence) {
    Event event{};
    event.sequence = sequence;
    return event;
}

void TestSequenceTracking() {
    SequenceTracker tracker;
    Check(tracker.Observe(1) == SequenceStatus::First, "connection starts at sequence one");
    Check(tracker.Observe(2) == SequenceStatus::InOrder, "next sequence is in order");
    Check(tracker.Observe(2) == SequenceStatus::Duplicate, "duplicate sequence identified");
    Check(tracker.Observe(1) == SequenceStatus::Regression, "regressing sequence identified");
    Check(tracker.Observe(5) == SequenceStatus::Gap, "forward gap identified");
    Check(tracker.Observe(0) == SequenceStatus::InvalidZero, "zero sequence rejected by tracker");

    const auto& counts = tracker.Counters();
    Check(counts.first == 1 && counts.inOrder == 1 && counts.duplicates == 1 &&
          counts.regressions == 1 && counts.gaps == 1 && counts.invalidZero == 1,
          "sequence diagnostic counters are accurate");
    Check(tracker.Last() == 5, "invalid, duplicate and regressing values do not move last sequence");

    tracker.Reset();
    Check(!tracker.HasLast() && tracker.Last() == 0, "reconnect reset clears sequence state");
    Check(tracker.Counters().gaps == 0 && tracker.Counters().duplicates == 0,
          "reconnect reset clears per-connection counters");
    Check(tracker.Observe(1) == SequenceStatus::First, "new connection starts sequence tracking again");
    Check(tracker.Observe(3) == SequenceStatus::Gap, "initial missing sequence is counted as a gap");

    SequenceTracker maxTracker;
    Check(maxTracker.Observe(std::numeric_limits<std::uint64_t>::max()) == SequenceStatus::Gap,
          "large initial sequence is treated as a gap");
    Check(maxTracker.Observe(1) == SequenceStatus::Regression,
          "sequence comparison avoids unsigned wraparound");
}

void TestBoundedQueue() {
    BoundedEventQueue<2> queue;
    Event output{};

    Check(!queue.TryPop(output), "empty queue pop returns false");
    Check(queue.TryPush(MakeEvent(10)), "first event accepted");
    Check(queue.TryPush(MakeEvent(11)), "second event accepted");
    Check(queue.Size() == 2, "queue reaches but does not exceed capacity");
    Check(!queue.TryPush(MakeEvent(12)), "full queue rejects additional event");
    Check(queue.DroppedCount() == 1, "full queue increments dropped counter");
    Check(queue.AcceptedCount() == 2, "accepted counter excludes overflow");

    Check(queue.TryPop(output) && output.sequence == 10, "queue preserves FIFO order first");
    Check(queue.TryPush(MakeEvent(12)), "queue accepts event after capacity is freed");
    Check(queue.TryPop(output) && output.sequence == 11, "queue preserves FIFO order second");
    Check(queue.TryPop(output) && output.sequence == 12, "queue preserves FIFO order after wraparound");
    Check(!queue.TryPop(output), "queue is empty after draining");
    Check(queue.Size() == 0 && queue.PoppedCount() == 3, "queue size and pop counter are accurate");
}
}

int main() {
    TestSequenceTracking();
    TestBoundedQueue();
    std::cout << (failures == 0 ? "All receiver-state tests passed.\n" : "Receiver-state tests failed: ")
              << failures << "\n";
    return failures == 0 ? 0 : 1;
}
