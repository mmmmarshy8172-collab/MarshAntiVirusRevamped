#include "telemetry_service_receiver.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

using marsh::telemetry::Event;
using marsh::telemetry::ReceiveDisposition;
using marsh::telemetry::SequenceStatus;
using marsh::telemetry::ServiceTelemetryReceiver;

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

void PutU16(std::array<std::uint8_t, 48>& bytes, std::size_t offset, std::uint16_t value) {
    bytes[offset] = static_cast<std::uint8_t>(value);
    bytes[offset + 1] = static_cast<std::uint8_t>(value >> 8);
}

void PutU32(std::array<std::uint8_t, 48>& bytes, std::size_t offset, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i)
        bytes[offset + i] = static_cast<std::uint8_t>(value >> (i * 8));
}

void PutU64(std::array<std::uint8_t, 48>& bytes, std::size_t offset, std::uint64_t value) {
    for (unsigned i = 0; i < 8; ++i)
        bytes[offset + i] = static_cast<std::uint8_t>(value >> (i * 8));
}

std::array<std::uint8_t, 48> MakeRecord(std::uint64_t sequence) {
    std::array<std::uint8_t, 48> bytes{};
    PutU32(bytes, 0, 0x5645464Du);
    PutU16(bytes, 4, 1);
    PutU16(bytes, 6, 48);
    PutU32(bytes, 8, 48);
    PutU32(bytes, 12, 1);
    PutU32(bytes, 16, 0);
    PutU32(bytes, 20, 0);
    PutU64(bytes, 24, sequence);
    PutU32(bytes, 32, 0);
    PutU32(bytes, 36, 0);
    PutU64(bytes, 40, 123456789);
    return bytes;
}

enum class FakeState {
    Disconnected,
    Connected,
    Stopped
};

enum class FakeDelivery {
    Delivered,
    TransportUnavailable
};

// Test-only adapter. It models connection state and feeds payloads to the real
// portable receiver core; it does not call Windows or Filter Manager APIs.
template <std::size_t Capacity>
class FakeTransport final {
public:
    bool Connect() {
        if (state_ == FakeState::Stopped || state_ == FakeState::Connected)
            return false;

        receiver_.ResetConnection();
        state_ = FakeState::Connected;
        ++connects_;
        return true;
    }

    bool Disconnect() {
        if (state_ != FakeState::Connected)
            return false;

        state_ = FakeState::Disconnected;
        ++disconnects_;
        return true;
    }

    FakeDelivery Deliver(const std::uint8_t* payload, std::size_t length) {
        if (state_ != FakeState::Connected)
            return FakeDelivery::TransportUnavailable;

        receiver_.Receive(payload, length);
        return FakeDelivery::Delivered;
    }

    void Stop() {
        if (state_ == FakeState::Stopped)
            return;

        if (state_ == FakeState::Connected)
            ++disconnects_;

        state_ = FakeState::Stopped;
    }

    bool TryPop(Event& output) {
        return receiver_.TryPop(output);
    }

    FakeState State() const { return state_; }
    std::size_t QueueDepth() const { return receiver_.QueueDepth(); }
    const auto& Counters() const { return receiver_.Counters(); }
    std::uint64_t Connects() const { return connects_; }
    std::uint64_t Disconnects() const { return disconnects_; }

private:
    ServiceTelemetryReceiver<Capacity> receiver_;
    FakeState state_ = FakeState::Disconnected;
    std::uint64_t connects_ = 0;
    std::uint64_t disconnects_ = 0;
};

void TestRepeatedConnectDisconnectAndQueueRetention() {
    FakeTransport<80> transport;

    for (std::uint64_t i = 0; i < 64; ++i) {
        Check(transport.Connect(), "connect succeeds from disconnected state");
        auto record = MakeRecord(1);
        Check(transport.Deliver(record.data(), record.size()) == FakeDelivery::Delivered,
              "connected transport forwards payload to receiver");
        Check(transport.Disconnect(), "disconnect succeeds from connected state");
        Check(!transport.Disconnect(), "repeated disconnect is harmless");
    }

    Check(transport.State() == FakeState::Disconnected, "repeated lifecycle ends disconnected");
    Check(transport.Connects() == 64 && transport.Disconnects() == 64,
          "connect and disconnect totals match repeated cycles");
    Check(transport.Counters().transportMessages == 64 &&
          transport.Counters().queued == 64 &&
          transport.Counters().malformed == 0,
          "receiver counters remain consistent across reconnects");
    Check(transport.QueueDepth() == 64, "queued records remain bounded and retained across reconnects");

    Event output{};
    for (std::uint64_t i = 0; i < 64; ++i) {
        Check(transport.TryPop(output) && output.sequence == 1,
              "queued records from each connection remain available in FIFO order");
    }
    Check(!transport.TryPop(output) && transport.QueueDepth() == 0,
          "retained records drain completely");
}

void TestInterruptedAndOversizedPayloads() {
    FakeTransport<4> transport;
    Check(transport.Connect(), "transport connects before malformed completion tests");

    auto valid = MakeRecord(1);
    std::array<std::uint8_t, 49> oversized{};
    for (std::size_t i = 0; i < valid.size(); ++i)
        oversized[i] = valid[i];

    Check(transport.Deliver(valid.data(), valid.size() - 1) == FakeDelivery::Delivered,
          "truncated completion reaches parser for rejection");
    Check(transport.Deliver(oversized.data(), oversized.size()) == FakeDelivery::Delivered,
          "oversized completion reaches parser for rejection");
    Check(transport.Counters().malformed == 2 && transport.QueueDepth() == 0,
          "interrupted and oversized payloads are counted and not queued");

    Check(transport.Deliver(valid.data(), valid.size()) == FakeDelivery::Delivered,
          "valid payload after malformed completions is still processed");
    Check(transport.Counters().transportMessages == 3 &&
          transport.Counters().malformed == 2 &&
          transport.Counters().queued == 1,
          "malformed completions do not corrupt later receiver accounting");

    Event output{};
    Check(transport.TryPop(output) && output.sequence == 1,
          "malformed payloads do not advance sequence tracking");
}

void TestStopWhileIdleAndDisconnected() {
    FakeTransport<2> transport;
    Check(transport.State() == FakeState::Disconnected, "new fake transport starts disconnected");
    transport.Stop();
    transport.Stop();

    Check(transport.State() == FakeState::Stopped, "stop while idle reaches stopped state");
    Check(!transport.Connect(), "stopped transport cannot reconnect");
    auto record = MakeRecord(1);
    Check(transport.Deliver(record.data(), record.size()) == FakeDelivery::TransportUnavailable,
          "stopped transport rejects delivery without touching receiver");
    Check(transport.Counters().transportMessages == 0 && transport.QueueDepth() == 0,
          "idle stop leaves receiver counters and queue unchanged");
}

void TestStopWithQueuedEvents() {
    FakeTransport<2> transport;
    auto one = MakeRecord(1);
    auto two = MakeRecord(2);

    Check(transport.Connect(), "transport connects before queued-stop test");
    Check(transport.Deliver(one.data(), one.size()) == FakeDelivery::Delivered,
          "first event queued before stop");
    Check(transport.Deliver(two.data(), two.size()) == FakeDelivery::Delivered,
          "second event queued before stop");
    transport.Stop();

    Check(transport.State() == FakeState::Stopped && transport.QueueDepth() == 2,
          "stop prevents new transport work but preserves already queued events");
    Check(transport.Deliver(one.data(), one.size()) == FakeDelivery::TransportUnavailable,
          "delivery after stop is rejected");
    Check(transport.Counters().transportMessages == 2 && transport.Counters().queued == 2,
          "post-stop delivery does not change receiver counters");

    Event output{};
    Check(transport.TryPop(output) && output.sequence == 1,
          "first pre-stop event can be drained");
    Check(transport.TryPop(output) && output.sequence == 2,
          "second pre-stop event can be drained");
    Check(!transport.TryPop(output) && transport.QueueDepth() == 0,
          "queue drains after stop without losing accepted events");
}

void TestStopAfterDisconnect() {
    FakeTransport<2> transport;
    Check(transport.Connect(), "transport connects before disconnect-stop test");
    Check(transport.Disconnect(), "transport disconnects before stop");
    transport.Stop();

    Check(transport.State() == FakeState::Stopped && transport.Disconnects() == 1,
          "stop after disconnect does not double-count disconnect");
    Check(!transport.Connect(), "stopped disconnected transport remains terminal");
}
} // namespace

int main() {
    TestRepeatedConnectDisconnectAndQueueRetention();
    TestInterruptedAndOversizedPayloads();
    TestStopWhileIdleAndDisconnected();
    TestStopWithQueuedEvents();
    TestStopAfterDisconnect();

    std::cout << (failures == 0 ? "All service lifecycle simulation tests passed.\n"
                                : "Service lifecycle simulation tests failed: ")
              << failures << "\n";
    return failures == 0 ? 0 : 1;
}
