#include "telemetry_service_receiver.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iostream>

using marsh::telemetry::Event;
using marsh::telemetry::ParseError;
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

void TestValidSequenceAndQueueing() {
    ServiceTelemetryReceiver<8> receiver;
    auto one = MakeRecord(1);
    auto two = MakeRecord(2);
    auto four = MakeRecord(4);
    auto duplicate = MakeRecord(4);
    auto regression = MakeRecord(3);

    const auto first = receiver.Receive(one.data(), one.size());
    const auto second = receiver.Receive(two.data(), two.size());
    const auto gap = receiver.Receive(four.data(), four.size());
    const auto repeated = receiver.Receive(duplicate.data(), duplicate.size());
    const auto backwards = receiver.Receive(regression.data(), regression.size());

    Check(first.disposition == ReceiveDisposition::Queued &&
          first.sequenceStatus == SequenceStatus::First, "first valid event is queued");
    Check(second.disposition == ReceiveDisposition::Queued &&
          second.sequenceStatus == SequenceStatus::InOrder, "in-order event is queued");
    Check(gap.disposition == ReceiveDisposition::Queued &&
          gap.sequenceStatus == SequenceStatus::Gap, "forward gap is counted and current event queued");
    Check(repeated.disposition == ReceiveDisposition::Duplicate, "duplicate event is rejected");
    Check(backwards.disposition == ReceiveDisposition::Regression, "regressing event is rejected");

    const auto& counts = receiver.Counters();
    Check(counts.transportMessages == 5 && counts.queued == 3,
          "transport and queued counters match accepted records");
    Check(counts.sequenceGaps == 1 && counts.duplicates == 1 && counts.regressions == 1,
          "sequence anomaly counters are accurate");
    Check(counts.malformed == 0 && counts.queueDrops == 0,
          "valid sequence test has no malformed records or queue drops");

    Event output{};
    Check(receiver.TryPop(output) && output.sequence == 1, "receiver queue preserves first event");
    Check(receiver.TryPop(output) && output.sequence == 2, "receiver queue preserves second event");
    Check(receiver.TryPop(output) && output.sequence == 4, "receiver queue preserves gapped event");
    Check(!receiver.TryPop(output), "receiver queue drains completely");
}

void TestMalformedPayloads() {
    ServiceTelemetryReceiver<4> receiver;
    auto valid = MakeRecord(1);
    auto badMagic = MakeRecord(2);
    badMagic[0] ^= 0xFF;
    auto badReserved = MakeRecord(3);
    badReserved[20] = 1;

    const auto nullResult = receiver.Receive(nullptr, valid.size());
    const auto shortResult = receiver.Receive(valid.data(), valid.size() - 1);
    const auto magicResult = receiver.Receive(badMagic.data(), badMagic.size());
    const auto reservedResult = receiver.Receive(badReserved.data(), badReserved.size());

    Check(nullResult.disposition == ReceiveDisposition::Malformed &&
          nullResult.parseError == ParseError::NullBuffer, "null transport payload rejected");
    Check(shortResult.disposition == ReceiveDisposition::Malformed &&
          shortResult.parseError == ParseError::WrongLength, "truncated payload rejected");
    Check(magicResult.disposition == ReceiveDisposition::Malformed &&
          magicResult.parseError == ParseError::BadMagic, "invalid magic rejected");
    Check(reservedResult.disposition == ReceiveDisposition::Malformed &&
          reservedResult.parseError == ParseError::NonZeroReserved, "nonzero reserved field rejected");
    Check(receiver.Counters().transportMessages == 4 &&
          receiver.Counters().malformed == 4 && receiver.QueueDepth() == 0,
          "malformed records are counted and never queued");
}

void TestQueueSaturationAndReconnect() {
    ServiceTelemetryReceiver<1> receiver;
    auto one = MakeRecord(1);
    auto two = MakeRecord(2);
    auto three = MakeRecord(3);

    const auto first = receiver.Receive(one.data(), one.size());
    const auto full = receiver.Receive(two.data(), two.size());
    Check(first.disposition == ReceiveDisposition::Queued, "first event enters one-slot queue");
    Check(full.disposition == ReceiveDisposition::QueueFull, "full service queue drops new event");

    Event output{};
    Check(receiver.TryPop(output) && output.sequence == 1, "queued event remains intact after overflow");
    const auto third = receiver.Receive(three.data(), three.size());
    Check(third.disposition == ReceiveDisposition::Queued &&
          third.sequenceStatus == SequenceStatus::InOrder,
          "sequence advances even when a parsed event is dropped by full queue");

    Check(receiver.TryPop(output) && output.sequence == 3,
          "next event is queued after consumer frees capacity");

    receiver.ResetConnection();
    const auto restarted = receiver.Receive(one.data(), one.size());
    Check(restarted.disposition == ReceiveDisposition::Queued &&
          restarted.sequenceStatus == SequenceStatus::First,
          "new connection resets sequence tracking");
    Check(receiver.Counters().queueDrops == 1 && receiver.Counters().queued == 3,
          "queue drop and queued totals remain observable across reconnect");
}

}

int main() {
    TestValidSequenceAndQueueing();
    TestMalformedPayloads();
    TestQueueSaturationAndReconnect();
    std::cout << (failures == 0 ? "All service receiver tests passed.\n" : "Service receiver tests failed: ")
              << failures << "\n";
    return failures == 0 ? 0 : 1;
}
