#include "telemetry_parser.h"

#include <array>
#include <cstdint>
#include <iostream>
#include <string>

using marsh::telemetry::Event;
using marsh::telemetry::ParseError;
using marsh::telemetry::ParseEvent;

namespace {
void Put16(std::array<std::uint8_t, 48>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::uint8_t>(v);
    b[o + 1] = static_cast<std::uint8_t>(v >> 8);
}
void Put32(std::array<std::uint8_t, 48>& b, std::size_t o, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (8 * i));
}
void Put64(std::array<std::uint8_t, 48>& b, std::size_t o, std::uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (8 * i));
}
std::array<std::uint8_t, 48> ValidEvent() {
    std::array<std::uint8_t, 48> b{};
    Put32(b, 0, 0x5645464Du);
    Put16(b, 4, 1);
    Put16(b, 6, 48);
    Put32(b, 8, 48);
    Put32(b, 12, 1);
    Put32(b, 16, 1);
    Put64(b, 24, 7);
    Put32(b, 32, 4242);
    Put64(b, 40, 123456789);
    return b;
}
int failures = 0;
void Check(bool condition, const char* name) {
    if (!condition) { std::cerr << "FAIL: " << name << "\n"; ++failures; }
    else std::cout << "PASS: " << name << "\n";
}
void Reject(std::array<std::uint8_t, 48> b, ParseError expected, const char* name) {
    Event event{};
    Check(ParseEvent(b.data(), b.size(), event) == expected, name);
}
}

int main() {
    auto good = ValidEvent();
    Event event{};
    Check(ParseEvent(good.data(), good.size(), event) == ParseError::None, "valid event accepted");
    Check(event.sequence == 7 && event.processId == 4242 && event.processIdValid &&
          event.timestamp100ns == 123456789, "valid fields decoded");

    Check(ParseEvent(nullptr, 48, event) == ParseError::NullBuffer, "null input rejected");
    bool allTruncationsRejected = true;
    for (std::size_t n = 0; n < good.size(); ++n)
        if (ParseEvent(good.data(), n, event) != ParseError::WrongLength) allTruncationsRejected = false;
    Check(allTruncationsRejected, "every truncation length 0 through 47 rejected");
    Check(ParseEvent(good.data(), 49, event) == ParseError::WrongLength, "oversized input rejected");

    auto b = good; b[0] ^= 0x01; Reject(b, ParseError::BadMagic, "bad magic rejected");
    b = good; Put16(b, 4, 2); Reject(b, ParseError::UnsupportedVersion, "unknown version rejected");
    b = good; Put16(b, 6, 47); Reject(b, ParseError::BadHeaderSize, "bad header size rejected");
    b = good; Put32(b, 8, 47); Reject(b, ParseError::BadTotalSize, "bad total size rejected");
    b = good; Put32(b, 12, 99); Reject(b, ParseError::UnknownEventType, "unknown event type rejected");
    b = good; Put32(b, 16, 2); Reject(b, ParseError::UnknownFlags, "unknown flags rejected");
    b = good; Put32(b, 20, 1); Reject(b, ParseError::NonZeroReserved, "reserved field zero enforced");
    b = good; Put32(b, 36, 1); Reject(b, ParseError::NonZeroReserved, "second reserved field zero enforced");
    b = good; Put32(b, 16, 0); Reject(b, ParseError::InvalidProcessId, "PID must be zero when validity flag is clear");
    b = good; Put32(b, 32, 0); Reject(b, ParseError::InvalidProcessId, "valid PID must be nonzero");
    b = good; Put64(b, 24, 0); Reject(b, ParseError::InvalidSequence, "zero sequence rejected");

    // PID omission is a valid event when both flag and PID are zero.
    b = good; Put32(b, 16, 0); Put32(b, 32, 0);
    Check(ParseEvent(b.data(), b.size(), event) == ParseError::None &&
          !event.processIdValid && event.processId == 0, "event without PID accepted");

    std::cout << (failures == 0 ? "All parser tests passed.\n" : "Parser tests failed: ")
              << failures << "\n";
    return failures == 0 ? 0 : 1;
}
