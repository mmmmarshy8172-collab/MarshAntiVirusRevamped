#pragma once

#include <cstddef>
#include <cstdint>

namespace marsh::telemetry {

constexpr std::size_t kEventSize = 48;
constexpr std::uint16_t kProtocolVersion = 1;
constexpr std::uint32_t kEventPreCreateObserved = 1;
constexpr std::uint32_t kFlagProcessIdValid = 1;

enum class ParseError {
    None,
    NullBuffer,
    WrongLength,
    BadMagic,
    UnsupportedVersion,
    BadHeaderSize,
    BadTotalSize,
    UnknownEventType,
    UnknownFlags,
    NonZeroReserved,
    InvalidProcessId,
    InvalidSequence
};

struct Event {
    std::uint64_t sequence = 0;
    std::uint32_t processId = 0;
    bool processIdValid = false;
    std::uint64_t timestamp100ns = 0;
};

// Parses exactly one v1 event. The input is untrusted bytes; no packed-struct
// casts or alignment assumptions are used. This function has no side effects.
inline std::uint16_t ReadU16LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>(p[0]) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8);
}

inline std::uint32_t ReadU32LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint32_t>(p[0]) |
        (static_cast<std::uint32_t>(p[1]) << 8) |
        (static_cast<std::uint32_t>(p[2]) << 16) |
        (static_cast<std::uint32_t>(p[3]) << 24);
}

inline std::uint64_t ReadU64LE(const std::uint8_t* p) noexcept {
    return static_cast<std::uint64_t>(ReadU32LE(p)) |
        (static_cast<std::uint64_t>(ReadU32LE(p + 4)) << 32);
}

inline ParseError ParseEvent(const std::uint8_t* data, std::size_t length, Event& output) noexcept {
    output = {};
    if (data == nullptr) return ParseError::NullBuffer;
    if (length != kEventSize) return ParseError::WrongLength;

    // ASCII "MFEV" stored little-endian as 0x5645464D.
    if (ReadU32LE(data + 0) != 0x5645464Du) return ParseError::BadMagic;
    if (ReadU16LE(data + 4) != kProtocolVersion) return ParseError::UnsupportedVersion;
    if (ReadU16LE(data + 6) != kEventSize) return ParseError::BadHeaderSize;
    if (ReadU32LE(data + 8) != kEventSize) return ParseError::BadTotalSize;
    if (ReadU32LE(data + 12) != kEventPreCreateObserved) return ParseError::UnknownEventType;

    const std::uint32_t flags = ReadU32LE(data + 16);
    if ((flags & ~kFlagProcessIdValid) != 0) return ParseError::UnknownFlags;
    if (ReadU32LE(data + 20) != 0 || ReadU32LE(data + 36) != 0)
        return ParseError::NonZeroReserved;

    const std::uint32_t pid = ReadU32LE(data + 32);
    const bool pidValid = (flags & kFlagProcessIdValid) != 0;
    if ((!pidValid && pid != 0) || (pidValid && pid == 0))
        return ParseError::InvalidProcessId;

    output.sequence = ReadU64LE(data + 24);
    if (output.sequence == 0) return ParseError::InvalidSequence;
    output.processId = pid;
    output.processIdValid = pidValid;
    output.timestamp100ns = ReadU64LE(data + 40);
    return ParseError::None;
}

} // namespace marsh::telemetry
