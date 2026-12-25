#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace field_engine {

inline constexpr std::size_t kSha256DigestBytes = 32U;
inline constexpr std::size_t kHmacSha256Bytes = 32U;

using Sha256Digest = std::array<uint8_t, kSha256DigestBytes>;
using HmacSha256Tag = std::array<uint8_t, kHmacSha256Bytes>;

// Self-contained C++20 CRC32C (Castagnoli polynomial 0x82F63B78).
// Zero external library dependencies (no OpenSSL/Boost).
[[nodiscard]] uint32_t crc32c_update(uint32_t initial_crc, std::span<const uint8_t> data) noexcept;
[[nodiscard]] uint32_t crc32c(std::span<const uint8_t> data) noexcept;

// Self-contained C++20 SHA-256 and HMAC-SHA256 primitives for UDP frame authentication.
[[nodiscard]] Sha256Digest sha256(std::span<const uint8_t> data) noexcept;
[[nodiscard]] HmacSha256Tag hmac_sha256(std::span<const uint8_t> key,
                                        std::span<const uint8_t> message) noexcept;

// Constant-time tag comparison to avoid timing leaks on authentication checks.
[[nodiscard]] bool constant_time_equal(std::span<const uint8_t> lhs,
                                       std::span<const uint8_t> rhs) noexcept;

}  // namespace field_engine
