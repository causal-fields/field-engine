#include "field_engine/crypto_crc.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace field_engine {
namespace {

constexpr uint32_t kCrc32cPolyReversed = 0x82F63B78U;

constexpr std::array<uint32_t, 256U> make_crc32c_table() noexcept {
    std::array<uint32_t, 256U> table{};
    for (uint32_t i = 0U; i < 256U; ++i) {
        uint32_t crc = i;
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 1U) != 0U) {
                crc = (crc >> 1U) ^ kCrc32cPolyReversed;
            } else {
                crc >>= 1U;
            }
        }
        table[i] = crc;
    }
    return table;
}

inline constexpr std::array<uint32_t, 256U> kCrc32cTable = make_crc32c_table();

inline constexpr std::array<uint32_t, 64U> kSha256K = {
    0x428A2F98U, 0x71374491U, 0xB5C0FBCFU, 0xE9B5DBA5U,
    0x3956C25BU, 0x59F111F1U, 0x923F82A4U, 0xAB1C5ED5U,
    0xD807AA98U, 0x12835B01U, 0x243185BEU, 0x550C7DC3U,
    0x72BE5D74U, 0x80DEB1FEU, 0x9BDC06A7U, 0xC19BF174U,
    0xE49B69C1U, 0xEFBE4786U, 0x0FC19DC6U, 0x240CA1CCU,
    0x2DE92C6FU, 0x4A7484AAU, 0x5CB0A9DCU, 0x76F988DAU,
    0x983E5152U, 0xA831C66DU, 0xB00327C8U, 0xBF597FC7U,
    0xC6E00BF3U, 0xD5A79147U, 0x06CA6351U, 0x14292967U,
    0x27B70A85U, 0x2E1B2138U, 0x4D2C6DFCU, 0x53380D13U,
    0x650A7354U, 0x766A0ABBU, 0x81C2C92EU, 0x92722C85U,
    0xA2BFE8A1U, 0xA81A664BU, 0xC24B8B70U, 0xC76C51A3U,
    0xD192E819U, 0xD6990624U, 0xF40E3585U, 0x106AA070U,
    0x19A4C116U, 0x1E376C08U, 0x2748774CU, 0x34B0BCB5U,
    0x391C0CB3U, 0x4ED8AA4AU, 0x5B9CCA4FU, 0x682E6FF3U,
    0x748F82EEU, 0x78A5636FU, 0x84C87814U, 0x8CC70208U,
    0x90BEFFFAU, 0xA4506CEBU, 0xBEF9A3F7U, 0xC67178F2U,
};

constexpr uint32_t rotr32(uint32_t value, unsigned shift) noexcept {
    return (value >> shift) | (value << (32U - shift));
}

uint32_t read_be32(const uint8_t* ptr) noexcept {
    return (static_cast<uint32_t>(ptr[0]) << 24U) |
           (static_cast<uint32_t>(ptr[1]) << 16U) |
           (static_cast<uint32_t>(ptr[2]) << 8U) |
           static_cast<uint32_t>(ptr[3]);
}

void write_be32(uint8_t* ptr, uint32_t value) noexcept {
    ptr[0] = static_cast<uint8_t>((value >> 24U) & 0xFFU);
    ptr[1] = static_cast<uint8_t>((value >> 16U) & 0xFFU);
    ptr[2] = static_cast<uint8_t>((value >> 8U) & 0xFFU);
    ptr[3] = static_cast<uint8_t>(value & 0xFFU);
}

void write_be64(uint8_t* ptr, uint64_t value) noexcept {
    for (std::size_t i = 0U; i < 8U; ++i) {
        const unsigned shift = static_cast<unsigned>((7U - i) * 8U);
        ptr[i] = static_cast<uint8_t>((value >> shift) & 0xFFU);
    }
}

class Sha256Context {
public:
    void update(std::span<const uint8_t> data) noexcept {
        if (data.empty()) {
            return;
        }
        total_bytes_ += static_cast<uint64_t>(data.size());
        std::size_t offset = 0U;

        if (buffer_len_ > 0U) {
            const std::size_t take = std::min(64U - buffer_len_, data.size());
            std::memcpy(buffer_.data() + buffer_len_, data.data(), take);
            buffer_len_ += take;
            offset += take;
            if (buffer_len_ == 64U) {
                compress_block(buffer_.data());
                buffer_len_ = 0U;
            }
        }

        while (data.size() - offset >= 64U) {
            compress_block(data.data() + offset);
            offset += 64U;
        }

        const std::size_t remaining = data.size() - offset;
        if (remaining > 0U) {
            std::memcpy(buffer_.data(), data.data() + offset, remaining);
            buffer_len_ = remaining;
        }
    }

    Sha256Digest finalize() noexcept {
        const uint64_t total_bits = total_bytes_ * 8ULL;

        buffer_[buffer_len_++] = 0x80U;
        if (buffer_len_ > 56U) {
            std::memset(buffer_.data() + buffer_len_, 0, 64U - buffer_len_);
            compress_block(buffer_.data());
            buffer_len_ = 0U;
        }
        std::memset(buffer_.data() + buffer_len_, 0, 56U - buffer_len_);
        write_be64(buffer_.data() + 56U, total_bits);
        compress_block(buffer_.data());

        Sha256Digest digest{};
        for (std::size_t i = 0U; i < 8U; ++i) {
            write_be32(digest.data() + i * 4U, state_[i]);
        }
        return digest;
    }

private:
    void compress_block(const uint8_t* block) noexcept {
        std::array<uint32_t, 64U> w{};
        for (std::size_t i = 0U; i < 16U; ++i) {
            w[i] = read_be32(block + i * 4U);
        }
        for (std::size_t i = 16U; i < 64U; ++i) {
            const uint32_t s0 = rotr32(w[i - 15U], 7U) ^ rotr32(w[i - 15U], 18U) ^ (w[i - 15U] >> 3U);
            const uint32_t s1 = rotr32(w[i - 2U], 17U) ^ rotr32(w[i - 2U], 19U) ^ (w[i - 2U] >> 10U);
            w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
        }

        uint32_t a = state_[0];
        uint32_t b = state_[1];
        uint32_t c = state_[2];
        uint32_t d = state_[3];
        uint32_t e = state_[4];
        uint32_t f = state_[5];
        uint32_t g = state_[6];
        uint32_t h = state_[7];

        for (std::size_t i = 0U; i < 64U; ++i) {
            const uint32_t sum1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = h + sum1 + ch + kSha256K[i] + w[i];
            const uint32_t sum0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = sum0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state_[0] += a;
        state_[1] += b;
        state_[2] += c;
        state_[3] += d;
        state_[4] += e;
        state_[5] += f;
        state_[6] += g;
        state_[7] += h;
    }

    std::array<uint32_t, 8U> state_{
        0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
        0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U,
    };
    std::array<uint8_t, 64U> buffer_{};
    std::size_t buffer_len_{0U};
    uint64_t total_bytes_{0ULL};
};

}  // namespace

uint32_t crc32c_update(uint32_t initial_crc, std::span<const uint8_t> data) noexcept {
    uint32_t crc = ~initial_crc;
    for (uint8_t byte : data) {
        crc = kCrc32cTable[(crc ^ byte) & 0xFFU] ^ (crc >> 8U);
    }
    return ~crc;
}

uint32_t crc32c(std::span<const uint8_t> data) noexcept {
    return crc32c_update(0U, data);
}

Sha256Digest sha256(std::span<const uint8_t> data) noexcept {
    Sha256Context ctx;
    ctx.update(data);
    return ctx.finalize();
}

HmacSha256Tag hmac_sha256(std::span<const uint8_t> key,
                          std::span<const uint8_t> message) noexcept {
    std::array<uint8_t, 64U> key_block{};
    if (key.size() > key_block.size()) {
        const Sha256Digest hashed_key = sha256(key);
        std::memcpy(key_block.data(), hashed_key.data(), hashed_key.size());
    } else if (!key.empty()) {
        std::memcpy(key_block.data(), key.data(), key.size());
    }

    std::array<uint8_t, 64U> ipad{};
    std::array<uint8_t, 64U> opad{};
    for (std::size_t i = 0U; i < 64U; ++i) {
        ipad[i] = static_cast<uint8_t>(key_block[i] ^ 0x36U);
        opad[i] = static_cast<uint8_t>(key_block[i] ^ 0x5CU);
    }

    Sha256Context inner_ctx;
    inner_ctx.update(ipad);
    inner_ctx.update(message);
    const Sha256Digest inner_digest = inner_ctx.finalize();

    Sha256Context outer_ctx;
    outer_ctx.update(opad);
    outer_ctx.update(inner_digest);
    return outer_ctx.finalize();
}

bool constant_time_equal(std::span<const uint8_t> lhs,
                         std::span<const uint8_t> rhs) noexcept {
    if (lhs.size() != rhs.size()) {
        return false;
    }
    volatile uint8_t diff = 0U;
    for (std::size_t i = 0U; i < lhs.size(); ++i) {
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(lhs[i] ^ rhs[i]));
    }
    return diff == 0U;
}

}  // namespace field_engine
