#include <algorithm>
#include <array>
#include <atomic>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "field_engine/crypto_crc.hpp"
#include "field_engine/field_slab.hpp"
#include "field_engine/permit_field.hpp"
#include "field_engine/sink_interface.hpp"
#include "field_engine/state_field.hpp"
#include "field_engine/storage_backend.hpp"
#include "field_engine/sync_protocol.hpp"
#include "field_engine/types.hpp"

namespace {

using namespace field_engine;

int g_tests_passed = 0;
int g_tests_failed = 0;

struct TestFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

#define FE_CHECK(cond)                                                                             \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::ostringstream fe_oss__;                                                           \
            fe_oss__ << __FILE__ << ":" << __LINE__ << " check failed: " << #cond;                 \
            throw TestFailure(fe_oss__.str());                                                     \
        }                                                                                          \
    } while (false)

#define FE_CHECK_EQ(lhs, rhs)                                                                      \
    do {                                                                                           \
        const auto fe_lhs__ = (lhs);                                                               \
        const auto fe_rhs__ = (rhs);                                                               \
        if (!(fe_lhs__ == fe_rhs__)) {                                                             \
            std::ostringstream fe_oss__;                                                           \
            fe_oss__ << __FILE__ << ":" << __LINE__ << " equality failed: " << #lhs << " != "      \
                     << #rhs;                                                                      \
            throw TestFailure(fe_oss__.str());                                                     \
        }                                                                                          \
    } while (false)

void run_test(const char* name, const std::function<void()>& fn) {
    try {
        fn();
        ++g_tests_passed;
        std::cout << "[PASS] " << name << "\n";
    } catch (const std::exception& ex) {
        ++g_tests_failed;
        std::cerr << "[FAIL] " << name << " -> " << ex.what() << "\n";
    } catch (...) {
        ++g_tests_failed;
        std::cerr << "[FAIL] " << name << " -> unknown exception\n";
    }
}

std::string to_hex(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2U);
    for (uint8_t b : bytes) {
        out.push_back(kHex[(b >> 4U) & 0x0FU]);
        out.push_back(kHex[b & 0x0FU]);
    }
    return out;
}

std::span<const uint8_t> as_bytes(const std::string& s) {
    return {reinterpret_cast<const uint8_t*>(s.data()), s.size()};
}

class ScopedTempDir {
public:
    explicit ScopedTempDir(const std::string& prefix) {
        static std::atomic<uint64_t> counter{1U};
        const auto base = std::filesystem::temp_directory_path();
        const std::string name = prefix + "_" + std::to_string(static_cast<uint64_t>(::getpid())) +
                                 "_" + std::to_string(counter.fetch_add(1U));
        path_ = base / name;
        std::filesystem::remove_all(path_);
        std::filesystem::create_directories(path_);
    }

    ~ScopedTempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }

    ScopedTempDir(const ScopedTempDir&) = delete;
    ScopedTempDir& operator=(const ScopedTempDir&) = delete;

    [[nodiscard]] std::string str() const {
        return path_.string();
    }

    [[nodiscard]] const std::filesystem::path& path() const {
        return path_;
    }

private:
    std::filesystem::path path_{};
};

FieldSlab make_base_slab(NodeId origin = 1U,
                         HorizonLane lane = HorizonLane::Near,
                         SlabSeq seq = 1U,
                         UtcMs created_ms = 1000LL) {
    FieldSlab slab{};
    slab.header.magic = kFieldSlabMagic;
    slab.header.version = kFieldSlabFormatVersion;
    slab.header.origin_node_id = origin;
    slab.header.lane_id = static_cast<uint8_t>(lane);
    slab.header.slab_seq = seq;
    slab.header.created_utc_ms = created_ms;
    return slab;
}

std::vector<uint8_t> encode_checked(const FieldSlab& slab) {
    auto res = encode_slab(slab);
    FE_CHECK(res.ok());
    return std::move(res.value);
}

std::array<uint8_t, 32U> test_hmac_key() {
    std::array<uint8_t, 32U> key{};
    for (std::size_t i = 0U; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(0x30U + i);
    }
    return key;
}

// ============================================================================
// Group 1: crypto_crc & field_slab
// ============================================================================

void test_crypto_vectors() {
    // CRC32C RFC 3720 / iSCSI check value: "123456789" -> 0xE3069283
    const std::string digits = "123456789";
    FE_CHECK_EQ(crc32c({}), 0U);
    FE_CHECK_EQ(crc32c(as_bytes(digits)), 0xE3069283U);

    // Incremental crc32c_update must match single-shot crc32c
    uint32_t inc = 0U;
    inc = crc32c_update(inc, as_bytes("1234"));
    inc = crc32c_update(inc, as_bytes("56789"));
    FE_CHECK_EQ(inc, 0xE3069283U);

    // SHA-256 NIST FIPS 180-4 vectors
    FE_CHECK_EQ(to_hex(sha256({})),
                std::string("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    FE_CHECK_EQ(to_hex(sha256(as_bytes("abc"))),
                std::string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    FE_CHECK_EQ(to_hex(sha256(as_bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
                std::string("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    // RFC 4231 HMAC-SHA256 Test Case 1
    std::vector<uint8_t> key1(20U, 0x0BU);
    const std::string data1 = "Hi There";
    FE_CHECK_EQ(to_hex(hmac_sha256(key1, as_bytes(data1))),
                std::string("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"));

    // RFC 4231 HMAC-SHA256 Test Case 2
    const std::string key2 = "Jefe";
    const std::string data2 = "what do ya want for nothing?";
    FE_CHECK_EQ(to_hex(hmac_sha256(as_bytes(key2), as_bytes(data2))),
                std::string("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));

    // RFC 4231 HMAC-SHA256 Test Case 6 (key > 64 bytes -> hashed down to 32 bytes)
    std::vector<uint8_t> key6(131U, 0xAAU);
    const std::string data6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    FE_CHECK_EQ(to_hex(hmac_sha256(key6, as_bytes(data6))),
                std::string("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));

    // Constant-time comparison
    const std::array<uint8_t, 4U> a{1U, 2U, 3U, 4U};
    const std::array<uint8_t, 4U> b{1U, 2U, 3U, 4U};
    const std::array<uint8_t, 4U> c{1U, 2U, 3U, 5U};
    const std::array<uint8_t, 3U> d{1U, 2U, 3U};
    FE_CHECK(constant_time_equal(a, b));
    FE_CHECK(!constant_time_equal(a, c));
    FE_CHECK(!constant_time_equal(a, d));
    FE_CHECK(constant_time_equal({}, {}));
}

void test_field_slab_roundtrip_and_corruption() {
    FieldSlab slab = make_base_slab(7U, HorizonLane::Far, 42U, 1700000000000LL);

    TaskRecord t{};
    t.entity_id = 101U;
    t.seq = 1U;
    t.task_id = 9001U;
    t.coalescing_key = 55U;
    t.due_bucket = 100U;
    t.channel = ChannelKind::Delayed;
    t.coalesce_version = 3U;
    t.payload = {0xDE, 0xAD, 0xBE, 0xEF};
    slab.records.emplace_back(t);

    RevokeTombstoneRecord r{};
    r.entity_id = 102U;
    r.target_seq = 2U;
    r.target_task_id = 9002U;
    r.target_due_bucket = 105U;
    r.revoked_at_utc_ms = 1700000001234LL;
    r.reason = RevokeReason::ExplicitCancel;
    slab.records.emplace_back(r);

    EntityCursorRecord cur{};
    cur.entity_id = 101U;
    cur.settled_seq = 0U;
    cur.closed = true;
    cur.closed_at_utc_ms = 1700000002000LL;
    cur.retire_after_utc_ms = 1700003602000LL;
    slab.records.emplace_back(cur);

    OwnershipLeaseRecord lease{};
    lease.bucket_id = 100U;
    lease.owner_node_id = 7U;
    lease.epoch_gen = make_epoch_gen(4U, 7U);
    lease.known_seq_vector = {{101U, 1U}, {102U, 2U}};
    slab.records.emplace_back(lease);

    PermitFluxRecord flux{};
    flux.from_node_id = 1U;
    flux.to_node_id = 7U;
    flux.slot_id = 3U;
    flux.slot_gen = make_slot_gen(2U, 7U);
    flux.slot_handoff_seq = 5U;
    flux.local_permit_turn = 11U;
    slab.records.emplace_back(flux);

    CoalesceWatermarkRecord cw{};
    cw.entity_id = 101U;
    cw.coalescing_key = 55U;
    cw.max_coalesce_version = 3U;
    cw.max_seq = 1U;
    cw.max_task_id = 9001U;
    slab.records.emplace_back(cw);

    auto enc = encode_slab(slab);
    FE_CHECK(enc.ok());
    FE_CHECK(enc.value.size() > sizeof(FieldSlabHeader));
    FE_CHECK_EQ(enc.value[0], static_cast<uint8_t>('F'));
    FE_CHECK_EQ(enc.value[1], static_cast<uint8_t>('S'));
    FE_CHECK_EQ(enc.value[2], static_cast<uint8_t>('L'));
    FE_CHECK_EQ(enc.value[3], static_cast<uint8_t>('B'));

    auto dec = decode_slab(enc.value);
    FE_CHECK(dec.ok());
    FE_CHECK_EQ(dec.value.header.origin_node_id, 7U);
    FE_CHECK_EQ(dec.value.header.lane_id, static_cast<uint8_t>(HorizonLane::Far));
    FE_CHECK_EQ(dec.value.header.slab_seq, 42U);
    FE_CHECK_EQ(dec.value.header.min_due_bucket, 100U);
    FE_CHECK_EQ(dec.value.header.max_due_bucket, 105U);
    FE_CHECK_EQ(dec.value.records.size(), 6U);

    // Re-encoding decoded slab must be byte-identical
    auto reenc = encode_slab(dec.value);
    FE_CHECK(reenc.ok());
    FE_CHECK(reenc.value == enc.value);

    // Header corruption detection
    auto bad_hdr = enc.value;
    bad_hdr[16] ^= 0x01U;
    auto bad_hdr_res = decode_slab(bad_hdr);
    FE_CHECK(!bad_hdr_res.ok());
    FE_CHECK_EQ(bad_hdr_res.status.code, StatusCode::ChecksumMismatch);

    // Payload corruption detection
    auto bad_pay = enc.value;
    bad_pay.back() ^= 0x80U;
    auto bad_pay_res = decode_slab(bad_pay);
    FE_CHECK(!bad_pay_res.ok());
    FE_CHECK_EQ(bad_pay_res.status.code, StatusCode::ChecksumMismatch);

    // Truncated frame rejection
    auto trunc = decode_slab(std::span<const uint8_t>(enc.value.data(), 32U));
    FE_CHECK(!trunc.ok());
    FE_CHECK_EQ(trunc.status.code, StatusCode::CorruptedFrame);

    // Invalid magic rejection
    auto bad_magic = enc.value;
    bad_magic[0] = 'X';
    FE_CHECK_EQ(decode_slab(bad_magic).status.code, StatusCode::CorruptedFrame);

    // Invalid origin_node_id (0 and > 0xFFFF) rejected on encode
    FieldSlab bad_origin = make_base_slab(kInvalidNodeId);
    FE_CHECK_EQ(encode_slab(bad_origin).status.code, StatusCode::InvalidArgument);
    bad_origin.header.origin_node_id = kMaxBallotNodeId + 1U;
    FE_CHECK_EQ(encode_slab(bad_origin).status.code, StatusCode::InvalidArgument);

    // Invalid ballot owner mismatch rejected
    FieldSlab bad_lease_slab = make_base_slab(1U);
    OwnershipLeaseRecord bad_lease{};
    bad_lease.bucket_id = 10U;
    bad_lease.owner_node_id = 2U;
    bad_lease.epoch_gen = make_epoch_gen(1U, 3U);  // mismatched ballot owner
    bad_lease_slab.records.emplace_back(bad_lease);
    FE_CHECK_EQ(encode_slab(bad_lease_slab).status.code, StatusCode::InvalidArgument);
}

void test_join_slabs_semilattice_properties_and_p0a() {
    // Explicit P0-A counterexample:
    //   A = Task(entity=1, seq=1, ckey=99, cv=1, task_id=10)
    //   B = Task(entity=1, seq=2, ckey=99, cv=2, task_id=20)
    //   C = Revoke(entity=1, target_seq=2, ExplicitCancel)
    // Verify (A U B) U C == A U (B U C) and Task(cv=1) is superseded in BOTH parenthesizations.
    FieldSlab a = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
    a.records.emplace_back(TaskRecord{1U, 1U, 10U, 99U, 50U, ChannelKind::Delayed, 1U, {1U}});

    FieldSlab b = make_base_slab(2U, HorizonLane::Near, 2U, 2000LL);
    b.records.emplace_back(TaskRecord{1U, 2U, 20U, 99U, 50U, ChannelKind::Delayed, 2U, {2U}});

    FieldSlab c = make_base_slab(3U, HorizonLane::Near, 3U, 3000LL);
    c.records.emplace_back(
        RevokeTombstoneRecord{1U, 2U, 20U, 50U, 3000LL, RevokeReason::ExplicitCancel});

    auto ab = join_slabs(a, b);
    FE_CHECK(ab.ok());
    auto ab_c = join_slabs(ab.value, c);
    FE_CHECK(ab_c.ok());

    auto bc = join_slabs(b, c);
    FE_CHECK(bc.ok());
    auto a_bc = join_slabs(a, bc.value);
    FE_CHECK(a_bc.ok());

    const auto enc_left = encode_checked(ab_c.value);
    const auto enc_right = encode_checked(a_bc.value);
    FE_CHECK(enc_left == enc_right);

    // Also verify zero surviving tasks, two revokes (seq=1 SupersededByCoalesce with ts=0,
    // seq=2 ExplicitCancel with ts=3000), and preserved CoalesceWatermark(cv=2, seq=2, tid=20).
    int task_cnt = 0;
    int rev_cnt = 0;
    int cw_cnt = 0;
    for (const auto& rec : ab_c.value.records) {
        if (std::holds_alternative<TaskRecord>(rec)) {
            ++task_cnt;
        } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
            ++rev_cnt;
            if (r->target_seq == 1U) {
                FE_CHECK_EQ(r->reason, RevokeReason::SupersededByCoalesce);
                FE_CHECK_EQ(r->revoked_at_utc_ms, 0LL);
            } else if (r->target_seq == 2U) {
                FE_CHECK_EQ(r->reason, RevokeReason::ExplicitCancel);
                FE_CHECK_EQ(r->revoked_at_utc_ms, 3000LL);
            }
        } else if (const auto* cw = std::get_if<CoalesceWatermarkRecord>(&rec)) {
            ++cw_cnt;
            FE_CHECK_EQ(cw->max_coalesce_version, 2U);
            FE_CHECK_EQ(cw->max_seq, 2U);
            FE_CHECK_EQ(cw->max_task_id, 20U);
        }
    }
    FE_CHECK_EQ(task_cnt, 0);
    FE_CHECK_EQ(rev_cnt, 2);
    FE_CHECK_EQ(cw_cnt, 1);

    // Subtle 3-way associativity check: ExplicitCancel with target_task_id=0 combined with
    // Task(cv=1, tid=10) and CoalesceWatermark(cv=2).
    FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
    s1.records.emplace_back(TaskRecord{5U, 1U, 10U, 7U, 10U, ChannelKind::Immediate, 1U, {}});

    FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 2U, 200LL);
    s2.records.emplace_back(
        RevokeTombstoneRecord{5U, 1U, 0U, 10U, 500LL, RevokeReason::ExplicitCancel});

    FieldSlab s3 = make_base_slab(3U, HorizonLane::Near, 3U, 300LL);
    s3.records.emplace_back(CoalesceWatermarkRecord{5U, 7U, 2U, 2U, 20U});

    auto r12_3 = join_slabs(join_slabs(s1, s2).value, s3);
    auto r1_23 = join_slabs(s1, join_slabs(s2, s3).value);
    auto r32_1 = join_slabs(join_slabs(s3, s2).value, s1);
    FE_CHECK(r12_3.ok() && r1_23.ok() && r32_1.ok());
    FE_CHECK(encode_checked(r12_3.value) == encode_checked(r1_23.value));
    FE_CHECK(encode_checked(r12_3.value) == encode_checked(r32_1.value));

    // OwnershipLeaseRecord unconditional known_seq_vector component-wise max across generations
    FieldSlab l_old = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
    l_old.records.emplace_back(OwnershipLeaseRecord{
        88U, 1U, make_epoch_gen(1U, 1U), {{10U, 50U}, {20U, 5U}}});
    FieldSlab l_new = make_base_slab(2U, HorizonLane::Near, 2U, 200LL);
    l_new.records.emplace_back(OwnershipLeaseRecord{
        88U, 2U, make_epoch_gen(2U, 2U), {{10U, 12U}, {30U, 9U}}});

    auto lm1 = join_slabs(l_old, l_new);
    auto lm2 = join_slabs(l_new, l_old);
    FE_CHECK(lm1.ok() && lm2.ok());
    FE_CHECK(encode_checked(lm1.value) == encode_checked(lm2.value));
    FE_CHECK_EQ(lm1.value.records.size(), 1U);
    const auto& merged_lease = std::get<OwnershipLeaseRecord>(lm1.value.records[0]);
    FE_CHECK_EQ(merged_lease.owner_node_id, 2U);
    FE_CHECK_EQ(merged_lease.epoch_gen, make_epoch_gen(2U, 2U));
    FE_CHECK_EQ(merged_lease.known_seq_vector.size(), 3U);
    FE_CHECK_EQ(merged_lease.known_seq_vector[0].entity_id, 10U);
    FE_CHECK_EQ(merged_lease.known_seq_vector[0].known_seq, 50U);  // retained from lower epoch!
    FE_CHECK_EQ(merged_lease.known_seq_vector[1].entity_id, 20U);
    FE_CHECK_EQ(merged_lease.known_seq_vector[1].known_seq, 5U);
    FE_CHECK_EQ(merged_lease.known_seq_vector[2].entity_id, 30U);
    FE_CHECK_EQ(merged_lease.known_seq_vector[2].known_seq, 9U);

    // Randomized property test for commutativity, idempotence, and associativity
    std::mt19937_64 rng(0xC0FFEE42ULL);
    auto gen_random_slab = [&](NodeId origin, SlabSeq sseq) -> FieldSlab {
        FieldSlab s = make_base_slab(origin, HorizonLane::Near, sseq, static_cast<UtcMs>(sseq * 100));
        const int nrec = static_cast<int>(rng() % 8U) + 1;
        for (int i = 0; i < nrec; ++i) {
            const uint64_t kind = rng() % 6U;
            const EntityId eid = (rng() % 3U) + 1U;
            const SeqNo seq = (rng() % 4U) + 1U;
            if (kind == 0U) {
                // Fully randomized conflicting task fields for the same (entity_id, seq)
                // to rigorously stress strict join-semilattice laws (GPT Test Gap 1).
                TaskRecord tr{};
                tr.entity_id = eid;
                tr.seq = seq;
                tr.task_id = (rng() % 12U) + 1U;
                tr.coalescing_key = rng() % 3U;
                tr.due_bucket = (rng() % 4U) + 10U;
                tr.channel = static_cast<ChannelKind>(rng() % 3U);
                tr.coalesce_version = (tr.coalescing_key != 0U) ? ((rng() % 4U) + 1U) : (rng() % 3U);
                tr.payload = {static_cast<uint8_t>(rng() & 0xFFU)};
                s.records.emplace_back(std::move(tr));
            } else if (kind == 1U) {
                RevokeTombstoneRecord rv{};
                rv.entity_id = eid;
                rv.target_seq = seq;
                rv.target_task_id = rng() % 10U;
                rv.target_due_bucket = (rng() % 4U) + 10U;
                const uint64_t rsel = rng() % 3U;
                if (rsel == 0U) {
                    rv.reason = RevokeReason::ExplicitCancel;
                    rv.revoked_at_utc_ms = static_cast<UtcMs>(rng() % 5000U);
                } else if (rsel == 1U) {
                    rv.reason = RevokeReason::SupersededByCoalesce;
                    rv.revoked_at_utc_ms = 0LL;
                    rv.superseded_coalesce_version = (rng() % 4U) + 1U;
                    rv.superseded_coalescing_key = (rng() % 2U) + 1U;
                } else {
                    rv.reason = RevokeReason::Unspecified;
                    rv.revoked_at_utc_ms = static_cast<UtcMs>(rng() % 5000U);
                }
                s.records.emplace_back(rv);
            } else if (kind == 2U) {
                EntityCursorRecord ec{};
                ec.entity_id = eid;
                ec.settled_seq = rng() % 5U;
                ec.closed = (rng() % 2U) == 1U;
                ec.closed_at_utc_ms = ec.closed ? static_cast<UtcMs>(rng() % 1000U) : 0LL;
                ec.retire_after_utc_ms = ec.closed ? ec.closed_at_utc_ms + 3600LL : 0LL;
                s.records.emplace_back(ec);
            } else if (kind == 3U) {
                const NodeId owner = static_cast<NodeId>((rng() % 3U) + 1U);
                OwnershipLeaseRecord ol{};
                ol.bucket_id = (rng() % 3U) + 10U;
                ol.owner_node_id = owner;
                ol.epoch_gen = make_epoch_gen(rng() % 5U, owner);
                ol.known_seq_vector = {{eid, seq}};
                s.records.emplace_back(std::move(ol));
            } else if (kind == 4U) {
                const NodeId to = static_cast<NodeId>((rng() % 3U) + 1U);
                PermitFluxRecord pf{};
                pf.from_node_id = static_cast<NodeId>((rng() % 3U) + 1U);
                pf.to_node_id = to;
                pf.slot_id = static_cast<SlotId>(rng() % 4U);
                pf.slot_gen = make_slot_gen(rng() % 5U, to);
                pf.slot_handoff_seq = rng() % 5U;
                pf.local_permit_turn = rng() % 10U;
                s.records.emplace_back(pf);
            } else {
                CoalesceWatermarkRecord cw{};
                cw.entity_id = eid;
                cw.coalescing_key = (rng() % 2U) + 1U;
                cw.max_coalesce_version = (rng() % 4U) + 1U;
                cw.max_seq = seq;
                cw.max_task_id = (rng() % 50U) + 1U;
                s.records.emplace_back(cw);
            }
        }
        return s;
    };

    for (int trial = 0; trial < 120; ++trial) {
        FieldSlab x = gen_random_slab(1U, static_cast<SlabSeq>(trial * 3 + 1));
        FieldSlab y = gen_random_slab(2U, static_cast<SlabSeq>(trial * 3 + 2));
        FieldSlab z = gen_random_slab(3U, static_cast<SlabSeq>(trial * 3 + 3));

        // Idempotence on normalized slabs
        auto xx = join_slabs(x, x);
        FE_CHECK(xx.ok());
        auto xxx = join_slabs(xx.value, xx.value);
        FE_CHECK(xxx.ok());
        FE_CHECK(encode_checked(xx.value) == encode_checked(xxx.value));

        // Commutativity
        auto xy = join_slabs(x, y);
        auto yx = join_slabs(y, x);
        FE_CHECK(xy.ok() && yx.ok());
        FE_CHECK(encode_checked(xy.value) == encode_checked(yx.value));

        // Associativity
        auto xy_z = join_slabs(xy.value, z);
        auto yz = join_slabs(y, z);
        FE_CHECK(yz.ok());
        auto x_yz = join_slabs(x, yz.value);
        FE_CHECK(xy_z.ok() && x_yz.ok());
        FE_CHECK(encode_checked(xy_z.value) == encode_checked(x_yz.value));
    }

    // Explicit GPT P0-1 / W1983 P0-1 counterexamples:
    // (a) Higher-version Task beats older SupersededByCoalesce, while ExplicitCancel strictly dominates
    //     both SupersededByCoalesce and Unspecified without leaking superseded_* fields.
    {
        FieldSlab sx = make_base_slab(1U, HorizonLane::Near, 10U, 100LL);
        sx.records.emplace_back(TaskRecord{5U, 1U, 501U, 7U, 10U, ChannelKind::Immediate, 1U, {1U}});
        FieldSlab sy = make_base_slab(2U, HorizonLane::Near, 11U, 200LL);
        sy.records.emplace_back(TaskRecord{5U, 1U, 502U, 7U, 10U, ChannelKind::Immediate, 3U, {3U}});
        FieldSlab sz = make_base_slab(3U, HorizonLane::Near, 12U, 300LL);
        sz.records.emplace_back(
            RevokeTombstoneRecord{5U, 1U, 500U, 10U, 0LL, RevokeReason::SupersededByCoalesce, 2U, 7U});

        auto xy_z = join_slabs(join_slabs(sx, sy).value, sz);
        auto x_yz = join_slabs(sx, join_slabs(sy, sz).value);
        FE_CHECK(xy_z.ok() && x_yz.ok());
        FE_CHECK(encode_checked(xy_z.value) == encode_checked(x_yz.value));

        // Permanent ExplicitCancel strictly dominates Unspecified & SupersededByCoalesce and clears superseded_*
        FieldSlab perm_u = make_base_slab(1U, HorizonLane::Near, 20U, 100LL);
        perm_u.records.emplace_back(
            RevokeTombstoneRecord{5U, 1U, 501U, 10U, 150LL, RevokeReason::Unspecified, 9U, 8U});
        FieldSlab perm_e = make_base_slab(2U, HorizonLane::Near, 21U, 200LL);
        perm_e.records.emplace_back(
            RevokeTombstoneRecord{5U, 1U, 502U, 11U, 120LL, RevokeReason::ExplicitCancel, 0U, 0U});
        auto pe_u = join_slabs(perm_e, perm_u);
        auto pu_e = join_slabs(perm_u, perm_e);
        FE_CHECK(pe_u.ok() && pu_e.ok());
        FE_CHECK(encode_checked(pe_u.value) == encode_checked(pu_e.value));
        bool checked_perm = false;
        for (const auto& rec : pe_u.value.records) {
            if (const auto* rv = std::get_if<RevokeTombstoneRecord>(&rec)) {
                FE_CHECK_EQ(rv->reason, RevokeReason::ExplicitCancel);
                FE_CHECK_EQ(rv->revoked_at_utc_ms, 150LL);
                FE_CHECK_EQ(rv->target_task_id, 502U);
                FE_CHECK_EQ(rv->target_due_bucket, 11U);
                FE_CHECK_EQ(rv->superseded_coalesce_version, 0U);
                FE_CHECK_EQ(rv->superseded_coalescing_key, 0U);
                checked_perm = true;
            }
        }
        FE_CHECK(checked_perm);
    }

    // GPT Test Gap 2: Raw canonical valid slab idempotence join(X, X) == X without pre-normalization
    {
        FieldSlab canonical{};
        canonical.header.magic = kFieldSlabMagic;
        canonical.header.version = kFieldSlabFormatVersion;
        canonical.header.origin_node_id = 1U;
        canonical.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        canonical.header.slab_seq = 1U;
        canonical.header.min_due_bucket = 10U;
        canonical.header.max_due_bucket = 12U;
        canonical.header.created_utc_ms = 500LL;
        canonical.records.emplace_back(
            TaskRecord{1U, 2U, 102U, 5U, 12U, ChannelKind::Delayed, 2U, {0xAA}});
        canonical.records.emplace_back(
            RevokeTombstoneRecord{1U, 1U, 101U, 10U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 5U});
        canonical.records.emplace_back(EntityCursorRecord{1U, 0U, false, 0LL, 0LL});
        canonical.records.emplace_back(
            OwnershipLeaseRecord{12U, 1U, make_epoch_gen(1U, 1U), {{1U, 2U}}});
        canonical.records.emplace_back(PermitFluxRecord{1U, 2U, 0U, make_slot_gen(1U, 2U), 1U, 1U});
        canonical.records.emplace_back(CoalesceWatermarkRecord{1U, 5U, 2U, 2U, 102U});

        auto joined = join_slabs(canonical, canonical);
        FE_CHECK(joined.ok());
        FE_CHECK(encode_checked(canonical) == encode_checked(joined.value));
    }

    // GPT P1-4 / W1983 P1-1: Decoder OOM & malformed header/TLV bounds check + 60B Revoke round-trip
    {
        FieldSlab base = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        base.records.emplace_back(
            RevokeTombstoneRecord{9U, 3U, 903U, 15U, 0LL, RevokeReason::SupersededByCoalesce, 7U, 42U});
        auto enc = encode_slab(base);
        FE_CHECK(enc.ok());
        auto dec = decode_slab(enc.value);
        FE_CHECK(dec.ok());
        FE_CHECK_EQ(dec.value.records.size(), 1U);
        const auto* rv = std::get_if<RevokeTombstoneRecord>(&dec.value.records[0]);
        FE_CHECK(rv != nullptr);
        FE_CHECK_EQ(rv->superseded_coalesce_version, 7U);
        FE_CHECK_EQ(rv->superseded_coalescing_key, 42U);

        // Craft valid-CRC header claiming record_count = 0xFFFFFFFF with 65-byte payload -> must reject OOM
        std::vector<uint8_t> oom_hdr = enc.value;
        oom_hdr[40] = 0xFFU;
        oom_hdr[41] = 0xFFU;
        oom_hdr[42] = 0xFFU;
        oom_hdr[43] = 0xFFU;
        std::memset(oom_hdr.data() + 48, 0, 4U);
        const uint32_t new_hcrc = crc32c(std::span<const uint8_t>(oom_hdr.data(), 64U));
        oom_hdr[48] = static_cast<uint8_t>(new_hcrc & 0xFFU);
        oom_hdr[49] = static_cast<uint8_t>((new_hcrc >> 8U) & 0xFFU);
        oom_hdr[50] = static_cast<uint8_t>((new_hcrc >> 16U) & 0xFFU);
        oom_hdr[51] = static_cast<uint8_t>((new_hcrc >> 24U) & 0xFFU);
        FE_CHECK_EQ(decode_slab(oom_hdr).status.code, StatusCode::CorruptedFrame);

        // Invalid lane_id rejected by encode_slab
        FieldSlab bad_lane = make_base_slab(1U, HorizonLane::Near, 2U, 100LL);
        bad_lane.header.lane_id = 9U;
        FE_CHECK_EQ(encode_slab(bad_lane).status.code, StatusCode::InvalidArgument);
    }
}

// ============================================================================
// Group 2: storage_backend
// ============================================================================

void test_in_memory_backend() {
    InMemoryBackendConfig cfg{};
    cfg.slabs_per_segment = 2U;
    InMemoryBackend mem(cfg);

    // Non-bypassable Cold-Start Observer Guard invariant
    FE_CHECK(mem.requires_cold_start_observer_guard());

    for (SlabSeq i = 1U; i <= 5U; ++i) {
        FieldSlab s = make_base_slab(1U, HorizonLane::Near, i, static_cast<UtcMs>(i * 100));
        s.records.emplace_back(TaskRecord{1U, i, i * 10U, 0U, i, ChannelKind::Immediate, 0U, {}});
        FE_CHECK(mem.append_slab(s).ok());
    }
    FE_CHECK(mem.flush_and_sync().ok());
    FE_CHECK(mem.requires_cold_start_observer_guard());

    auto sealed = mem.list_sealed_segments();
    FE_CHECK(sealed.ok());
    FE_CHECK_EQ(sealed.value.size(), 2U);

    const SegmentId first_seg = sealed.value[0].segment_id;
    auto scanned = mem.scan_segment(first_seg);
    FE_CHECK(scanned.ok());
    FE_CHECK_EQ(scanned.value.size(), 2U);

    // Reject reabsorb_and_unlink on unsealed (active) segment without appending residue (GPT P2-2)
    {
        FieldSlab bogus_residue = make_base_slab(1U, HorizonLane::Near, 88U, 8800LL);
        bogus_residue.records.emplace_back(EntityCursorRecord{1U, 1U, false, 0LL, 0LL});
        FE_CHECK_EQ(mem.reabsorb_and_unlink(3U, bogus_residue).code, StatusCode::InvalidArgument);
        std::size_t before_reabsorb_count = 0U;
        auto check_rep = mem.recover([&](const FieldSlab&) {
            ++before_reabsorb_count;
            return Status::Ok();
        });
        FE_CHECK(check_rep.ok());
        FE_CHECK_EQ(before_reabsorb_count, 5U);  // bogus residue was NOT appended!
    }

    // Reabsorb with residue slab and unlink sealed segment
    FieldSlab residue = make_base_slab(1U, HorizonLane::Near, 99U, 9900LL);
    residue.records.emplace_back(EntityCursorRecord{1U, 2U, false, 0LL, 0LL});
    FE_CHECK(mem.reabsorb_and_unlink(first_seg, residue).ok());

    std::size_t recovered_count = 0U;
    auto rep = mem.recover([&](const FieldSlab&) {
        ++recovered_count;
        return Status::Ok();
    });
    FE_CHECK(rep.ok());
    FE_CHECK(!rep.value.recovered_from_disk);
    FE_CHECK_EQ(recovered_count, 4U);  // 5 - 2 unlinked + 1 residue = 4
    FE_CHECK(mem.requires_cold_start_observer_guard());

    // Enforce bounded max_retained_slabs eviction (GPT P2-3)
    InMemoryBackendConfig bounded_cfg{};
    bounded_cfg.slabs_per_segment = 2U;
    bounded_cfg.max_retained_slabs = 3U;
    InMemoryBackend bounded(bounded_cfg);
    for (SlabSeq i = 1U; i <= 6U; ++i) {
        FieldSlab s = make_base_slab(1U, HorizonLane::Near, i, static_cast<UtcMs>(i * 100));
        s.records.emplace_back(TaskRecord{1U, i, i * 10U, 0U, i, ChannelKind::Immediate, 0U, {}});
        FE_CHECK(bounded.append_slab(s).ok());
    }
    std::size_t retained = 0U;
    FE_CHECK(bounded.recover([&](const FieldSlab&) {
        ++retained;
        return Status::Ok();
    }).ok());
    FE_CHECK(retained <= 3U);
}

void test_slab_file_backend_durability_torn_tail_corruption_and_reabsorb() {
    ScopedTempDir tmp("fe_slab_backend");

    SlabFileBackendConfig cfg{};
    cfg.data_dir = tmp.str();
    cfg.segment_target_bytes = 200U;  // force small segment rotation
    cfg.use_full_fsync = true;

    SegmentId sealed_near_id = 0U;
    {
        SlabFileBackend disk(cfg);
        // Fresh empty directory must require cold-start observer guard
        FE_CHECK(disk.requires_cold_start_observer_guard());

        for (SlabSeq i = 1U; i <= 5U; ++i) {
            FieldSlab s = make_base_slab(1U, HorizonLane::Near, i, static_cast<UtcMs>(i * 100));
            s.records.emplace_back(
                TaskRecord{10U, i, 1000U + i, 0U, i, ChannelKind::Immediate, 0U, std::vector<uint8_t>(64U, static_cast<uint8_t>(i))});
            FE_CHECK(disk.append_slab(s).ok());
        }
        FieldSlab far_slab = make_base_slab(1U, HorizonLane::Far, 6U, 600LL);
        far_slab.records.emplace_back(TaskRecord{20U, 1U, 2001U, 0U, 9999U, ChannelKind::Delayed, 0U, {7U, 8U}});
        FE_CHECK(disk.append_slab(far_slab).ok());
        FE_CHECK(disk.flush_and_sync().ok());
        FE_CHECK(!disk.requires_cold_start_observer_guard());

        auto sealed = disk.list_sealed_segments();
        FE_CHECK(sealed.ok());
        FE_CHECK(!sealed.value.empty());
        sealed_near_id = sealed.value.front().segment_id;
    }

    // Reopen and recover cleanly
    {
        SlabFileBackend disk(cfg);
        std::vector<SlabSeq> seqs;
        auto rep = disk.recover([&](const FieldSlab& s) {
            seqs.push_back(s.header.slab_seq);
            return Status::Ok();
        });
        FE_CHECK(rep.ok());
        FE_CHECK(rep.value.recovered_from_disk);
        FE_CHECK_EQ(rep.value.slabs_loaded, 6U);
        FE_CHECK_EQ(rep.value.torn_tail_bytes_truncated, 0U);
        FE_CHECK(rep.value.near_segments >= 3U);
        FE_CHECK_EQ(rep.value.far_segments, 1U);
        FE_CHECK(!disk.requires_cold_start_observer_guard());
    }

    // Simulate torn-tail bytes at EOF of the active (.active) near segment
    std::filesystem::path highest_near_path;
    uint64_t highest_near_id = 0U;
    for (const auto& entry : std::filesystem::directory_iterator(tmp.path())) {
        const std::string fname = entry.path().filename().string();
        if (fname.rfind("near_", 0U) == 0U && fname.size() >= 28U &&
            fname.substr(fname.size() - 7U) == ".active") {
            const uint64_t id = std::stoull(fname.substr(5U, 16U));
            if (id > highest_near_id) {
                highest_near_id = id;
                highest_near_path = entry.path();
            }
        }
    }
    FE_CHECK(highest_near_id > 0U);
    {
        std::ofstream ofs(highest_near_path, std::ios::binary | std::ios::app);
        const std::array<uint8_t, 19U> torn{'F', 'S', 'L', 'B', 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
        ofs.write(reinterpret_cast<const char*>(torn.data()), static_cast<std::streamsize>(torn.size()));
    }

    {
        SlabFileBackend disk(cfg);
        std::size_t loaded = 0U;
        auto rep = disk.recover([&](const FieldSlab&) {
            ++loaded;
            return Status::Ok();
        });
        FE_CHECK(rep.ok());
        FE_CHECK_EQ(loaded, 6U);
        FE_CHECK_EQ(rep.value.torn_tail_bytes_truncated, 19U);

        // Appending after torn-tail truncation must work cleanly
        FieldSlab after = make_base_slab(1U, HorizonLane::Near, 6U, 600LL);
        after.records.emplace_back(TaskRecord{10U, 6U, 1006U, 0U, 6U, ChannelKind::Immediate, 0U, {9U}});
        FE_CHECK(disk.append_slab(after).ok());
        FE_CHECK(disk.flush_and_sync().ok());

        // Crash-safe reabsorb_and_unlink on sealed_near_id
        char sealed_fname[64];
        std::snprintf(sealed_fname, sizeof(sealed_fname), "near_%016llx.slab",
                      static_cast<unsigned long long>(sealed_near_id));
        const std::filesystem::path sealed_path = tmp.path() / sealed_fname;
        FE_CHECK(std::filesystem::exists(sealed_path));

        FieldSlab residue = make_base_slab(1U, HorizonLane::Near, 7U, 700LL);
        residue.records.emplace_back(EntityCursorRecord{10U, 2U, false, 0LL, 0LL});
        FE_CHECK(disk.reabsorb_and_unlink(sealed_near_id, residue).ok());

        // GPT Test Gap 4: verify unlinked segment disappeared from filesystem and list_sealed_segments()
        FE_CHECK(!std::filesystem::exists(sealed_path));
        auto sealed_after = disk.list_sealed_segments();
        FE_CHECK(sealed_after.ok());
        for (const auto& sd : sealed_after.value) {
            FE_CHECK(sd.segment_id != sealed_near_id);
        }
    }

    // Verify residue survived and unlinked segment's slabs are gone on fresh reopen
    {
        SlabFileBackend disk(cfg);
        bool saw_residue = false;
        bool saw_unlinked_seq1 = false;
        auto rep = disk.recover([&](const FieldSlab& s) {
            if (s.header.slab_seq == 7U) {
                saw_residue = true;
            }
            if (s.header.slab_seq == 1U) {
                saw_unlinked_seq1 = true;
            }
            return Status::Ok();
        });
        FE_CHECK(rep.ok());
        FE_CHECK(saw_residue);
        FE_CHECK(!saw_unlinked_seq1);
    }

    // Mid-segment corruption on active (.active) MUST return hard StatusCode::Corruption
    ScopedTempDir corrupt_tmp("fe_slab_corrupt");
    SlabFileBackendConfig corrupt_cfg = cfg;
    corrupt_cfg.data_dir = corrupt_tmp.str();
    corrupt_cfg.segment_target_bytes = 64U * 1024U;
    {
        SlabFileBackend disk(corrupt_cfg);
        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s1.records.emplace_back(TaskRecord{1U, 1U, 1U, 0U, 1U, ChannelKind::Immediate, 0U, {1U, 2U, 3U, 4U}});
        FieldSlab s2 = make_base_slab(1U, HorizonLane::Near, 2U, 200LL);
        s2.records.emplace_back(TaskRecord{1U, 2U, 2U, 0U, 2U, ChannelKind::Immediate, 0U, {5U, 6U, 7U, 8U}});
        FE_CHECK(disk.append_slab(s1).ok());
        FE_CHECK(disk.append_slab(s2).ok());
        FE_CHECK(disk.flush_and_sync().ok());
    }

    // Active unsealed file uses .active suffix (sealed segments use .slab via atomic rename)
    std::filesystem::path seg1_path = corrupt_tmp.path() / "near_0000000000000001.active";
    FE_CHECK(std::filesystem::exists(seg1_path));
    {
        std::fstream fs(seg1_path, std::ios::binary | std::ios::in | std::ios::out);
        FE_CHECK(fs.good());
        fs.seekg(64);
        char byte = 0;
        fs.read(&byte, 1);
        byte = static_cast<char>(byte ^ 0xFF);
        fs.seekp(64);
        fs.write(&byte, 1);
    }

    {
        SlabFileBackend disk(corrupt_cfg);
        auto rep = disk.recover([](const FieldSlab&) { return Status::Ok(); });
        FE_CHECK(!rep.ok());
        FE_CHECK_EQ(rep.status.code, StatusCode::Corruption);

        auto scan = disk.scan_segment(1U);
        FE_CHECK(!scan.ok());
        FE_CHECK_EQ(scan.status.code, StatusCode::Corruption);
    }

    // GPT Test Gap 3a / W1983 P0-3: Sealed last .slab truncation MUST return Corruption (NEVER silent truncate!)
    ScopedTempDir sealed_trunc_tmp("fe_slab_sealed_trunc");
    SlabFileBackendConfig sealed_trunc_cfg = cfg;
    sealed_trunc_cfg.data_dir = sealed_trunc_tmp.str();
    sealed_trunc_cfg.segment_target_bytes = 120U;  // immediately seals segment 1 as .slab
    {
        SlabFileBackend disk(sealed_trunc_cfg);
        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s1.records.emplace_back(
            TaskRecord{1U, 1U, 1U, 0U, 1U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(80U, 0xABU)});
        FE_CHECK(disk.append_slab(s1).ok());
        FE_CHECK(disk.flush_and_sync().ok());
    }
    const std::filesystem::path sealed_only_path = sealed_trunc_tmp.path() / "near_0000000000000001.slab";
    FE_CHECK(std::filesystem::exists(sealed_only_path));
    {
        const auto orig_size = std::filesystem::file_size(sealed_only_path);
        FE_CHECK(orig_size > 12U);
        std::filesystem::resize_file(sealed_only_path, orig_size - 7U);
    }
    {
        SlabFileBackend disk(sealed_trunc_cfg);
        auto rep = disk.recover([](const FieldSlab&) { return Status::Ok(); });
        FE_CHECK(!rep.ok());
        FE_CHECK_EQ(rep.status.code, StatusCode::Corruption);
    }

    // GPT Test Gap 3b: Real kernel EFBIG (RLIMIT_FSIZE) partial-write rollback test
    ScopedTempDir efbig_tmp("fe_slab_efbig");
    SlabFileBackendConfig efbig_cfg = cfg;
    efbig_cfg.data_dir = efbig_tmp.str();
    efbig_cfg.segment_target_bytes = 64U * 1024U;
    {
        SlabFileBackend disk(efbig_cfg);
        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s1.records.emplace_back(
            TaskRecord{1U, 1U, 1U, 0U, 1U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(64U, 0x11U)});
        FE_CHECK(disk.append_slab(s1).ok());
        FE_CHECK(disk.flush_and_sync().ok());

        const std::filesystem::path active_path = efbig_tmp.path() / "near_0000000000000001.active";
        const auto size_before = std::filesystem::file_size(active_path);
        FE_CHECK(size_before > 64U);

        struct rlimit old_rl{};
        FE_CHECK(::getrlimit(RLIMIT_FSIZE, &old_rl) == 0);
        auto* old_sig = std::signal(SIGXFSZ, SIG_IGN);

        struct rlimit small_rl = old_rl;
        small_rl.rlim_cur = static_cast<rlim_t>(size_before + 32U);  // force partial write then EFBIG
        FE_CHECK(::setrlimit(RLIMIT_FSIZE, &small_rl) == 0);

        FieldSlab big = make_base_slab(1U, HorizonLane::Near, 2U, 200LL);
        big.records.emplace_back(
            TaskRecord{1U, 2U, 2U, 0U, 2U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(512U, 0x22U)});
        const Status write_st = disk.append_slab(big);

        FE_CHECK(::setrlimit(RLIMIT_FSIZE, &old_rl) == 0);
        std::signal(SIGXFSZ, old_sig);

        FE_CHECK_EQ(write_st.code, StatusCode::IoError);
        // Active file must be rolled back to exact pre-write byte size (zero torn bytes!)
        FE_CHECK_EQ(std::filesystem::file_size(active_path), size_before);

        // Subsequent append after rollback must succeed cleanly
        FieldSlab s3 = make_base_slab(1U, HorizonLane::Near, 3U, 300LL);
        s3.records.emplace_back(TaskRecord{1U, 3U, 3U, 0U, 3U, ChannelKind::Immediate, 0U, {0x33U}});
        FE_CHECK(disk.append_slab(s3).ok());
        FE_CHECK(disk.flush_and_sync().ok());
    }
    {
        SlabFileBackend disk(efbig_cfg);
        std::vector<SlabSeq> seqs;
        auto rep = disk.recover([&](const FieldSlab& s) {
            seqs.push_back(s.header.slab_seq);
            return Status::Ok();
        });
        FE_CHECK(rep.ok());
        FE_CHECK_EQ(rep.value.torn_tail_bytes_truncated, 0U);
        FE_CHECK_EQ(seqs.size(), 2U);
        FE_CHECK_EQ(seqs[0], 1U);
        FE_CHECK_EQ(seqs[1], 3U);
    }

    // GPT P1-10: Empty 0-record slab must NOT clear requires_cold_start_observer_guard()
    ScopedTempDir empty_rec_tmp("fe_slab_empty_rec");
    SlabFileBackendConfig empty_rec_cfg = cfg;
    empty_rec_cfg.data_dir = empty_rec_tmp.str();
    {
        SlabFileBackend disk(empty_rec_cfg);
        FieldSlab empty_slab = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        FE_CHECK(disk.append_slab(empty_slab).ok());
        FE_CHECK(disk.flush_and_sync().ok());
        FE_CHECK(disk.requires_cold_start_observer_guard());
    }
    {
        SlabFileBackend disk(empty_rec_cfg);
        auto rep = disk.recover([](const FieldSlab&) { return Status::Ok(); });
        FE_CHECK(rep.ok());
        FE_CHECK(!rep.value.recovered_from_disk);
        FE_CHECK(disk.requires_cold_start_observer_guard());
    }
}

// ============================================================================
// Group 3: state_field
// ============================================================================

void test_state_field_full() {
    StateFieldConfig cfg{};
    cfg.bucket_width_ms = 1000LL;
    cfg.clock_skew_seal_ms = 250LL;
    cfg.entity_cursor_retire_ttl_ms = 5000LL;
    StateField sf(cfg);

    // Reject invalid seq == 0
    TaskRecord bad_seq{1U, 0U, 10U, 0U, 1U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK_EQ(sf.submit_task(bad_seq, 1000LL).code, StatusCode::InvalidArgument);

    // 1-based bucket mapping (bucket 0 is reserved as initial GC watermark sentinel):
    FE_CHECK_EQ(sf.bucket_for_utc_ms(0LL), 1U);
    FE_CHECK_EQ(sf.bucket_for_utc_ms(999LL), 1U);
    FE_CHECK_EQ(sf.bucket_for_utc_ms(1000LL), 2U);

    // Immediate & Delayed bounded clock-skew seal margin (bucket_end + 250ms)
    // 1-based Bucket 10 spans [9000, 10000), so sealed at now_utc_ms >= 10250.
    TaskRecord d1{1U, 1U, 101U, 0U, 10U, ChannelKind::Delayed, 0U, {0x01}};
    TaskRecord d2{1U, 2U, 102U, 0U, 10U, ChannelKind::Delayed, 0U, {0x02}};
    FE_CHECK(sf.submit_task(d2, 9000LL).ok());
    FE_CHECK(sf.submit_task(d1, 9000LL).ok());

    FE_CHECK(sf.can_settle_execution(1U, 1U));
    FE_CHECK(!sf.can_settle_execution(1U, 2U));  // predecessor seq=1 unsettled

    // Not yet past bucket_end + clock_skew_seal_ms
    FE_CHECK(sf.collect_due_tasks(10249LL, 10U).empty());
    // At 10250ms, only seq=1 is collectable due to causal predecessor barrier
    auto due1 = sf.collect_due_tasks(10250LL, 10U);
    FE_CHECK_EQ(due1.size(), 1U);
    FE_CHECK_EQ(due1[0].seq, 1U);

    // Settle seq=1 -> seq=2 becomes collectable
    auto settled1 = sf.record_settlement(1U, 1U, 10260LL);
    FE_CHECK(settled1.ok());
    FE_CHECK_EQ(settled1.value.settled_seq, 1U);
    FE_CHECK(sf.can_settle_execution(1U, 2U));

    auto due2 = sf.collect_due_tasks(10260LL, 10U);
    FE_CHECK_EQ(due2.size(), 1U);
    FE_CHECK_EQ(due2[0].seq, 2U);

    // Out-of-order settlement rejected
    FE_CHECK_EQ(sf.record_settlement(1U, 3U, 10260LL).status.code, StatusCode::PredecessorUnsettled);
    FE_CHECK(sf.record_settlement(1U, 2U, 10270LL).ok());

    // Symmetric causal predecessor barrier on revocations + hot-key coalescing
    TaskRecord c1{2U, 1U, 201U, 77U, 12U, ChannelKind::Immediate, 1U, {1U}};
    TaskRecord c2{2U, 2U, 202U, 77U, 12U, ChannelKind::Immediate, 2U, {2U}};
    FE_CHECK(sf.submit_task(c1, 12000LL).ok());
    FE_CHECK(sf.submit_task(c2, 12001LL).ok());

    // c1 was superseded with SupersededByCoalesce (ts == 0) and is immediately settleable (seq=1)
    auto revs = sf.collect_settleable_revokes(12001LL, 10U);
    FE_CHECK_EQ(revs.size(), 1U);
    FE_CHECK_EQ(revs[0].entity_id, 2U);
    FE_CHECK_EQ(revs[0].target_seq, 1U);
    FE_CHECK_EQ(revs[0].reason, RevokeReason::SupersededByCoalesce);
    FE_CHECK_EQ(revs[0].revoked_at_utc_ms, 0LL);

    // c2 (seq=2) cannot execute until c1's revocation is settled!
    FE_CHECK(!sf.can_settle_execution(2U, 2U));
    FE_CHECK(sf.record_settlement(2U, 1U, 12010LL).ok());
    FE_CHECK(sf.can_settle_execution(2U, 2U));

    // Late-arriving older version (seq=3, cv=1) must be immediately suppressed by watermark (cv=2)
    TaskRecord c_late{2U, 3U, 203U, 77U, 12U, ChannelKind::Immediate, 1U, {3U}};
    FE_CHECK(sf.submit_task(c_late, 12020LL).ok());
    FE_CHECK(!sf.can_settle_revocation(2U, 3U));  // seq=2 still unsettled
    FE_CHECK(sf.record_settlement(2U, 2U, 12030LL).ok());
    FE_CHECK(sf.can_settle_revocation(2U, 3U));
    FE_CHECK(sf.record_settlement(2U, 3U, 12040LL).ok());

    // Periodic UTC monotonic slot generation (DST-free deterministic key & TaskId)
    PeriodicScheduleSpec pspec{};
    pspec.job_id = "heartbeat_sweep";
    pspec.entity_id = 3U;
    pspec.coalescing_key = 88U;
    pspec.interval_ms = 60000LL;
    pspec.payload = {0xAA, 0xBB};
    FE_CHECK_EQ(format_periodic_slot_key("heartbeat_sweep", 1700000040000LL),
                std::string("sched:heartbeat_sweep:1700000040000"));
    auto pslot = sf.materialize_periodic_slot(pspec, 1700000040000LL, 1U);
    FE_CHECK(pslot.ok());
    FE_CHECK_EQ(pslot.value.task_id, derive_periodic_task_id("heartbeat_sweep", 1700000040000LL));
    FE_CHECK_EQ(pslot.value.channel, ChannelKind::PeriodicUtc);
    FE_CHECK_EQ(pslot.value.due_bucket, sf.bucket_for_utc_ms(1700000040000LL));

    // Entity closure + safe GC pruning (cursor + coalesce watermarks retire together)
    auto closed2 = sf.close_entity(2U, 13000LL);
    FE_CHECK(closed2.ok());
    FE_CHECK(closed2.value.closed);
    FE_CHECK_EQ(closed2.value.retire_after_utc_ms, 18000LL);
    FE_CHECK_EQ(sf.active_coalesce_watermarks().size(), 1U);

    // Before retire_after_utc_ms, entity 2 cursor and coalesce watermark stay intact
    (void)sf.prune_settled_buckets(100U, 17999LL);
    FE_CHECK_EQ(sf.active_coalesce_watermarks().size(), 1U);

    // At retire_after_utc_ms, entity 2 cursor and its coalesce watermark retire together
    const std::size_t pruned = sf.prune_settled_buckets(100U, 18000LL);
    FE_CHECK(pruned >= 1U);
    FE_CHECK(sf.active_coalesce_watermarks().empty());

    // Order-independent StateField join_slab (P0-A across two separate StateField instances)
    StateField sf_a(cfg);
    StateField sf_b(cfg);
    FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
    s1.records.emplace_back(TaskRecord{9U, 1U, 901U, 44U, 20U, ChannelKind::Delayed, 1U, {1U}});
    FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 2U, 2000LL);
    s2.records.emplace_back(TaskRecord{9U, 2U, 902U, 44U, 20U, ChannelKind::Delayed, 2U, {2U}});
    FieldSlab s3 = make_base_slab(3U, HorizonLane::Near, 3U, 3000LL);
    s3.records.emplace_back(
        RevokeTombstoneRecord{9U, 2U, 902U, 20U, 3000LL, RevokeReason::ExplicitCancel});

    FE_CHECK(sf_a.join_slab(s1).ok());
    FE_CHECK(sf_a.join_slab(s2).ok());
    FE_CHECK(sf_a.join_slab(s3).ok());

    FE_CHECK(sf_b.join_slab(s3).ok());
    FE_CHECK(sf_b.join_slab(s2).ok());
    FE_CHECK(sf_b.join_slab(s1).ok());

    auto snap_a = sf_a.export_snapshot_slab(1U, HorizonLane::Near, 10U, 5000LL);
    auto snap_b = sf_b.export_snapshot_slab(1U, HorizonLane::Near, 10U, 5000LL);
    FE_CHECK(snap_a.ok() && snap_b.ok());
    FE_CHECK(encode_checked(snap_a.value) == encode_checked(snap_b.value));
    FE_CHECK_EQ(sf_a.min_unsettled_bucket().value_or(0U), 20U);

    // Group 3b: Red-team StateField regressions (GC floor, known_seq retirement/export,
    // one-to-many task_id_index, max_active_entities, saturating close_entity)
    {
        StateFieldConfig gc_cfg{};
        gc_cfg.bucket_width_ms = 1000LL;
        gc_cfg.clock_skew_seal_ms = 250LL;
        gc_cfg.entity_cursor_retire_ttl_ms = 1000LL;
        gc_cfg.max_active_entities = 2U;
        StateField gc_sf(gc_cfg);

        // GPT P0-4 / W1983 P1-3: GC floor rejects stale submit and filters stale slabs while preserving known_seq carrier
        gc_sf.set_confirmed_gc_watermark(20U);
        FE_CHECK_EQ(gc_sf.confirmed_gc_watermark(), 20U);
        FE_CHECK_EQ(
            gc_sf.submit_task(TaskRecord{1U, 1U, 101U, 0U, 20U, ChannelKind::Immediate, 0U, {}}, 5000LL).code,
            StatusCode::BelowGcWatermark);
        FE_CHECK_EQ(
            gc_sf.submit_revoke(RevokeTombstoneRecord{1U, 1U, 101U, 19U, 5000LL, RevokeReason::ExplicitCancel}).code,
            StatusCode::BelowGcWatermark);

        FieldSlab stale_slab = make_base_slab(2U, HorizonLane::Near, 1U, 5000LL);
        stale_slab.records.emplace_back(
            TaskRecord{1U, 1U, 101U, 0U, 20U, ChannelKind::Immediate, 0U, {1U}});
        stale_slab.records.emplace_back(
            RevokeTombstoneRecord{1U, 2U, 102U, 15U, 5000LL, RevokeReason::ExplicitCancel});
        stale_slab.records.emplace_back(
            OwnershipLeaseRecord{20U, 2U, make_epoch_gen(1U, 2U), {{1U, 7U}}});
        stale_slab.records.emplace_back(
            OwnershipLeaseRecord{0U, kInvalidNodeId, 0U, {{2U, 9U}}});
        FE_CHECK(gc_sf.join_slab(stale_slab).ok());
        FE_CHECK(gc_sf.unsettled_tasks().empty());
        FE_CHECK(gc_sf.unsettled_revokes().empty());
        FE_CHECK(!gc_sf.min_unsettled_bucket().has_value());
        FE_CHECK(gc_sf.all_bucket_leases().empty());
        // Unassigned known_seq carrier (entity 2 -> 9) is absorbed, while stale pruned assigned lease
        // (bucket 20 <= gc_watermark 20) is ignored so retired entities cannot resurrect into known_seq_.
        bool saw_e1_k7 = false;
        bool saw_e2_k9 = false;
        for (const auto& kv : gc_sf.known_seq_vector()) {
            if (kv.entity_id == 1U && kv.known_seq == 7U) {
                saw_e1_k7 = true;
            }
            if (kv.entity_id == 2U && kv.known_seq == 9U) {
                saw_e2_k9 = true;
            }
        }
        FE_CHECK(!saw_e1_k7 && saw_e2_k9);

        // GPT P1-7: export_snapshot_slab emits unassigned carrier for standalone known_seq without polluting min/max bucket
        auto carrier_snap = gc_sf.export_snapshot_slab(1U, HorizonLane::Near, 1U, 5000LL);
        FE_CHECK(carrier_snap.ok());
        FE_CHECK_EQ(carrier_snap.value.header.min_due_bucket, 0U);
        FE_CHECK_EQ(carrier_snap.value.header.max_due_bucket, 0U);
        StateField carrier_dst(gc_cfg);
        FE_CHECK(carrier_dst.join_slab(carrier_snap.value).ok());
        FE_CHECK_EQ(carrier_dst.known_seq_vector().size(), 1U);
        FE_CHECK_EQ(carrier_dst.known_seq_vector()[0].entity_id, 2U);
        FE_CHECK_EQ(carrier_dst.known_seq_vector()[0].known_seq, 9U);

        // GPT P1-9: max_active_entities enforced upfront; unknown entity record_settlement(seq != 1) creates no cursor
        FE_CHECK_EQ(gc_sf.record_settlement(99U, 5U, 5000LL).status.code, StatusCode::PredecessorUnsettled);
        FE_CHECK(gc_sf.active_cursors().empty());
        FE_CHECK(gc_sf.submit_task(TaskRecord{1U, 1U, 777U, 0U, 25U, ChannelKind::Immediate, 0U, {}}, 5000LL).ok());
        FE_CHECK(gc_sf.submit_task(TaskRecord{2U, 1U, 777U, 0U, 26U, ChannelKind::Immediate, 0U, {}}, 5000LL).ok());
        FE_CHECK_EQ(
            gc_sf.submit_task(TaskRecord{3U, 1U, 778U, 0U, 27U, ChannelKind::Immediate, 0U, {}}, 5000LL).code,
            StatusCode::FragmentBufferFull);

        // GPT P1-8: One-to-many task_id_index_ retains both (1,1) and (2,1) for shared task_id 777
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U).size(), 2U);
        FE_CHECK(gc_sf.record_settlement(1U, 1U, 5001LL).ok());
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U).size(), 1U);
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U)[0].entity_id, 2U);

        // GPT P1-7: Entity retirement erases known_seq_ as well as cursor & watermarks
        FE_CHECK(gc_sf.close_entity(1U, 5002LL).ok());
        (void)gc_sf.prune_settled_buckets(30U, 6002LL);
        for (const auto& kv : gc_sf.known_seq_vector()) {
            FE_CHECK(kv.entity_id != 1U);
        }

        // GPT P2-6: Saturating close_entity near INT64_MAX must not signed-overflow
        auto sat_close = gc_sf.close_entity(2U, std::numeric_limits<UtcMs>::max() - 10LL);
        FE_CHECK(sat_close.ok());
        FE_CHECK_EQ(sat_close.value.retire_after_utc_ms, std::numeric_limits<UtcMs>::max());
    }
}

// ============================================================================
// Group 4: permit_field
// ============================================================================

void test_permit_field_conservation_and_failover() {
    // Reject invalid node IDs
    PermitField bad_pf(PermitFieldConfig{kInvalidNodeId, 6U, 5000LL, {1U, 2U}});
    FE_CHECK_EQ(bad_pf.conserved_total(), 0U);
    FE_CHECK_EQ(PermitField::select_takeover_owner(0U, {}).status.code, StatusCode::InvalidArgument);
    const std::array<NodeId, 2U> invalid_ring{0U, 1U};
    FE_CHECK_EQ(PermitField::select_takeover_owner(0U, invalid_ring).status.code,
                StatusCode::InvalidArgument);

    // Deterministic 3-node partition with c_max = 6 (unsorted + duplicated member list)
    PermitFieldConfig cfg1{1U, 6U, 5000LL, {3U, 1U, 2U, 1U}};
    PermitFieldConfig cfg2{2U, 6U, 5000LL, {2U, 3U, 1U}};
    PermitFieldConfig cfg3{3U, 6U, 5000LL, {1U, 2U, 3U}};

    PermitField pf1(cfg1);
    PermitField pf2(cfg2);
    PermitField pf3(cfg3);

    FE_CHECK_EQ(pf1.conserved_total(), 6U);
    FE_CHECK_EQ(pf2.conserved_total(), 6U);
    FE_CHECK_EQ(pf3.conserved_total(), 6U);

    // Before sink confirmation, local_available() must be 0
    FE_CHECK_EQ(pf1.local_available(), 0U);
    FE_CHECK_EQ(pf1.try_acquire_slot(1000LL).status.code, StatusCode::NoPermitAvailable);

    // Confirm initial owned slots for each node
    for (const auto& rec : pf1.snapshot_flux_records()) {
        if (rec.to_node_id == 1U) {
            FE_CHECK(pf1.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        } else if (rec.to_node_id == 2U) {
            FE_CHECK(pf2.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        } else if (rec.to_node_id == 3U) {
            FE_CHECK(pf3.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        }
    }
    FE_CHECK_EQ(pf1.local_available(), 2U);
    FE_CHECK_EQ(pf2.local_available(), 2U);
    FE_CHECK_EQ(pf3.local_available(), 2U);

    // Acquire one slot on node 2 (keep it in-flight during node 3 failover!)
    auto lease2 = pf2.try_acquire_slot(1000LL);
    FE_CHECK(lease2.ok());
    FE_CHECK_EQ(pf2.local_in_flight(), 1U);
    FE_CHECK_EQ(pf2.local_available(), 1U);

    // Transfer an idle slot from node 1 to node 2
    auto snap1 = pf1.snapshot_flux_records();
    SlotId slot_from_1 = 0U;
    for (const auto& rec : snap1) {
        if (rec.to_node_id == 1U) {
            slot_from_1 = rec.slot_id;
            break;
        }
    }
    auto xfer = pf1.transfer_slot(slot_from_1, 2U);
    FE_CHECK(xfer.ok());
    FE_CHECK_EQ(xfer.value.from_node_id, 1U);
    FE_CHECK_EQ(xfer.value.to_node_id, 2U);
    FE_CHECK_EQ(ballot_owner(xfer.value.slot_gen), 2U);
    FE_CHECK_EQ(xfer.value.slot_handoff_seq, 1U);
    FE_CHECK_EQ(pf1.local_available(), 1U);

    FE_CHECK(pf2.absorb_flux(xfer.value).ok());
    FE_CHECK(pf3.absorb_flux(xfer.value).ok());
    FE_CHECK(pf2.confirm_slot_claim(xfer.value.slot_id, xfer.value.slot_gen).ok());
    FE_CHECK_EQ(pf2.local_available(), 2U);  // 1 original idle + 1 transferred
    FE_CHECK_EQ(pf2.local_in_flight(), 1U);

    // Node 3 fails; alive ring is {1, 2}. Both node 1 and node 2 run fence_failed_node.
    const std::array<NodeId, 2U> alive{1U, 2U};
    auto reclaimed1 = pf1.fence_failed_node(3U, alive, 2000LL);
    auto reclaimed2 = pf2.fence_failed_node(3U, alive, 2000LL);

    // Node 3 originally owned 2 slots (slot 2 and slot 5): 1 goes to node 1, 1 goes to node 2.
    FE_CHECK_EQ(reclaimed1.size() + reclaimed2.size(), 2U);
    // Live in-flight slot on node 2 MUST remain completely untouched!
    FE_CHECK_EQ(pf2.local_in_flight(), 1U);

    for (const auto& r : reclaimed1) {
        FE_CHECK(pf2.absorb_flux(r).ok());
        FE_CHECK(pf1.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
    }
    for (const auto& r : reclaimed2) {
        FE_CHECK(pf1.absorb_flux(r).ok());
        FE_CHECK(pf2.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
    }

    // Exact global permit conservation: node 1 available + node 2 (available + in_flight) == 6
    FE_CHECK_EQ(pf1.local_available() + pf1.local_in_flight() +
                    pf2.local_available() + pf2.local_in_flight(),
                6U);

    // Release node 2's in-flight slot
    FE_CHECK(pf2.release_slot(lease2.value.slot_id, lease2.value.slot_gen).ok());
    FE_CHECK_EQ(pf2.local_in_flight(), 0U);
    FE_CHECK_EQ(pf1.local_available() + pf2.local_available(), 6U);

    // Monotone LocalPermitTurn demand updates + GPT Test Gap 5 (stale demand turn does NOT steer transfer)
    FE_CHECK(pf1.update_demand(PermitDemand{2U, 1U, 10U}).ok());
    FE_CHECK(pf1.update_demand(PermitDemand{3U, 4U, 2U}).ok());
    FE_CHECK(pf1.update_demand(PermitDemand{2U, 99U, 9U}).ok());  // stale turn ignored cleanly!
    FE_CHECK(pf1.peer_demand_for(2U).has_value());
    FE_CHECK_EQ(pf1.peer_demand_for(2U)->wanted_permits, 1U);
    FE_CHECK_EQ(pf1.select_demand_transfer_target().value_or(0U), 3U);
    auto demand_xfer = pf1.transfer_idle_slot_to_highest_demand();
    FE_CHECK(demand_xfer.ok());
    FE_CHECK_EQ(demand_xfer.value.to_node_id, 3U);

    // GPT P1-13: lease_id double-release protection
    {
        PermitField lpf(PermitFieldConfig{1U, 1U, 5000LL, {1U}});
        auto recs = lpf.snapshot_flux_records();
        FE_CHECK_EQ(recs.size(), 1U);
        FE_CHECK(lpf.confirm_slot_claim(recs[0].slot_id, recs[0].slot_gen).ok());

        auto lease_a = lpf.try_acquire_slot(1000LL);
        FE_CHECK(lease_a.ok());
        FE_CHECK(lease_a.value.lease_id > 0U);
        FE_CHECK(lpf.release_slot(lease_a.value).ok());

        auto lease_b = lpf.try_acquire_slot(1001LL);
        FE_CHECK(lease_b.ok());
        FE_CHECK(lease_b.value.lease_id != lease_a.value.lease_id);
        FE_CHECK_EQ(lease_b.value.slot_gen, lease_a.value.slot_gen);

        // Stale lease_a MUST NOT release active lease_b!
        FE_CHECK_EQ(lpf.release_slot(lease_a.value).code, StatusCode::StaleGeneration);
        FE_CHECK_EQ(lpf.local_in_flight(), 1U);
        FE_CHECK(lpf.release_slot(lease_b.value).ok());
        FE_CHECK_EQ(lpf.local_in_flight(), 0U);

        // GPT P1-11: absorb_flux moving slot away and back resets sink_claim_confirmed & in_flight
        auto lease_c = lpf.try_acquire_slot(1002LL);
        FE_CHECK(lease_c.ok());
        const SlotGen gen_n2 = next_ballot_above(lease_c.value.slot_gen, 2U);
        FE_CHECK(lpf.absorb_flux(PermitFluxRecord{1U, 2U, 0U, gen_n2, 1U, 1U}).ok());
        FE_CHECK_EQ(lpf.local_in_flight(), 0U);
        const SlotGen gen_n1_back = next_ballot_above(gen_n2, 1U);
        FE_CHECK(lpf.absorb_flux(PermitFluxRecord{2U, 1U, 0U, gen_n1_back, 2U, 2U}).ok());
        // Must require fresh confirm_slot_claim before local acquire
        FE_CHECK_EQ(lpf.local_available(), 0U);
        FE_CHECK(lpf.confirm_slot_claim(0U, gen_n1_back).ok());
        FE_CHECK_EQ(lpf.local_available(), 1U);
    }

    // GPT P1-12: Thread-safe concurrent acquire/release under ASan/UBSan
    {
        PermitField mt_pf(PermitFieldConfig{1U, 8U, 5000LL, {1U}});
        for (const auto& r : mt_pf.snapshot_flux_records()) {
            FE_CHECK(mt_pf.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
        }
        std::atomic<int> failures{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int i = 0; i < 200; ++i) {
                    auto l = mt_pf.try_acquire_slot(static_cast<UtcMs>(1000 + t * 1000 + i));
                    if (l.ok()) {
                        if (!mt_pf.release_slot(l.value).ok()) {
                            failures.fetch_add(1);
                        }
                    }
                    (void)mt_pf.snapshot_flux_records();
                }
            });
        }
        for (auto& w : workers) {
            w.join();
        }
        FE_CHECK_EQ(failures.load(), 0);
        FE_CHECK_EQ(mt_pf.conserved_total(), 8U);
        FE_CHECK_EQ(mt_pf.local_available(), 8U);
        FE_CHECK_EQ(mt_pf.local_in_flight(), 0U);
    }

    FE_CHECK_EQ(pf1.update_demand(PermitDemand{kInvalidNodeId, 1U, 1U}).code,
                StatusCode::InvalidArgument);
}

// ============================================================================
// Group 5: sink_interface (InMemoryLinearizableSink)
// ============================================================================

void test_sink_interface_fencing_inflight_and_concurrency() {
    InMemoryLinearizableSink sink;

    // Reject kInvalidNodeId (0) and out-of-range node IDs
    FE_CHECK_EQ(sink.try_claim_slot(0U, make_slot_gen(0U, 0U), kInvalidNodeId).status.code,
                StatusCode::InvalidArgument);
    FE_CHECK_EQ(sink.try_claim_slot(0U, make_slot_gen(1U, 1U), 2U).status.code,
                StatusCode::InvalidArgument);

    // Claim slot 0 and slot 1 for node 1
    const SlotGen s0_n1 = make_slot_gen(0U, 1U);
    const SlotGen s1_n1 = make_slot_gen(0U, 1U);
    FE_CHECK(sink.try_claim_slot(0U, s0_n1, 1U).status.ok());
    FE_CHECK(sink.try_claim_slot(0U, s0_n1, 1U).status.ok());  // idempotent repeat
    FE_CHECK(sink.try_claim_slot(1U, s1_n1, 1U).status.ok());

    // Deterministic single-threaded in-flight race via begin_execute / complete_execute
    TaskRecord t1{10U, 1U, 501U, 0U, 100U, ChannelKind::Immediate, 0U, {1U}};
    SinkFenceToken fence_b100_n1{1U, make_epoch_gen(1U, 1U), 100U, 0U, s0_n1};

    // Predecessor barrier: seq=2 rejected before seq=1 settles
    TaskRecord t2{10U, 2U, 502U, 0U, 100U, ChannelKind::Immediate, 0U, {2U}};
    FE_CHECK_EQ(sink.try_execute(t2, fence_b100_n1, 1000LL).status.code,
                StatusCode::PredecessorUnsettled);

    // Begin execution on slot 0
    FE_CHECK(sink.begin_execute(t1, fence_b100_n1, 1000LL).status.ok());

    // While t1 is in-flight:
    // 1. Concurrent try_revoke on t1 MUST fail with InFlightConflict
    RevokeTombstoneRecord rv1{10U, 1U, 501U, 100U, 1001LL, RevokeReason::ExplicitCancel};
    FE_CHECK_EQ(sink.try_revoke(rv1, fence_b100_n1, 1001LL).status.code,
                StatusCode::InFlightConflict);

    // 2. Concurrent try_claim_slot takeover on slot 0 MUST fail with InFlightConflict
    const SlotGen s0_n2 = next_ballot_above(s0_n1, 2U);
    auto claim_busy = sink.try_claim_slot(0U, s0_n2, 2U);
    FE_CHECK_EQ(claim_busy.status.code, StatusCode::InFlightConflict);
    FE_CHECK(claim_busy.slot_busy_in_flight);

    // 3. Unrelated slot 1 and unrelated bucket 200 are NOT blocked (zero global drain!)
    TaskRecord other_bucket{20U, 1U, 601U, 0U, 200U, ChannelKind::Immediate, 0U, {9U}};
    SinkFenceToken fence_b200_n1{1U, make_epoch_gen(1U, 1U), 200U, 1U, s1_n1};
    auto exec_other = sink.try_execute(other_bucket, fence_b200_n1, 1002LL);
    FE_CHECK(exec_other.status.ok());
    FE_CHECK_EQ(exec_other.terminal_outcome, TerminalOutcome::Executed);

    // Complete t1 execution
    auto done1 = sink.complete_execute(t1, fence_b100_n1);
    FE_CHECK(done1.status.ok());
    FE_CHECK_EQ(done1.terminal_outcome, TerminalOutcome::Executed);
    FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Executed);

    // After execution, revoke MUST fail with ConflictExecuted
    auto rev_after = sink.try_revoke(rv1, fence_b100_n1, 1005LL);
    FE_CHECK_EQ(rev_after.status.code, StatusCode::ConflictExecuted);
    FE_CHECK_EQ(rev_after.terminal_outcome, TerminalOutcome::Executed);

    // Now slot 0 takeover to node 2 succeeds
    FE_CHECK(sink.try_claim_slot(0U, s0_n2, 2U).status.ok());

    // Per-bucket fencing: node 2 takes bucket 100 at higher epoch; stale node 1 rejected on bucket 100
    // while node 1 can STILL execute on unrelated bucket 200!
    SinkFenceToken fence_b100_n2{2U, next_ballot_above(fence_b100_n1.owner_gen, 2U), 100U, 0U, s0_n2};
    RevokeTombstoneRecord rv2{10U, 2U, 502U, 100U, 1010LL, RevokeReason::ExplicitCancel};
    auto rev2_res = sink.try_revoke(rv2, fence_b100_n2, 1010LL);
    FE_CHECK(rev2_res.status.ok());
    FE_CHECK_EQ(rev2_res.terminal_outcome, TerminalOutcome::Revoked);

    // Executing revoked t2 returns ConflictRevoked
    FE_CHECK_EQ(sink.try_execute(t2, fence_b100_n2, 1011LL).status.code,
                StatusCode::ConflictRevoked);

    // Stale node 1 on bucket 100 returns StaleGeneration
    TaskRecord t3{10U, 3U, 503U, 0U, 100U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK_EQ(sink.try_execute(t3, fence_b100_n1, 1012LL).status.code,
                StatusCode::StaleGeneration);

    // Node 1 on bucket 200 STILL succeeds (per-bucket isolation!)
    TaskRecord b200_seq2{20U, 2U, 602U, 0U, 200U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK(sink.try_execute(b200_seq2, fence_b200_n1, 1013LL).status.ok());

    // Multi-threaded in-flight race using set_in_flight_hook
    std::atomic<bool> saw_revoke_conflict{false};
    std::atomic<bool> saw_slot_conflict{false};
    const SlotGen s0_n3 = next_ballot_above(s0_n2, 3U);
    TaskRecord t3_exec{10U, 3U, 503U, 0U, 100U, ChannelKind::Immediate, 0U, {3U}};
    sink.set_in_flight_hook([&](const TaskRecord& active_task, const SinkFenceToken& active_fence) {
        std::thread racer([&]() {
            RevokeTombstoneRecord rv{active_task.entity_id, active_task.seq, active_task.task_id,
                                     active_task.due_bucket, 2000LL, RevokeReason::ExplicitCancel};
            if (sink.try_revoke(rv, active_fence, 2000LL).status.code == StatusCode::InFlightConflict) {
                saw_revoke_conflict.store(true);
            }
            if (sink.try_claim_slot(active_fence.permit_slot_id, s0_n3, 3U).status.code ==
                StatusCode::InFlightConflict) {
                saw_slot_conflict.store(true);
            }
        });
        racer.join();
    });
    auto mt_res = sink.try_execute(t3_exec, fence_b100_n2, 2000LL);
    sink.set_in_flight_hook({});
    FE_CHECK(mt_res.status.ok());
    FE_CHECK(saw_revoke_conflict.load());
    FE_CHECK(saw_slot_conflict.load());

    // Advance GC watermark to 100 -> reclaims bucket 100 gen and blocks bucket <= 100
    FE_CHECK(sink.advance_gc_watermark(100U, fence_b100_n2.owner_gen).ok());
    FE_CHECK_EQ(sink.query_gc_watermark().value, 100U);
    FE_CHECK_EQ(sink.query_bucket_gen(100U).value, 0U);
    FE_CHECK(sink.query_bucket_gen(200U).value > 0U);
    TaskRecord below_gc{10U, 4U, 504U, 0U, 100U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK_EQ(sink.try_execute(below_gc, fence_b100_n2, 3000LL).status.code,
                StatusCode::BelowGcWatermark);

    // Group 5b: Red-team Sink regressions (GPT P0-5 fence bump before early returns, GPT P1-14 in-flight GC guard)
    {
        InMemoryLinearizableSink s2;
        const SlotGen sg1 = make_slot_gen(0U, 1U);
        const SlotGen sg2 = make_slot_gen(0U, 2U);
        FE_CHECK(s2.try_claim_slot(0U, sg1, 1U).status.ok());
        FE_CHECK(s2.try_claim_slot(1U, sg2, 2U).status.ok());

        // Node 1 establishes bucket 150 at gen (1,1) with task seq=1
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        const EpochGen g2 = next_ballot_above(g1, 2U);
        SinkFenceToken f_n1{1U, g1, 150U, 0U, sg1};
        SinkFenceToken f_n2{2U, g2, 150U, 1U, sg2};

        TaskRecord t_seq1{50U, 1U, 5001U, 0U, 150U, ChannelKind::Immediate, 0U, {}};
        TaskRecord t_seq3{50U, 3U, 5003U, 0U, 150U, ChannelKind::Immediate, 0U, {}};
        FE_CHECK(s2.try_execute(t_seq1, f_n1, 1000LL).status.ok());

        // Node 2 sends try_execute(seq=3) -> fails with PredecessorUnsettled, BUT MUST still bump bucket 150 fence to g2!
        FE_CHECK_EQ(s2.try_execute(t_seq3, f_n2, 1001LL).status.code, StatusCode::PredecessorUnsettled);
        FE_CHECK_EQ(s2.query_bucket_gen(150U).value, g2);
        // Stale Node 1 on bucket 150 is now immediately fenced!
        TaskRecord t_seq2{50U, 2U, 5002U, 0U, 150U, ChannelKind::Immediate, 0U, {}};
        FE_CHECK_EQ(s2.try_execute(t_seq2, f_n1, 1002LL).status.code, StatusCode::StaleGeneration);

        // Same for try_revoke returning ConflictExecuted with higher epoch g3: must bump bucket fence!
        const EpochGen g3 = next_ballot_above(g2, 3U);
        SinkFenceToken f_n3{3U, g3, 150U, 0U, 0U};
        RevokeTombstoneRecord rv_done{50U, 1U, 5001U, 150U, 1003LL, RevokeReason::ExplicitCancel};
        FE_CHECK_EQ(s2.try_revoke(rv_done, f_n3, 1003LL).status.code, StatusCode::ConflictExecuted);
        FE_CHECK_EQ(s2.query_bucket_gen(150U).value, g3);

        // GPT P1-14: advance_gc_watermark rejects advancing across an in-flight bucket
        TaskRecord t_inf{51U, 1U, 5101U, 0U, 160U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken f_inf{2U, g2, 160U, 1U, sg2};
        FE_CHECK(s2.begin_execute(t_inf, f_inf, 1010LL).status.ok());
        FE_CHECK_EQ(s2.advance_gc_watermark(160U, g3).code, StatusCode::InFlightConflict);
        FE_CHECK_EQ(s2.query_gc_watermark().value, 0U);
        FE_CHECK(s2.complete_execute(t_inf, f_inf).status.ok());
        FE_CHECK(s2.advance_gc_watermark(160U, g3).ok());
        FE_CHECK_EQ(s2.query_gc_watermark().value, 160U);
    }
}

// ============================================================================
// Group 6: sync_protocol
// ============================================================================

class SpyStorageBackend final : public StorageBackend {
public:
    bool fail_sync{false};
    int append_calls{0};
    int sync_calls{0};
    std::vector<std::string> call_log{};

    Status append_slab(const FieldSlab&) override {
        ++append_calls;
        call_log.emplace_back("append");
        return Status::Ok();
    }

    Status flush_and_sync() override {
        ++sync_calls;
        call_log.emplace_back("sync");
        if (fail_sync) {
            return Status::Error(StatusCode::IoError);
        }
        return Status::Ok();
    }

    Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override {
        return {{}, Status::Ok()};
    }

    Result<std::vector<FieldSlab>> scan_segment(SegmentId) const override {
        return {{}, Status::Ok()};
    }

    Result<StorageRecoveryReport> recover(const std::function<Status(const FieldSlab&)>&) override {
        return {{}, Status::Ok()};
    }

    Status reabsorb_and_unlink(SegmentId, std::optional<FieldSlab>) override {
        return Status::Ok();
    }

    bool requires_cold_start_observer_guard() const noexcept override {
        return true;
    }
};

void test_sync_protocol_auth_replay_frag_fsync_and_observer() {
    // ReplayWindowState direct tests (1024-bit sliding window, GPT P1-5)
    ReplayWindowState rw{};
    FE_CHECK(!rw.accept(0U, 1U));  // boot_id 0 invalid
    FE_CHECK(!rw.accept(1U, 0U));  // seq 0 invalid
    FE_CHECK(rw.accept(1U, 10U));
    FE_CHECK(!rw.accept(1U, 10U));   // duplicate
    FE_CHECK(rw.accept(1U, 5U));     // out-of-order within window
    FE_CHECK(!rw.accept(1U, 5U));    // duplicate out-of-order
    FE_CHECK(rw.accept(1U, 2000U));  // jump forward beyond 1024
    FE_CHECK(!rw.accept(1U, 976U));  // >= 1024 behind highest_seq (2000 - 976 = 1024)
    FE_CHECK(rw.accept(1U, 977U));   // 1023 behind highest_seq -> valid once
    FE_CHECK(!rw.accept(1U, 977U));  // duplicate
    FE_CHECK(rw.accept(1U, 1500U));  // mid-window across word boundaries
    FE_CHECK(!rw.accept(1U, 1500U)); // duplicate mid-window
    FE_CHECK(!rw.accept(0U, 1U));    // invalid boot
    FE_CHECK(rw.accept(2U, 1U));     // sender restart (boot_id=2) resets window
    FE_CHECK(!rw.accept(1U, 9999U)); // old boot_id rejected

    // Setup sender (node 1) and receiver (node 2) with small MTU to force multi-fragmentation
    SyncProtocolConfig cfg1{};
    cfg1.local_node_id = 1U;
    cfg1.local_boot_id = 10U;
    cfg1.shared_hmac_key = test_hmac_key();
    cfg1.max_udp_payload_bytes = 96U;  // force multiple fragments

    SyncProtocolConfig cfg2 = cfg1;
    cfg2.local_node_id = 2U;
    cfg2.local_boot_id = 20U;

    SyncCoordinator coord1(cfg1, /*start_as_observer=*/true);
    SyncCoordinator coord2(cfg2, /*start_as_observer=*/true);

    // Cold-Start Observer Guard blocks outbound writes until bootstrapped
    FE_CHECK_EQ(coord1.role_state(), NodeRoleState::ColdStartObserver);
    FE_CHECK(!coord1.can_participate_in_writes());

    SpyStorageBackend spy;
    FieldSlab big_slab = make_base_slab(1U, HorizonLane::Near, 1U, 5000LL);
    big_slab.records.emplace_back(
        TaskRecord{1U, 1U, 100U, 0U, 10U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(350U, 0x5AU)});

    FE_CHECK_EQ(coord1.prepare_durable_outbound(spy, big_slab, UdpMessageKind::SlabChunk).status.code,
                StatusCode::ObserverColdStart);
    FE_CHECK_EQ(spy.append_calls, 0);

    // Explicit initial cluster bring-up transitions node 1 & 2 to ActiveParticipant
    FE_CHECK(coord1.bootstrap_initial_cluster(0U).ok());
    FE_CHECK(coord2.bootstrap_initial_cluster(0U).ok());
    FE_CHECK(coord1.can_participate_in_writes());

    // Verify fsync-before-send fails closed when flush_and_sync returns IoError
    spy.fail_sync = true;
    auto fail_out = coord1.prepare_durable_outbound(spy, big_slab, UdpMessageKind::SlabChunk);
    FE_CHECK_EQ(fail_out.status.code, StatusCode::IoError);
    FE_CHECK(fail_out.value.empty());
    FE_CHECK_EQ(spy.call_log.size(), 2U);
    FE_CHECK_EQ(spy.call_log[0], std::string("append"));
    FE_CHECK_EQ(spy.call_log[1], std::string("sync"));

    // Successful fsync-before-send emits >= 4 authenticated fragments
    spy.fail_sync = false;
    spy.call_log.clear();
    auto frames_res = coord1.prepare_durable_outbound(spy, big_slab, UdpMessageKind::SlabChunk);
    FE_CHECK(frames_res.ok());
    FE_CHECK(frames_res.value.size() >= 4U);
    FE_CHECK_EQ(spy.call_log.size(), 2U);
    FE_CHECK_EQ(spy.call_log[0], std::string("append"));
    FE_CHECK_EQ(spy.call_log[1], std::string("sync"));

    // Tampered frame MUST fail HMAC BEFORE touching ReplayWindowState!
    auto tampered = frames_res.value[0];
    tampered.back() ^= 0x01U;
    FE_CHECK_EQ(coord2.receive_authenticated_slab_datagram(tampered, 5001LL).status.code,
                StatusCode::AuthFailed);

    // Deliver genuine fragments out of order (including fragment 0 which must NOT have been poisoned)
    std::optional<FieldSlab> assembled;
    for (std::size_t idx = frames_res.value.size(); idx > 0U; --idx) {
        auto r = coord2.receive_authenticated_slab_datagram(frames_res.value[idx - 1U], 5002LL);
        FE_CHECK(r.ok());
        if (idx > 1U) {
            FE_CHECK(!r.value.has_value());
        } else {
            FE_CHECK(r.value.has_value());
            assembled = std::move(r.value);
        }
    }
    FE_CHECK(assembled.has_value());
    FE_CHECK(encode_checked(*assembled) == encode_checked(big_slab));

    // Replaying any fragment MUST be rejected with ReplayDetected
    FE_CHECK_EQ(coord2.receive_authenticated_slab_datagram(frames_res.value[0], 5003LL).status.code,
                StatusCode::ReplayDetected);

    // FragmentReassemblyTable cap + expiration checks
    FragmentReassemblyConfig tiny_rcfg{};
    tiny_rcfg.max_in_flight_slabs = 1U;
    tiny_rcfg.max_total_buffered_bytes = 128U;
    tiny_rcfg.reassembly_timeout_ms = 1000LL;
    FragmentReassemblyTable rtab(tiny_rcfg);
    DecodedUdpFrame f1{};
    f1.header.sender_node_id = 1U;
    f1.header.sender_boot_id = 1U;
    f1.header.slab_id = 1U;
    f1.header.frag_idx = 0U;
    f1.header.frag_count = 2U;
    f1.header.total_payload_len = 100U;
    f1.header.payload_bytes = 50U;
    f1.payload.assign(50U, 0x11U);
    FE_CHECK(rtab.insert_verified_fragment(f1, 1000LL).ok());
    FE_CHECK_EQ(rtab.active_entries(), 1U);

    DecodedUdpFrame f2 = f1;
    f2.header.slab_id = 2U;
    FE_CHECK_EQ(rtab.insert_verified_fragment(f2, 1000LL).status.code,
                StatusCode::FragmentBufferFull);
    FE_CHECK_EQ(rtab.evict_expired(2000LL), 1U);
    FE_CHECK_EQ(rtab.active_entries(), 0U);
    FE_CHECK_EQ(rtab.buffered_bytes(), 0U);

    // Mass-1 hysteresis (+2)
    FE_CHECK(!coord1.should_rebalance(5U, 4U));
    FE_CHECK(!coord1.should_rebalance(5U, 5U));
    FE_CHECK(coord1.should_rebalance(6U, 4U));

    // Peer health timeouts + contiguous global GC watermark (GPT Test Gap 6: TakingOver holds GC until confirm_peer_fenced)
    StateField local_sf;
    FE_CHECK(local_sf.submit_task(TaskRecord{1U, 1U, 1U, 0U, 50U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());

    // Empty peer set & empty membership MUST return nullopt (cannot blindly advance GC!)
    FE_CHECK(!coord1.compute_contiguous_gc_watermark(local_sf, 100U).has_value());

    coord1.record_peer_heartbeat(2U, 1000LL);
    coord1.record_peer_heartbeat(3U, 1000LL);
    // Neither peer has reported unsettled bound yet -> cannot advance GC watermark!
    FE_CHECK(!coord1.compute_contiguous_gc_watermark(local_sf, 100U).has_value());

    coord1.record_peer_unsettled_bound(2U, 40U, 1000LL);
    coord1.record_peer_unsettled_bound(3U, 60U, 1000LL);
    // Global min unsettled = min(50, 40, 60) = 40 -> contiguous GC watermark = 39
    FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(local_sf, 100U).value_or(0U), 39U);

    // Peer 2 goes silent while peer 3 stays Alive -> peer 2 becomes Suspect at +800ms, TakingOver at +2000ms
    coord1.record_peer_heartbeat(3U, 1500LL);
    coord1.evaluate_peer_timeouts(1800LL);
    FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::Suspect);
    FE_CHECK_EQ(coord1.peer_health(3U), PeerHealthState::Alive);
    coord1.record_peer_heartbeat(3U, 2500LL);
    coord1.evaluate_peer_timeouts(3000LL);
    FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::TakingOver);
    FE_CHECK_EQ(coord1.peer_health(3U), PeerHealthState::Alive);

    // While peer 2 is TakingOver, GC watermark MUST remain held at 39 (GPT Test Gap 6)!
    FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(local_sf, 100U).value_or(0U), 39U);

    // Only after explicit sink-confirmed confirm_peer_fenced(2U) does peer 2 become Fenced and GC advance to 49
    FE_CHECK(coord1.confirm_peer_fenced(2U).ok());
    FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::Fenced);
    FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(local_sf, 100U).value_or(0U), 49U);

    // Cold-Start Observer Guard 7-component snapshot validation & atomic absorption (GPT Test Gap 7)
    SyncProtocolConfig cfg3 = cfg1;
    cfg3.local_node_id = 3U;
    SyncCoordinator coord3(cfg3, /*start_as_observer=*/true);
    StateField sf3;
    PermitField pf3(PermitFieldConfig{3U, 4U, 5000LL, {1U, 2U, 3U}});

    ObserverBootstrapSnapshot snap{};
    snap.verified_from_cluster_and_sink = false;
    FE_CHECK_EQ(coord3.complete_observer_bootstrap(snap, sf3, pf3).code,
                StatusCode::ObserverColdStart);

    snap.verified_from_cluster_and_sink = true;
    snap.observed_epoch_gen = make_epoch_gen(5U, 1U);
    snap.observed_gc_watermark = 30U;
    snap.unsettled_tasks.push_back(TaskRecord{7U, 2U, 702U, 11U, 45U, ChannelKind::Delayed, 2U, {9U}});
    snap.unsettled_revokes.push_back(
        RevokeTombstoneRecord{7U, 1U, 701U, 44U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 11U});
    snap.active_coalesce_watermarks.push_back(CoalesceWatermarkRecord{7U, 11U, 2U, 2U, 702U});
    snap.known_seq_vector.push_back(EntityKnownSeq{7U, 9U});
    snap.active_cursors.push_back(EntityCursorRecord{7U, 0U, false, 0LL, 0LL});
    snap.bucket_leases.push_back(
        OwnershipLeaseRecord{45U, 1U, make_epoch_gen(5U, 1U), {{7U, 5U}}});
    // Partial permit_flux_ledger (only 1 of 4 slots!) MUST fail atomically with zero StateField mutation!
    snap.permit_flux_ledger.push_back(
        PermitFluxRecord{1U, 3U, 0U, make_slot_gen(3U, 3U), 2U, 4U});
    FE_CHECK_EQ(coord3.complete_observer_bootstrap(snap, sf3, pf3).code,
                StatusCode::InvalidArgument);
    FE_CHECK(!coord3.can_participate_in_writes());
    FE_CHECK(sf3.unsettled_tasks().empty());
    FE_CHECK(sf3.unsettled_revokes().empty());
    FE_CHECK(sf3.all_bucket_leases().empty());

    // Now supply complete permit ledger covering all slots [0..3]
    snap.permit_flux_ledger.push_back(
        PermitFluxRecord{1U, 1U, 1U, make_slot_gen(1U, 1U), 1U, 1U});
    snap.permit_flux_ledger.push_back(
        PermitFluxRecord{2U, 2U, 2U, make_slot_gen(1U, 2U), 1U, 1U});
    snap.permit_flux_ledger.push_back(
        PermitFluxRecord{1U, 1U, 3U, make_slot_gen(1U, 1U), 1U, 1U});

    FE_CHECK(coord3.complete_observer_bootstrap(snap, sf3, pf3).ok());
    FE_CHECK(coord3.can_participate_in_writes());
    FE_CHECK_EQ(sf3.confirmed_gc_watermark(), 30U);
    FE_CHECK_EQ(sf3.unsettled_tasks().size(), 1U);
    FE_CHECK_EQ(sf3.unsettled_revokes().size(), 1U);
    FE_CHECK_EQ(sf3.active_coalesce_watermarks().size(), 1U);
    FE_CHECK(coord3.lease_for(45U).has_value());
    FE_CHECK_EQ(coord3.lease_for(45U)->epoch_gen, make_epoch_gen(5U, 1U));
    // Verify known_seq_vector max(9, 5) == 9 preserved in StateField!
    bool found_kseq_9 = false;
    for (const auto& kv : sf3.known_seq_vector()) {
        if (kv.entity_id == 7U && kv.known_seq == 9U) {
            found_kseq_9 = true;
        }
    }
    FE_CHECK(found_kseq_9);

    // W1983 P0-2: Constructor ALWAYS starts in ColdStartObserver even with start_as_observer=false!
    SyncCoordinator coord_disk(cfg3, /*start_as_observer=*/false);
    FE_CHECK_EQ(coord_disk.role_state(), NodeRoleState::ColdStartObserver);
    FE_CHECK(!coord_disk.can_participate_in_writes());
    // Empty StateField restore_recovered_state rejected cleanly
    StateField empty_sf;
    FE_CHECK_EQ(coord_disk.restore_recovered_state(empty_sf, 0U).code, StatusCode::ObserverColdStart);
    // Non-empty recovered state promotes to ActiveParticipant
    FE_CHECK(coord_disk.restore_recovered_state(sf3, 30U).ok());
    FE_CHECK(coord_disk.can_participate_in_writes());
    FE_CHECK(coord_disk.lease_for(45U).has_value());
    FE_CHECK_EQ(coord_disk.lease_for(45U)->epoch_gen, make_epoch_gen(5U, 1U));

    // Group 6b: Red-team SyncCoordinator regressions:
    // (a) cluster_members GC hold, (b) peer_sealed_bucket cap, (c) Fenced peer rejoin on newer boot_id
    //     & old boot_id rejection, (d) local_boot_id == 0 rejection, (e) build_fence_handoff GC filter
    //     & ballot overflow guard
    {
        SyncProtocolConfig cfg_m = cfg1;
        cfg_m.local_node_id = 1U;
        cfg_m.local_boot_id = 10U;
        cfg_m.cluster_members = {1U, 2U, 3U};
        SyncCoordinator cm(cfg_m, true);
        FE_CHECK(cm.bootstrap_initial_cluster(0U).ok());

        StateField msf;
        FE_CHECK(msf.submit_task(TaskRecord{1U, 1U, 1U, 0U, 80U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
        // Member 2 and 3 have not reported yet -> GC MUST stay nullopt
        FE_CHECK(!cm.compute_contiguous_gc_watermark(msf, 100U).has_value());

        // Report with peer_sealed_bucket cap (GPT P0-3)
        cm.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 1U, 35U, 70U, 1000LL});
        cm.record_peer_unsettled_bound(3U, PeerUnsettledBoundReport{30U, 1U, 90U, 75U, 1000LL});
        // min(80, 70, 75) - 1 = 69, capped by peer 2's peer_sealed_bucket = 35 -> 35!
        FE_CHECK_EQ(cm.compute_contiguous_gc_watermark(msf, 100U).value_or(0U), 35U);

        // Fence peer 2 and test old-boot rejection vs new-boot rejoin (GPT P1-3)
        SyncProtocolConfig cfg_p2_old = cfg1;
        cfg_p2_old.local_node_id = 2U;
        cfg_p2_old.local_boot_id = 20U;
        SyncCoordinator p2_old(cfg_p2_old, true);
        FE_CHECK(p2_old.bootstrap_initial_cluster(0U).ok());

        SpyStorageBackend p2_spy;
        FieldSlab p2_slab = make_base_slab(2U, HorizonLane::Near, 1U, 1100LL);
        p2_slab.records.emplace_back(TaskRecord{2U, 1U, 201U, 0U, 85U, ChannelKind::Immediate, 0U, {}});
        auto old_frames = p2_old.prepare_durable_outbound(p2_spy, p2_slab, UdpMessageKind::SlabChunk);
        FE_CHECK(old_frames.ok());
        // Deliver frame 0 while alive so cm records peer 2's boot_id = 20
        FE_CHECK(cm.receive_authenticated_slab_datagram(old_frames.value[0], 1100LL).ok());

        // Timeout -> TakingOver -> confirm_peer_fenced(2)
        cm.record_peer_heartbeat(3U, 4000LL);
        cm.evaluate_peer_timeouts(4000LL);
        FE_CHECK_EQ(cm.peer_health(2U), PeerHealthState::TakingOver);
        FE_CHECK(cm.confirm_peer_fenced(2U).ok());
        FE_CHECK_EQ(cm.peer_health(2U), PeerHealthState::Fenced);

        // Old boot_id = 20 datagram from Fenced peer 2 MUST be rejected with StaleGeneration
        auto old_frames2 = p2_old.prepare_durable_outbound(p2_spy, p2_slab, UdpMessageKind::SlabChunk);
        FE_CHECK(old_frames2.ok());
        FE_CHECK_EQ(cm.receive_authenticated_slab_datagram(old_frames2.value[0], 4100LL).status.code,
                    StatusCode::StaleGeneration);

        // Rejoined peer 2 with strictly newer boot_id = 21 re-admits to Alive and clears stale bound!
        SyncProtocolConfig cfg_p2_new = cfg_p2_old;
        cfg_p2_new.local_boot_id = 21U;
        SyncCoordinator p2_new(cfg_p2_new, true);
        FE_CHECK(p2_new.bootstrap_initial_cluster(0U).ok());
        auto new_frames = p2_new.prepare_durable_outbound(p2_spy, p2_slab, UdpMessageKind::SlabChunk);
        FE_CHECK(new_frames.ok());
        for (const auto& fr : new_frames.value) {
            FE_CHECK(cm.receive_authenticated_slab_datagram(fr, 4200LL).ok());
        }
        FE_CHECK_EQ(cm.peer_health(2U), PeerHealthState::Alive);
        // Because peer 2's stale bound was cleared on rejoin, GC is held until peer 2 reports anew
        FE_CHECK(!cm.compute_contiguous_gc_watermark(msf, 100U).has_value());

        // GPT P1-2: local_boot_id == 0 rejected by prepare_durable_outbound before touching storage
        SyncProtocolConfig cfg_zero_boot = cfg1;
        cfg_zero_boot.local_boot_id = 0U;
        SyncCoordinator cz(cfg_zero_boot, true);
        FE_CHECK(cz.bootstrap_initial_cluster(0U).ok());
        SpyStorageBackend zero_spy;
        FE_CHECK_EQ(cz.prepare_durable_outbound(zero_spy, p2_slab, UdpMessageKind::SlabChunk).status.code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(zero_spy.append_calls, 0);

        // GPT P1-6: build_fence_handoff skips buckets <= confirmed_gc_watermark & ballot overflow check
        FE_CHECK(!can_advance_ballot(make_epoch_gen(kMaxBallotRound, 1U)));
        FE_CHECK(can_advance_ballot(make_epoch_gen(kMaxBallotRound - 1U, 1U)));
        msf.set_confirmed_gc_watermark(25U);
        auto ho = cm.build_fence_handoff(2U, {20U, 25U, 30U}, msf);
        FE_CHECK_EQ(ho.size(), 1U);
        FE_CHECK_EQ(ho[0].bucket_id, 30U);
    }
}

// ============================================================================
// Group 7: End-to-End 3-Node Integration + Failover + Cold Restart
// ============================================================================

struct NodeInstance {
    NodeId id;
    std::unique_ptr<ScopedTempDir> dir;
    std::unique_ptr<StorageBackend> storage;
    StateField state;
    PermitField permits;
    SyncCoordinator sync;

    NodeInstance(NodeId node_id,
                 uint64_t boot_id,
                 const std::array<uint8_t, 32U>& hmac_key,
                 bool use_disk)
        : id(node_id),
          dir(use_disk ? std::make_unique<ScopedTempDir>("fe_e2e_n" + std::to_string(node_id))
                       : nullptr),
          storage(use_disk
                      ? std::unique_ptr<StorageBackend>(std::make_unique<SlabFileBackend>(
                            SlabFileBackendConfig{dir->str(), 300000LL, 16U * 1024U, true, 64U, 1000LL}))
                      : std::unique_ptr<StorageBackend>(std::make_unique<InMemoryBackend>())),
          state(StateFieldConfig{1000LL, 250LL, 5000LL, 10000U}),
          permits(PermitFieldConfig{node_id, 6U, 5000LL, {1U, 2U, 3U}}),
          sync(SyncProtocolConfig{node_id, boot_id, hmac_key, 200LL, 800LL, 2000LL, 2U, 512U, {}},
               /*start_as_observer=*/true) {}
};

void replicate_slab(NodeInstance& src,
                    const FieldSlab& slab,
                    std::vector<NodeInstance*> receivers,
                    UtcMs now_ms) {
    auto frames = src.sync.prepare_durable_outbound(*src.storage, slab, UdpMessageKind::SlabChunk);
    FE_CHECK(frames.ok());
    for (NodeInstance* dst : receivers) {
        std::optional<FieldSlab> received;
        for (const auto& frame : frames.value) {
            auto r = dst->sync.receive_authenticated_slab_datagram(frame, now_ms);
            FE_CHECK(r.ok());
            if (r.value.has_value()) {
                received = std::move(r.value);
            }
        }
        FE_CHECK(received.has_value());
        // GPT Test Gap 8: Persist replicated slabs to receiver's storage backend before state absorption
        FE_CHECK(dst->storage->append_slab(*received).ok());
        FE_CHECK(dst->storage->flush_and_sync().ok());
        FE_CHECK(dst->state.join_slab(*received).ok());
        FE_CHECK(dst->sync.absorb_slab_leases(*received).ok());
        for (const auto& rec : received->records) {
            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                FE_CHECK(dst->permits.absorb_flux(*pf).ok());
            }
        }
    }
}

void test_end_to_end_three_node_failover_and_cold_restart() {
    const auto key = test_hmac_key();
    InMemoryLinearizableSink sink;

    NodeInstance n1(1U, 1U, key, /*use_disk=*/true);
    NodeInstance n2(2U, 1U, key, /*use_disk=*/true);
    NodeInstance n3(3U, 1U, key, /*use_disk=*/true);

    FE_CHECK(n1.sync.bootstrap_initial_cluster(0U).ok());
    FE_CHECK(n2.sync.bootstrap_initial_cluster(0U).ok());
    FE_CHECK(n3.sync.bootstrap_initial_cluster(0U).ok());

    // Confirm initial permit slot claims on shared linearizable sink
    for (NodeInstance* node : {&n1, &n2, &n3}) {
        for (const auto& pf : node->permits.snapshot_flux_records()) {
            if (pf.to_node_id == node->id) {
                FE_CHECK(sink.try_claim_slot(pf.slot_id, pf.slot_gen, node->id).status.ok());
                FE_CHECK(node->permits.confirm_slot_claim(pf.slot_id, pf.slot_gen).ok());
            }
        }
    }

    // Assign bucket 10 -> node 1, bucket 20 -> node 3, active future bucket 30 -> node 1
    FieldSlab lease_slab = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
    lease_slab.records.emplace_back(OwnershipLeaseRecord{10U, 1U, make_epoch_gen(1U, 1U), {}});
    lease_slab.records.emplace_back(OwnershipLeaseRecord{20U, 3U, make_epoch_gen(1U, 3U), {}});
    lease_slab.records.emplace_back(OwnershipLeaseRecord{30U, 1U, make_epoch_gen(1U, 1U), {}});
    FE_CHECK(n1.state.join_slab(lease_slab).ok());
    FE_CHECK(n1.sync.absorb_slab_leases(lease_slab).ok());
    replicate_slab(n1, lease_slab, {&n2, &n3}, 1000LL);

    // Node 1 submits coalesced tasks (seq=1 cv=1, seq=2 cv=2) in bucket 10; node 3 submits task in bucket 20
    TaskRecord e1_t1{100U, 1U, 1001U, 5U, 10U, ChannelKind::Delayed, 1U, {1U}};
    TaskRecord e1_t2{100U, 2U, 1002U, 5U, 10U, ChannelKind::Delayed, 2U, {2U}};
    TaskRecord e2_t1{200U, 1U, 2001U, 0U, 20U, ChannelKind::Delayed, 0U, {3U}};
    FE_CHECK(n1.state.submit_task(e1_t1, 1000LL).ok());
    FE_CHECK(n1.state.submit_task(e1_t2, 1001LL).ok());
    FieldSlab n1_work = make_base_slab(1U, HorizonLane::Near, 2U, 1002LL);
    n1_work.records.emplace_back(e1_t1);
    n1_work.records.emplace_back(e1_t2);
    replicate_slab(n1, n1_work, {&n2, &n3}, 1002LL);

    FE_CHECK(n3.state.submit_task(e2_t1, 1005LL).ok());
    FieldSlab n3_work = make_base_slab(3U, HorizonLane::Near, 1U, 1005LL);
    n3_work.records.emplace_back(e2_t1);
    replicate_slab(n3, n3_work, {&n1, &n2}, 1005LL);

    // Node 1 settles bucket 10 at now=11300ms (past 11000 + 250ms skew margin):
    // first settle SupersededByCoalesce revoke on seq=1, then execute seq=2.
    auto revs = n1.state.collect_settleable_revokes(11300LL, 10U);
    FE_CHECK_EQ(revs.size(), 1U);
    auto lease_b10 = n1.sync.lease_for(10U);
    FE_CHECK(lease_b10.has_value());
    SinkFenceToken fence_n1_b10{1U, lease_b10->epoch_gen, 10U, 0U, 0U};
    FE_CHECK(sink.try_revoke(revs[0], fence_n1_b10, 11300LL).status.ok());
    auto cur1 = n1.state.record_settlement(100U, 1U, 11301LL);
    FE_CHECK(cur1.ok());

    auto due = n1.state.collect_due_tasks(11302LL, 10U);
    FE_CHECK_EQ(due.size(), 1U);
    FE_CHECK_EQ(due[0].seq, 2U);

    auto p_lease = n1.permits.try_acquire_slot(11302LL);
    FE_CHECK(p_lease.ok());
    fence_n1_b10.permit_slot_id = p_lease.value.slot_id;
    fence_n1_b10.permit_slot_gen = p_lease.value.slot_gen;
    auto exec_res = sink.try_execute(due[0], fence_n1_b10, 11302LL);
    FE_CHECK(exec_res.status.ok());
    FE_CHECK_EQ(exec_res.terminal_outcome, TerminalOutcome::Executed);
    FE_CHECK(n1.permits.release_slot(p_lease.value.slot_id, p_lease.value.slot_gen).ok());
    auto cur2 = n1.state.record_settlement(100U, 2U, 11303LL);
    FE_CHECK(cur2.ok());

    // Replicate settlement cursor to node 2
    FieldSlab settle_slab = make_base_slab(1U, HorizonLane::Near, 3U, 11304LL);
    settle_slab.records.emplace_back(cur2.value);
    replicate_slab(n1, settle_slab, {&n2}, 11304LL);

    // Node 2 keeps one of its own slots in-flight to verify failover does NOT freeze live slots
    auto n2_live_slot = n2.permits.try_acquire_slot(12000LL);
    FE_CHECK(n2_live_slot.ok());

    // Simulate Node 3 crash: Nodes 1 and 2 stop hearing heartbeats from Node 3
    n1.sync.record_peer_heartbeat(2U, 12000LL);
    n1.sync.record_peer_heartbeat(3U, 12000LL);
    n2.sync.record_peer_heartbeat(1U, 12000LL);
    n2.sync.record_peer_heartbeat(3U, 12000LL);

    n1.sync.record_peer_heartbeat(2U, 14500LL);
    n2.sync.record_peer_heartbeat(1U, 14500LL);
    n1.sync.evaluate_peer_timeouts(14500LL);
    n2.sync.evaluate_peer_timeouts(14500LL);
    // Timeout enters TakingOver first (never auto-Fenced before sink handoff!)
    FE_CHECK_EQ(n1.sync.peer_health(3U), PeerHealthState::TakingOver);
    FE_CHECK_EQ(n2.sync.peer_health(3U), PeerHealthState::TakingOver);

    // Node 1 takes over bucket 20 via build_fence_handoff; Nodes 1 & 2 reclaim Node 3's permit slots
    auto handoffs = n1.sync.build_fence_handoff(3U, {20U}, n1.state);
    FE_CHECK_EQ(handoffs.size(), 1U);
    FE_CHECK_EQ(handoffs[0].owner_node_id, 1U);
    FE_CHECK(handoffs[0].epoch_gen > make_epoch_gen(1U, 3U));

    const std::array<NodeId, 2U> alive_ring{1U, 2U};
    auto n1_reclaimed = n1.permits.fence_failed_node(3U, alive_ring, 14500LL);
    auto n2_reclaimed = n2.permits.fence_failed_node(3U, alive_ring, 14500LL);
    FE_CHECK_EQ(n1_reclaimed.size() + n2_reclaimed.size(), 2U);
    FE_CHECK_EQ(n2.permits.local_in_flight(), 1U);  // untouched!

    // GPT Test Gap 9: Sink claim -> durable fsync-before-send broadcast -> ONLY THEN confirm_slot_claim & confirm_peer_fenced
    FieldSlab fence_slab_n1 = make_base_slab(1U, HorizonLane::Near, 4U, 14501LL);
    fence_slab_n1.records.emplace_back(handoffs[0]);
    for (const auto& pf : n1_reclaimed) {
        FE_CHECK(sink.try_claim_slot(pf.slot_id, pf.slot_gen, 1U).status.ok());
        fence_slab_n1.records.emplace_back(pf);
    }
    FE_CHECK(n1.state.join_slab(fence_slab_n1).ok());
    FE_CHECK(n1.sync.absorb_slab_leases(fence_slab_n1).ok());
    replicate_slab(n1, fence_slab_n1, {&n2}, 14501LL);
    for (const auto& pf : n1_reclaimed) {
        FE_CHECK(n1.permits.confirm_slot_claim(pf.slot_id, pf.slot_gen).ok());
    }

    FieldSlab fence_slab_n2 = make_base_slab(2U, HorizonLane::Near, 1U, 14502LL);
    for (const auto& pf : n2_reclaimed) {
        FE_CHECK(sink.try_claim_slot(pf.slot_id, pf.slot_gen, 2U).status.ok());
        fence_slab_n2.records.emplace_back(pf);
    }
    replicate_slab(n2, fence_slab_n2, {&n1}, 14502LL);
    for (const auto& pf : n2_reclaimed) {
        FE_CHECK(n2.permits.confirm_slot_claim(pf.slot_id, pf.slot_gen).ok());
    }

    FE_CHECK(n1.sync.confirm_peer_fenced(3U).ok());
    FE_CHECK(n2.sync.confirm_peer_fenced(3U).ok());
    FE_CHECK_EQ(n1.sync.peer_health(3U), PeerHealthState::Fenced);
    FE_CHECK_EQ(n2.sync.peer_health(3U), PeerHealthState::Fenced);

    // Conserved permits across surviving nodes == 6
    FE_CHECK_EQ(n1.permits.local_available() + n1.permits.local_in_flight() +
                    n2.permits.local_available() + n2.permits.local_in_flight(),
                6U);

    // Node 1 executes bucket 20's task (e2_t1) at now=21300ms
    auto due_b20 = n1.state.collect_due_tasks(21300LL, 10U);
    FE_CHECK_EQ(due_b20.size(), 1U);
    FE_CHECK_EQ(due_b20[0].entity_id, 200U);
    auto p_b20 = n1.permits.try_acquire_slot(21300LL);
    FE_CHECK(p_b20.ok());
    SinkFenceToken fence_n1_b20{1U, handoffs[0].epoch_gen, 20U, p_b20.value.slot_id,
                                p_b20.value.slot_gen};
    FE_CHECK(sink.try_execute(due_b20[0], fence_n1_b20, 21300LL).status.ok());
    FE_CHECK(n1.permits.release_slot(p_b20.value.slot_id, p_b20.value.slot_gen).ok());
    auto cur_e2 = n1.state.record_settlement(200U, 1U, 21301LL);
    FE_CHECK(cur_e2.ok());

    // Zombie pre-crash Node 3 trying to execute e2_t1 with old epoch is rejected by sink
    SinkFenceToken zombie_n3{3U, make_epoch_gen(1U, 3U), 20U, 2U, make_slot_gen(0U, 3U)};
    FE_CHECK_EQ(sink.try_execute(e2_t1, zombie_n3, 21305LL).status.code,
                StatusCode::StaleGeneration);

    // Replicate settlement and compute contiguous GC watermark across live peers {1, 2}
    FieldSlab settle_b20 = make_base_slab(1U, HorizonLane::Near, 5U, 21302LL);
    settle_b20.records.emplace_back(cur_e2.value);
    replicate_slab(n1, settle_b20, {&n2}, 21302LL);

    n1.sync.record_peer_unsettled_bound(2U, n2.state.min_unsettled_bucket(), 21305LL);
    auto gc_wm = n1.sync.compute_contiguous_gc_watermark(n1.state, 20U);
    FE_CHECK(gc_wm.has_value());
    FE_CHECK_EQ(*gc_wm, 20U);
    FE_CHECK(sink.advance_gc_watermark(*gc_wm, handoffs[0].epoch_gen).ok());
    (void)n1.state.prune_settled_buckets(*gc_wm, 21306LL);

    // Release node 2's live slot
    FE_CHECK(n2.permits.release_slot(n2_live_slot.value.slot_id, n2_live_slot.value.slot_gen).ok());

    // Cold-restart Node 3 with pure InMemoryBackend (requires_cold_start_observer_guard == true)
    NodeInstance n3_cold(3U, 2U, key, /*use_disk=*/false);
    FE_CHECK(n3_cold.storage->requires_cold_start_observer_guard());
    FE_CHECK(!n3_cold.sync.can_participate_in_writes());

    ObserverBootstrapSnapshot boot_snap{};
    boot_snap.observed_epoch_gen = handoffs[0].epoch_gen;
    boot_snap.observed_gc_watermark = sink.query_gc_watermark().value;
    boot_snap.unsettled_tasks = n1.state.unsettled_tasks();
    boot_snap.unsettled_revokes = n1.state.unsettled_revokes();
    boot_snap.active_coalesce_watermarks = n1.state.active_coalesce_watermarks();
    boot_snap.known_seq_vector = n1.state.known_seq_vector();
    boot_snap.active_cursors = n1.state.active_cursors();
    boot_snap.bucket_leases = n1.state.all_bucket_leases();
    boot_snap.permit_flux_ledger = n1.permits.snapshot_flux_records();
    boot_snap.verified_from_cluster_and_sink = true;

    FE_CHECK(n3_cold.sync.complete_observer_bootstrap(boot_snap, n3_cold.state, n3_cold.permits).ok());
    FE_CHECK(n3_cold.sync.can_participate_in_writes());
    // Cold-restarted node 3 has zero amnesia: knows all reclaimed slots belong to {1, 2} (0 local)
    FE_CHECK_EQ(n3_cold.permits.local_available(), 0U);
    FE_CHECK_EQ(n3_cold.permits.conserved_total(), 6U);
    // GPT Test Gap 10: Verify exact per-slot ownership, slot_gen, and slot_handoff_seq match n1!
    const auto n1_flux = n1.permits.snapshot_flux_records();
    const auto n3_flux = n3_cold.permits.snapshot_flux_records();
    FE_CHECK_EQ(n3_flux.size(), n1_flux.size());
    for (std::size_t idx = 0U; idx < n1_flux.size(); ++idx) {
        FE_CHECK_EQ(n3_flux[idx].slot_id, n1_flux[idx].slot_id);
        FE_CHECK_EQ(n3_flux[idx].to_node_id, n1_flux[idx].to_node_id);
        FE_CHECK_EQ(n3_flux[idx].slot_gen, n1_flux[idx].slot_gen);
        FE_CHECK_EQ(n3_flux[idx].slot_handoff_seq, n1_flux[idx].slot_handoff_seq);
    }

    // GPT Test Gap 8: Verify disk recovery on Node 2's SlabFileBackend restores replicated slabs cleanly
    {
        SlabFileBackend n2_disk_reopen(
            SlabFileBackendConfig{n2.dir->str(), 300000LL, 16U * 1024U, true, 64U, 1000LL});
        StateField n2_rec_sf(StateFieldConfig{1000LL, 250LL, 5000LL, 10000U});
        PermitField n2_rec_pf(PermitFieldConfig{2U, 6U, 5000LL, {1U, 2U, 3U}});
        auto rec_rep = n2_disk_reopen.recover([&](const FieldSlab& s) {
            Status st = n2_rec_sf.join_slab(s);
            if (!st.ok()) {
                return st;
            }
            for (const auto& rec : s.records) {
                if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                    st = n2_rec_pf.absorb_flux(*pf);
                    if (!st.ok()) {
                        return st;
                    }
                }
            }
            return Status::Ok();
        });
        FE_CHECK(rec_rep.ok());
        FE_CHECK(rec_rep.value.recovered_from_disk);
        FE_CHECK(rec_rep.value.slabs_loaded >= 5U);
        const auto rec_flux = n2_rec_pf.snapshot_flux_records();
        FE_CHECK_EQ(rec_flux.size(), n1_flux.size());
        for (std::size_t idx = 0U; idx < n1_flux.size(); ++idx) {
            FE_CHECK_EQ(rec_flux[idx].slot_id, n1_flux[idx].slot_id);
            FE_CHECK_EQ(rec_flux[idx].to_node_id, n1_flux[idx].to_node_id);
            FE_CHECK_EQ(rec_flux[idx].slot_gen, n1_flux[idx].slot_gen);
            FE_CHECK_EQ(rec_flux[idx].slot_handoff_seq, n1_flux[idx].slot_handoff_seq);
        }
    }
    // Settled bucket 20 (<= gc_watermark) was reclaimed by GC; active bucket 30 (> gc_watermark) survived
    FE_CHECK(!n3_cold.sync.lease_for(20U).has_value());
    FE_CHECK(n3_cold.sync.lease_for(30U).has_value());
    FE_CHECK_EQ(n3_cold.sync.lease_for(30U)->owner_node_id, 1U);
    FE_CHECK_EQ(n3_cold.sync.lease_for(30U)->epoch_gen, make_epoch_gen(1U, 1U));
    // And retains settled cursor for entity 100 (settled_seq == 2) and entity 200 (settled_seq == 1)
    FE_CHECK(n3_cold.state.submit_task(TaskRecord{100U, 1U, 1001U, 0U, 30U, ChannelKind::Immediate, 0U, {}}, 22000LL).ok());
    FE_CHECK(n3_cold.state.submit_task(TaskRecord{100U, 3U, 1003U, 0U, 30U, ChannelKind::Immediate, 0U, {}}, 22000LL).ok());
    FE_CHECK(n3_cold.state.submit_task(TaskRecord{200U, 2U, 2002U, 0U, 30U, ChannelKind::Immediate, 0U, {}}, 22000LL).ok());
    FE_CHECK(!n3_cold.state.can_settle_execution(100U, 1U));
    FE_CHECK(!n3_cold.state.can_settle_execution(100U, 2U));
    FE_CHECK(n3_cold.state.can_settle_execution(100U, 3U));
    FE_CHECK(n3_cold.state.can_settle_execution(200U, 2U));
}

}  // namespace

int main() {
    run_test("Group 1a: crypto_crc (CRC32C, SHA-256, HMAC-SHA256, constant_time_equal)",
             test_crypto_vectors);
    run_test("Group 1b: field_slab encode/decode round-trip & dual CRC32C corruption",
             test_field_slab_roundtrip_and_corruption);
    run_test("Group 1c: join_slabs semilattice laws, P0-A counterexample & randomized properties",
             test_join_slabs_semilattice_properties_and_p0a);
    run_test("Group 2a: InMemoryBackend rotation, recovery, reabsorb & non-bypassable guard",
             test_in_memory_backend);
    run_test("Group 2b: SlabFileBackend durability, torn-tail truncation, corruption & reabsorb",
             test_slab_file_backend_durability_torn_tail_corruption_and_reabsorb);
    run_test("Group 3: StateField channels, barriers, associative coalescing & GC retirement",
             test_state_field_full);
    run_test("Group 4: PermitField conservation, handoff, demand turns & single-slot failover",
             test_permit_field_conservation_and_failover);
    run_test("Group 5: InMemoryLinearizableSink fencing, in-flight isolation & concurrency race",
             test_sink_interface_fencing_inflight_and_concurrency);
    run_test("Group 6: SyncCoordinator auth, replay, fragmentation, fsync-before-send & observer",
             test_sync_protocol_auth_replay_frag_fsync_and_observer);
    run_test("Group 7: End-to-End 3-node replication, failover, GC & cold-restart recovery",
             test_end_to_end_three_node_failover_and_cold_restart);

    std::cout << "\nSummary: " << g_tests_passed << " passed, " << g_tests_failed << " failed.\n";
    return g_tests_failed == 0 ? 0 : 1;
}
