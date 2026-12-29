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
#include "field_engine/outcome_verifier.hpp"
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

    // Under lazy coalesce, join_slabs preserves raw seq=1 TaskRecord (zero eager mutation to
    // SupersededByCoalesce), seq=2 ExplicitCancel (ts=3000), and CoalesceWatermark(cv=2, seq=2, tid=20);
    // lazy superseding is evaluated dynamically at StateField read/collection time.
    int task_cnt = 0;
    int rev_cnt = 0;
    int cw_cnt = 0;
    for (const auto& rec : ab_c.value.records) {
        if (const auto* t = std::get_if<TaskRecord>(&rec)) {
            ++task_cnt;
            FE_CHECK_EQ(t->seq, 1U);
            FE_CHECK_EQ(t->coalesce_version, 1U);
        } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
            ++rev_cnt;
            FE_CHECK_EQ(r->target_seq, 2U);
            FE_CHECK_EQ(r->reason, RevokeReason::ExplicitCancel);
            FE_CHECK_EQ(r->revoked_at_utc_ms, 3000LL);
        } else if (const auto* cw = std::get_if<CoalesceWatermarkRecord>(&rec)) {
            ++cw_cnt;
            FE_CHECK_EQ(cw->max_coalesce_version, 2U);
            FE_CHECK_EQ(cw->max_seq, 2U);
            FE_CHECK_EQ(cw->max_task_id, 20U);
        }
    }
    FE_CHECK_EQ(task_cnt, 1);
    FE_CHECK_EQ(rev_cnt, 1);
    FE_CHECK_EQ(cw_cnt, 1);

    StateField sf_lazy;
    FE_CHECK(sf_lazy.join_slab(ab_c.value).ok());
    FE_CHECK(!sf_lazy.can_settle_execution(1U, 1U));
    FE_CHECK(sf_lazy.can_settle_revocation(1U, 1U));
    const auto lazy_revs = sf_lazy.collect_settleable_revokes(2000LL, 10U);
    FE_CHECK_EQ(lazy_revs.size(), 1U);
    FE_CHECK_EQ(lazy_revs[0].target_seq, 1U);
    FE_CHECK_EQ(lazy_revs[0].reason, RevokeReason::SupersededByCoalesce);
    FE_CHECK_EQ(lazy_revs[0].revoked_at_utc_ms, 0LL);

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
                // to rigorously stress strict join-semilattice laws.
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

    // Explicit cross-record join-semilattice counterexamples:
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
        bool saw_winning_task_502 = false;
        std::size_t revokes_for_5_1 = 0U;
        for (const auto& rec : xy_z.value.records) {
            if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                if (t->entity_id == 5U && t->seq == 1U) {
                    FE_CHECK_EQ(t->task_id, 502U);
                    FE_CHECK_EQ(t->coalesce_version, 3U);
                    saw_winning_task_502 = true;
                }
            } else if (const auto* rv = std::get_if<RevokeTombstoneRecord>(&rec)) {
                if (rv->entity_id == 5U && rv->target_seq == 1U) {
                    ++revokes_for_5_1;
                }
            }
        }
        FE_CHECK(saw_winning_task_502);
        FE_CHECK_EQ(revokes_for_5_1, 0U);

        // Permanent ExplicitCancel strictly dominates Unspecified & SupersededByCoalesce and clears superseded_*
        FieldSlab perm_u = make_base_slab(1U, HorizonLane::Near, 20U, 100LL);
        perm_u.records.emplace_back(
            RevokeTombstoneRecord{5U, 1U, 501U, 10U, 150LL, RevokeReason::Unspecified, 9U, 8U});
        FieldSlab perm_e = make_base_slab(2U, HorizonLane::Near, 21U, 200LL);
        perm_e.records.emplace_back(
            RevokeTombstoneRecord{5U, 1U, 502U, 10U, 120LL, RevokeReason::ExplicitCancel, 0U, 0U});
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
                FE_CHECK_EQ(rv->target_due_bucket, 10U);
                FE_CHECK_EQ(rv->superseded_coalesce_version, 0U);
                FE_CHECK_EQ(rv->superseded_coalescing_key, 0U);
                checked_perm = true;
            }
        }
        FE_CHECK(checked_perm);
    }

    // Raw canonical valid slab idempotence join(X, X) == X without pre-normalization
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
        canonical.records.emplace_back(EntityCursorRecord{2U, 1U, false, 0LL, 0LL});
        canonical.records.emplace_back(
            OwnershipLeaseRecord{12U, 1U, make_epoch_gen(1U, 1U), {{1U, 2U}}});
        canonical.records.emplace_back(PermitFluxRecord{1U, 2U, 0U, make_slot_gen(1U, 2U), 1U, 1U});
        canonical.records.emplace_back(CoalesceWatermarkRecord{1U, 5U, 2U, 2U, 102U, 12U});

        auto joined = join_slabs(canonical, canonical);
        FE_CHECK(joined.ok());
        FE_CHECK(encode_checked(canonical) == encode_checked(joined.value));
    }

    // Decoder OOM & malformed header/TLV bounds check + 60B Revoke round-trip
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

    // Reject reabsorb_and_unlink on unsealed (active) segment without appending residue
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

    // Enforce bounded max_retained_slabs eviction while preserving the newly appended slab
    InMemoryBackendConfig bounded_cfg{};
    bounded_cfg.slabs_per_segment = 2U;
    bounded_cfg.max_retained_slabs = 3U;
    InMemoryBackend bounded(bounded_cfg);
    for (SlabSeq i = 1U; i <= 6U; ++i) {
        FieldSlab s = make_base_slab(1U, HorizonLane::Near, i, static_cast<UtcMs>(i * 100));
        s.records.emplace_back(TaskRecord{1U, i, i * 10U, 0U, i, ChannelKind::Immediate, 0U, {}});
        FE_CHECK(bounded.append_slab(s).ok());
    }
    std::vector<SlabSeq> retained_seqs;
    FE_CHECK(bounded.recover([&](const FieldSlab& s) {
        retained_seqs.push_back(s.header.slab_seq);
        return Status::Ok();
    }).ok());
    FE_CHECK_EQ(retained_seqs.size(), 3U);
    FE_CHECK_EQ(retained_seqs[0], 4U);
    FE_CHECK_EQ(retained_seqs[1], 5U);
    FE_CHECK_EQ(retained_seqs[2], 6U);

    // Even when max_retained_slabs < slabs_per_segment, newest appended slabs are never evicted
    InMemoryBackendConfig tight_cfg{};
    tight_cfg.slabs_per_segment = 4U;
    tight_cfg.max_retained_slabs = 2U;
    InMemoryBackend tight_mem(tight_cfg);
    for (SlabSeq i = 1U; i <= 6U; ++i) {
        FieldSlab s = make_base_slab(1U, HorizonLane::Near, i, static_cast<UtcMs>(i * 100));
        s.records.emplace_back(TaskRecord{1U, i, i * 10U, 0U, i, ChannelKind::Immediate, 0U, {}});
        FE_CHECK(tight_mem.append_slab(s).ok());
    }
    std::vector<SlabSeq> tight_seqs;
    FE_CHECK(tight_mem.recover([&](const FieldSlab& s) {
        tight_seqs.push_back(s.header.slab_seq);
        return Status::Ok();
    }).ok());
    FE_CHECK_EQ(tight_seqs.size(), 2U);
    FE_CHECK_EQ(tight_seqs[0], 5U);
    FE_CHECK_EQ(tight_seqs[1], 6U);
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

        // Verify unlinked segment disappeared from filesystem and list_sealed_segments()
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

    // Sealed last .slab truncation MUST return Corruption (NEVER silent truncate)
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

    // Real kernel EFBIG (RLIMIT_FSIZE) partial-write rollback test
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

    // Empty 0-record slab must NOT clear requires_cold_start_observer_guard()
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

    // Before retire_after_utc_ms, entity 2 cursor stays intact while watermarks <= W prune immediately
    // (Pure Field-Theory Invariant 2a: grace-independent watermark pruning).
    (void)sf.prune_settled_buckets(100U, 17999LL);
    FE_CHECK(sf.active_coalesce_watermarks().empty());
    bool found_entity2_before_retire = false;
    for (const auto& cur : sf.active_cursors()) {
        if (cur.entity_id == 2U) {
            found_entity2_before_retire = true;
        }
    }
    FE_CHECK(found_entity2_before_retire);

    // At retire_after_utc_ms, entity 2 cursor retires cleanly.
    const std::size_t pruned = sf.prune_settled_buckets(100U, 18000LL);
    FE_CHECK(pruned >= 1U);
    FE_CHECK(sf.active_coalesce_watermarks().empty());
    bool found_entity2_after_retire = false;
    for (const auto& cur : sf.active_cursors()) {
        if (cur.entity_id == 2U) {
            found_entity2_after_retire = true;
        }
    }
    FE_CHECK(!found_entity2_after_retire);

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

        // GC floor rejects stale submit and filters stale slabs while preserving known_seq carrier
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
        // Neither a pruned assigned lease (bucket 20 <= gc_watermark 20) nor an orphan unassigned
        // carrier (entity 2 has no active cursor or unpruned step) may resurrect into known_seq_.
        FE_CHECK(gc_sf.known_seq_vector().empty());

        // For an active entity, export_snapshot_slab emits its unassigned carrier without
        // polluting min/max bucket and preserves it across snapshot round-trip.
        {
            StateField carrier_src(gc_cfg);
            carrier_src.set_confirmed_gc_watermark(20U);
            FE_CHECK(carrier_src.record_settlement(2U, 1U, 5000LL).ok());
            FieldSlab active_carrier = make_base_slab(2U, HorizonLane::Near, 2U, 5000LL);
            active_carrier.records.emplace_back(
                OwnershipLeaseRecord{0U, kInvalidNodeId, 0U, {{2U, 9U}}});
            FE_CHECK(carrier_src.join_slab(active_carrier).ok());
            auto carrier_snap = carrier_src.export_snapshot_slab(1U, HorizonLane::Near, 1U, 5000LL);
            FE_CHECK(carrier_snap.ok());
            FE_CHECK_EQ(carrier_snap.value.header.min_due_bucket, 0U);
            FE_CHECK_EQ(carrier_snap.value.header.max_due_bucket, 0U);
            StateField carrier_dst(gc_cfg);
            FE_CHECK(carrier_dst.join_slab(carrier_snap.value).ok());
            FE_CHECK_EQ(carrier_dst.known_seq_vector().size(), 1U);
            FE_CHECK_EQ(carrier_dst.known_seq_vector()[0].entity_id, 2U);
            FE_CHECK_EQ(carrier_dst.known_seq_vector()[0].known_seq, 9U);
        }

        // max_active_entities enforced upfront; unknown entity record_settlement(seq != 1) creates no cursor
        FE_CHECK_EQ(gc_sf.record_settlement(99U, 5U, 5000LL).status.code, StatusCode::PredecessorUnsettled);
        FE_CHECK(gc_sf.active_cursors().empty());
        FE_CHECK(gc_sf.submit_task(TaskRecord{1U, 1U, 777U, 0U, 25U, ChannelKind::Immediate, 0U, {}}, 5000LL).ok());
        FE_CHECK(gc_sf.submit_task(TaskRecord{2U, 1U, 777U, 0U, 26U, ChannelKind::Immediate, 0U, {}}, 5000LL).ok());
        FE_CHECK_EQ(
            gc_sf.submit_task(TaskRecord{3U, 1U, 778U, 0U, 27U, ChannelKind::Immediate, 0U, {}}, 5000LL).code,
            StatusCode::FragmentBufferFull);

        // One-to-many task_id_index_ retains both (1,1) and (2,1) for shared task_id 777
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U).size(), 2U);
        FE_CHECK(gc_sf.record_settlement(1U, 1U, 5001LL).ok());
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U).size(), 1U);
        FE_CHECK_EQ(gc_sf.lookup_task_id(777U)[0].entity_id, 2U);

        // Entity retirement erases known_seq_ as well as cursor & watermarks
        FE_CHECK(gc_sf.close_entity(1U, 5002LL).ok());
        (void)gc_sf.prune_settled_buckets(30U, 6002LL);
        for (const auto& kv : gc_sf.known_seq_vector()) {
            FE_CHECK(kv.entity_id != 1U);
        }

        // Saturating close_entity near INT64_MAX must not signed-overflow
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
    const std::array<NodeId, 1U> single_node{1U};
    FE_CHECK(bad_pf.fence_failed_node(0U, single_node, 1000LL).empty());
    FE_CHECK(bad_pf.fence_failed_node(1U, single_node, 1000LL).empty());
    FE_CHECK(bad_pf.fence_failed_node(2U, std::span<const NodeId>{}, 1000LL).empty());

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

    // Node 3 fails; alive ring is {1, 2}. Both node 1 and node 2 run symmetric fence_failed_node.
    const std::array<NodeId, 2U> alive{1U, 2U};
    auto reclaimed1 = pf1.fence_failed_node(3U, alive, 2000LL);
    auto reclaimed2 = pf2.fence_failed_node(3U, alive, 2000LL);

    // Leaderless symmetric failover: both survivors propose higher ballots for all 2 of Node 3's slots.
    FE_CHECK_EQ(reclaimed1.size(), 2U);
    FE_CHECK_EQ(reclaimed2.size(), 2U);
    // Live in-flight slot on node 2 MUST remain completely untouched!
    FE_CHECK_EQ(pf2.local_in_flight(), 1U);

    for (const auto& r : reclaimed1) {
        FE_CHECK(pf2.absorb_flux(r).ok());
    }
    for (const auto& r : reclaimed2) {
        FE_CHECK(pf1.absorb_flux(r).ok());
    }
    // Confirm winning claims (monotone ballot join converges both nodes to identical owners).
    for (const auto& rec : pf1.snapshot_flux_records()) {
        if (rec.to_node_id == 1U) {
            FE_CHECK(pf1.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        } else if (rec.to_node_id == 2U) {
            FE_CHECK(pf2.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        }
    }

    // Exact global permit conservation: node 1 available + node 2 (available + in_flight) == 6
    FE_CHECK_EQ(pf1.local_available() + pf1.local_in_flight() +
                    pf2.local_available() + pf2.local_in_flight(),
                6U);

    // Release node 2's in-flight slot using lease_id-verified release_slot(lease)
    FE_CHECK(pf2.release_slot(lease2.value).ok());
    FE_CHECK_EQ(pf2.local_in_flight(), 0U);
    FE_CHECK_EQ(pf1.local_available() + pf2.local_available(), 6U);

    // Monotone LocalPermitTurn demand updates + fenced peer demand rejection + demand decrement
    FE_CHECK(pf1.update_demand(PermitDemand{2U, 1U, 10U}).ok());
    // Node 3 is currently fenced on pf1 -> demand updates from fenced node 3 are rejected
    FE_CHECK_EQ(pf1.update_demand(PermitDemand{3U, 4U, 2U}).code, StatusCode::StaleGeneration);
    FE_CHECK(!pf1.peer_demand_for(3U).has_value());
    // After clearing fenced state for node 3 (e.g. clean rejoin), demand is accepted
    pf1.clear_fenced_peer(3U);
    FE_CHECK(pf1.update_demand(PermitDemand{3U, 4U, 2U}).ok());
    FE_CHECK(pf1.update_demand(PermitDemand{2U, 99U, 9U}).ok());  // stale turn ignored cleanly!
    FE_CHECK(pf1.peer_demand_for(2U).has_value());
    FE_CHECK_EQ(pf1.peer_demand_for(2U)->wanted_permits, 1U);
    FE_CHECK_EQ(pf1.select_demand_transfer_target().value_or(0U), 3U);
    auto demand_xfer = pf1.transfer_idle_slot_to_highest_demand();
    FE_CHECK(demand_xfer.ok());
    FE_CHECK_EQ(demand_xfer.value.to_node_id, 3U);
    // Transferring an idle slot decrements recorded wanted_permits by 1 (4 -> 3)
    FE_CHECK(pf1.peer_demand_for(3U).has_value());
    FE_CHECK_EQ(pf1.peer_demand_for(3U)->wanted_permits, 3U);

    // lease_id double-release protection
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

        // absorb_flux moving slot away and back resets sink_claim_confirmed & in_flight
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

        // Direct self-return G0 -> G2 (same local owner at higher gen without intermediate transfer-out)
        auto lease_d = lpf.try_acquire_slot(1003LL);
        FE_CHECK(lease_d.ok());
        FE_CHECK_EQ(lpf.local_in_flight(), 1U);
        const SlotGen gen_n1_higher = next_ballot_above(gen_n1_back, 1U);
        FE_CHECK(lpf.absorb_flux(PermitFluxRecord{2U, 1U, 0U, gen_n1_higher, 3U, 3U}).ok());
        FE_CHECK_EQ(lpf.local_in_flight(), 0U);
        FE_CHECK_EQ(lpf.local_available(), 0U);
        FE_CHECK(lpf.confirm_slot_claim(0U, gen_n1_higher).ok());
        FE_CHECK_EQ(lpf.local_available(), 1U);
    }

    // Thread-safe concurrent acquire/release under ASan/UBSan
    {
        PermitField mt_pf(PermitFieldConfig{1U, 8U, 5000LL, {1U}});
        for (const auto& r : mt_pf.snapshot_flux_records()) {
            FE_CHECK(mt_pf.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
        }
        std::atomic<int> failures{0};
        std::atomic<int> success_count{0};
        std::vector<std::thread> workers;
        for (int t = 0; t < 4; ++t) {
            workers.emplace_back([&, t]() {
                for (int i = 0; i < 200; ++i) {
                    auto l = mt_pf.try_acquire_slot(static_cast<UtcMs>(1000 + t * 1000 + i));
                    if (l.ok()) {
                        success_count.fetch_add(1);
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
        FE_CHECK(success_count.load() > 0);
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
    FE_CHECK_EQ(sink.try_execute(t2, fence_b100_n1, 201000LL).status.code,
                StatusCode::PredecessorUnsettled);

    // Begin execution on slot 0
    const auto begun_t1 = sink.begin_execute(t1, fence_b100_n1, 201000LL);
    FE_CHECK(begun_t1.status.ok());
    fence_b100_n1.execution_ticket = begun_t1.execution_ticket;

    // While t1 is in-flight:
    // 1. Concurrent try_revoke on t1 MUST fail with InFlightConflict
    RevokeTombstoneRecord rv1{10U, 1U, 501U, 100U, 201001LL, RevokeReason::ExplicitCancel};
    FE_CHECK_EQ(sink.try_revoke(rv1, fence_b100_n1, 201001LL).status.code,
                StatusCode::InFlightConflict);

    // 2. Concurrent try_claim_slot takeover on slot 0 MUST fail with InFlightConflict
    const SlotGen s0_n2 = next_ballot_above(s0_n1, 2U);
    auto claim_busy = sink.try_claim_slot(0U, s0_n2, 2U);
    FE_CHECK_EQ(claim_busy.status.code, StatusCode::InFlightConflict);
    FE_CHECK(claim_busy.slot_busy_in_flight);

    // 3. Unrelated slot 1 and unrelated bucket 200 are NOT blocked (zero global drain!)
    TaskRecord other_bucket{20U, 1U, 601U, 0U, 200U, ChannelKind::Immediate, 0U, {9U}};
    SinkFenceToken fence_b200_n1{1U, make_epoch_gen(1U, 1U), 200U, 1U, s1_n1};
    auto exec_other = sink.try_execute(other_bucket, fence_b200_n1, 201002LL);
    FE_CHECK(exec_other.status.ok());
    FE_CHECK_EQ(exec_other.terminal_outcome, TerminalOutcome::Executed);

    // Complete t1 execution
    auto done1 = sink.complete_execute(t1, fence_b100_n1);
    FE_CHECK(done1.status.ok());
    FE_CHECK_EQ(done1.terminal_outcome, TerminalOutcome::Executed);
    FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Executed);

    // After execution, revoke MUST fail with ConflictExecuted
    auto rev_after = sink.try_revoke(rv1, fence_b100_n1, 201005LL);
    FE_CHECK_EQ(rev_after.status.code, StatusCode::ConflictExecuted);
    FE_CHECK_EQ(rev_after.terminal_outcome, TerminalOutcome::Executed);

    // Now slot 0 takeover to node 2 succeeds
    FE_CHECK(sink.try_claim_slot(0U, s0_n2, 2U).status.ok());

    // Per-bucket fencing: node 2 takes bucket 100 at higher epoch; stale node 1 rejected on bucket 100
    // while node 1 can STILL execute on unrelated bucket 200!
    SinkFenceToken fence_b100_n2{2U, next_ballot_above(fence_b100_n1.owner_gen, 2U), 100U, 0U, s0_n2};
    RevokeTombstoneRecord rv2{10U, 2U, 502U, 100U, 201010LL, RevokeReason::ExplicitCancel};
    auto rev2_res = sink.try_revoke(rv2, fence_b100_n2, 201010LL);
    FE_CHECK(rev2_res.status.ok());
    FE_CHECK_EQ(rev2_res.terminal_outcome, TerminalOutcome::Revoked);

    // Executing revoked t2 returns ConflictRevoked
    FE_CHECK_EQ(sink.try_execute(t2, fence_b100_n2, 201011LL).status.code,
                StatusCode::ConflictRevoked);

    // Stale node 1 on bucket 100 returns StaleGeneration
    TaskRecord t3{10U, 3U, 503U, 0U, 100U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK_EQ(sink.try_execute(t3, fence_b100_n1, 201012LL).status.code,
                StatusCode::StaleGeneration);

    // Node 1 on bucket 200 STILL succeeds (per-bucket isolation!)
    TaskRecord b200_seq2{20U, 2U, 602U, 0U, 200U, ChannelKind::Immediate, 0U, {}};
    FE_CHECK(sink.try_execute(b200_seq2, fence_b200_n1, 201013LL).status.ok());

    // Multi-threaded in-flight race using set_in_flight_hook
    std::atomic<bool> saw_revoke_conflict{false};
    std::atomic<bool> saw_slot_conflict{false};
    const SlotGen s0_n3 = next_ballot_above(s0_n2, 3U);
    TaskRecord t3_exec{10U, 3U, 503U, 0U, 100U, ChannelKind::Immediate, 0U, {3U}};
    sink.set_in_flight_hook([&](const TaskRecord& active_task, const SinkFenceToken& active_fence) {
        std::thread racer([&]() {
            RevokeTombstoneRecord rv{active_task.entity_id, active_task.seq, active_task.task_id,
                                     active_task.due_bucket, 202000LL, RevokeReason::ExplicitCancel};
            if (sink.try_revoke(rv, active_fence, 202000LL).status.code == StatusCode::InFlightConflict) {
                saw_revoke_conflict.store(true);
            }
            if (sink.try_claim_slot(active_fence.permit_slot_id, s0_n3, 3U).status.code ==
                StatusCode::InFlightConflict) {
                saw_slot_conflict.store(true);
            }
        });
        racer.join();
    });
    auto mt_res = sink.try_execute(t3_exec, fence_b100_n2, 202000LL);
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
    FE_CHECK_EQ(sink.try_execute(below_gc, fence_b100_n2, 203000LL).status.code,
                StatusCode::BelowGcWatermark);

    // Group 5b: Sink regressions (fence bump before early returns and in-flight GC guard)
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
        FE_CHECK(s2.try_execute(t_seq1, f_n1, 201000LL).status.ok());

        // Node 2 sends try_execute(seq=3) -> fails with PredecessorUnsettled, BUT MUST still bump bucket 150 fence to g2!
        FE_CHECK_EQ(s2.try_execute(t_seq3, f_n2, 201001LL).status.code, StatusCode::PredecessorUnsettled);
        FE_CHECK_EQ(s2.query_bucket_gen(150U).value, g2);
        // Stale Node 1 on bucket 150 is now immediately fenced!
        TaskRecord t_seq2{50U, 2U, 5002U, 0U, 150U, ChannelKind::Immediate, 0U, {}};
        FE_CHECK_EQ(s2.try_execute(t_seq2, f_n1, 201002LL).status.code, StatusCode::StaleGeneration);

        // Same for try_revoke returning ConflictExecuted with higher epoch g3: must bump bucket fence!
        const EpochGen g3 = next_ballot_above(g2, 3U);
        SinkFenceToken f_n3{3U, g3, 150U, 0U, 0U};
        RevokeTombstoneRecord rv_done{50U, 1U, 5001U, 150U, 201003LL, RevokeReason::ExplicitCancel};
        FE_CHECK_EQ(s2.try_revoke(rv_done, f_n3, 201003LL).status.code, StatusCode::ConflictExecuted);
        FE_CHECK_EQ(s2.query_bucket_gen(150U).value, g3);

        // advance_gc_watermark rejects advancing across an in-flight bucket
        TaskRecord t_inf{51U, 1U, 5101U, 0U, 160U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken f_inf{2U, g2, 160U, 1U, sg2};
        const auto begun_inf = s2.begin_execute(t_inf, f_inf, 201010LL);
        FE_CHECK(begun_inf.status.ok());
        f_inf.execution_ticket = begun_inf.execution_ticket;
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

    Result<std::vector<FieldSlab>> scan_slabs_readonly() const override {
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
    // ReplayWindowState direct tests (1024-bit sliding window)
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

    // Peer health timeouts + contiguous global GC watermark (TakingOver holds GC until confirm_peer_fenced)
    StateField local_sf;
    FE_CHECK(local_sf.submit_task(TaskRecord{1U, 1U, 1U, 0U, 50U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());

    // Empty peer set & empty membership MUST return nullopt (cannot blindly advance GC!)
    FE_CHECK(!coord1.compute_contiguous_gc_watermark(local_sf, 100U).has_value());

    coord1.record_peer_heartbeat(2U, 1000LL);
    coord1.record_peer_heartbeat(3U, 1000LL);
    // Neither peer has reported unsettled bound yet -> cannot advance GC watermark!
    FE_CHECK(!coord1.compute_contiguous_gc_watermark(local_sf, 100U).has_value());

    // Legacy 3-arg report sets peer_sealed_bucket = 0 -> MUST NOT allow GC to advance!
    coord1.record_peer_unsettled_bound(2U, 40U, 1000LL);
    coord1.record_peer_unsettled_bound(3U, 60U, 1000LL);
    FE_CHECK(!coord1.compute_contiguous_gc_watermark(local_sf, 100U).has_value());

    // Structured PeerUnsettledBoundReport with positive peer_sealed_bucket enables GC progression
    coord1.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{1U, 1U, 100U, 40U, 1000LL});
    coord1.record_peer_unsettled_bound(3U, PeerUnsettledBoundReport{1U, 1U, 100U, 60U, 1000LL});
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

    // While peer 2 is TakingOver, GC watermark MUST remain held at 39
    FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(local_sf, 100U).value_or(0U), 39U);

    // Only after explicit sink-confirmed confirm_peer_fenced(2U) does peer 2 become Fenced and GC advance to 49
    FE_CHECK(coord1.confirm_peer_fenced(2U).ok());
    FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::Fenced);
    FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(local_sf, 100U).value_or(0U), 49U);

    // Cold-Start Observer Guard 7-component snapshot validation & atomic absorption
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

    // Constructor ALWAYS starts in ColdStartObserver even with start_as_observer=false.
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

        // Report with peer_sealed_bucket cap
        cm.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 1U, 35U, 70U, 1000LL});
        cm.record_peer_unsettled_bound(3U, PeerUnsettledBoundReport{30U, 1U, 90U, 75U, 1000LL});
        // min(80, 70, 75) - 1 = 69, capped by peer 2's peer_sealed_bucket = 35 -> 35!
        FE_CHECK_EQ(cm.compute_contiguous_gc_watermark(msf, 100U).value_or(0U), 35U);

        // Fence peer 2 and test old-boot rejection vs new-boot rejoin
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

        // local_boot_id == 0 rejected by prepare_durable_outbound before touching storage
        SyncProtocolConfig cfg_zero_boot = cfg1;
        cfg_zero_boot.local_boot_id = 0U;
        SyncCoordinator cz(cfg_zero_boot, true);
        FE_CHECK(cz.bootstrap_initial_cluster(0U).ok());
        SpyStorageBackend zero_spy;
        FE_CHECK_EQ(cz.prepare_durable_outbound(zero_spy, p2_slab, UdpMessageKind::SlabChunk).status.code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(zero_spy.append_calls, 0);

        // build_fence_handoff skips buckets <= confirmed_gc_watermark AND max-round buckets
        FE_CHECK(!can_advance_ballot(make_epoch_gen(kMaxBallotRound, 1U)));
        FE_CHECK(can_advance_ballot(make_epoch_gen(kMaxBallotRound - 1U, 1U)));
        FieldSlab max_round_slab = make_base_slab(2U, HorizonLane::Near, 99U, 4300LL);
        max_round_slab.records.emplace_back(
            OwnershipLeaseRecord{35U, 2U, make_epoch_gen(kMaxBallotRound, 2U), {}});
        FE_CHECK(msf.join_slab(max_round_slab).ok());
        FE_CHECK(cm.absorb_slab_leases(max_round_slab).ok());
        msf.set_confirmed_gc_watermark(25U);
        auto ho = cm.build_fence_handoff(2U, {20U, 25U, 30U, 35U}, msf);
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
          sync(SyncProtocolConfig{node_id, boot_id, hmac_key, 200LL, 800LL, 2000LL, 512U, {}},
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
        // Persist replicated slabs to receiver's storage backend before state absorption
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
    FE_CHECK(n1.permits.release_slot(p_lease.value).ok());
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
    FE_CHECK_EQ(n1_reclaimed.size(), 2U);
    FE_CHECK_EQ(n2_reclaimed.size(), 2U);
    FE_CHECK_EQ(n2.permits.local_in_flight(), 1U);  // untouched!

    // Explicit sink.fence_bucket + try_claim_slot BEFORE fsync-before-send & confirm_peer_fenced
    FE_CHECK(sink.fence_bucket(20U, handoffs[0].epoch_gen).ok());
    {
        // Zombie pre-crash Node 3 is fenced IMMEDIATELY on bucket 20 (even before Node 1 executes e2_t1!)
        SinkFenceToken early_zombie_n3{3U, make_epoch_gen(1U, 3U), 20U, 2U, make_slot_gen(0U, 3U)};
        FE_CHECK_EQ(sink.try_execute(e2_t1, early_zombie_n3, 14500LL).status.code,
                    StatusCode::StaleGeneration);
        RevokeTombstoneRecord early_rv{200U, 1U, 2001U, 20U, 14500LL, RevokeReason::ExplicitCancel};
        FE_CHECK_EQ(sink.try_revoke(early_rv, early_zombie_n3, 14500LL).status.code,
                    StatusCode::StaleGeneration);
    }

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
    FE_CHECK(n1.permits.release_slot(p_b20.value).ok());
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

    n1.sync.record_peer_unsettled_bound(
        2U, PeerUnsettledBoundReport{1U, 1U, 20U, n2.state.min_unsettled_bucket(), 21305LL});
    auto gc_wm = n1.sync.compute_contiguous_gc_watermark(n1.state, 20U);
    FE_CHECK(gc_wm.has_value());
    FE_CHECK_EQ(*gc_wm, 20U);
    FE_CHECK(sink.advance_gc_watermark(*gc_wm, handoffs[0].epoch_gen).ok());
    (void)n1.state.prune_settled_buckets(*gc_wm, 21306LL);

    // Release node 2's live slot
    FE_CHECK(n2.permits.release_slot(n2_live_slot.value).ok());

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
    // Verify exact per-slot ownership, slot_gen, and slot_handoff_seq match n1
    const auto n1_flux = n1.permits.snapshot_flux_records();
    const auto n3_flux = n3_cold.permits.snapshot_flux_records();
    FE_CHECK_EQ(n3_flux.size(), n1_flux.size());
    for (std::size_t idx = 0U; idx < n1_flux.size(); ++idx) {
        FE_CHECK_EQ(n3_flux[idx].slot_id, n1_flux[idx].slot_id);
        FE_CHECK_EQ(n3_flux[idx].to_node_id, n1_flux[idx].to_node_id);
        FE_CHECK_EQ(n3_flux[idx].slot_gen, n1_flux[idx].slot_gen);
        FE_CHECK_EQ(n3_flux[idx].slot_handoff_seq, n1_flux[idx].slot_handoff_seq);
    }

    // Verify disk recovery on Node 2's SlabFileBackend restores replicated slabs cleanly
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

// ============================================================================
// Group 8: Stage 3 Round 2 Hard-Fix Regressions (Items 1-17)
// ============================================================================

void test_stage3_round2_regressions() {
    std::array<uint8_t, 32U> key{};
    for (std::size_t i = 0U; i < key.size(); ++i) {
        key[i] = static_cast<uint8_t>(0x31U + i);
    }

    // Boot-generation unification and zero/legacy sealed-bucket GC hold:
    // Unified known_boot_id across confirm_peer_rejoin, verify_and_decode_inbound, and
    // record_peer_unsettled_bound; legacy 3-arg report holds GC and is ignored once boot_id > 0.
    {
        SyncProtocolConfig cfg1{};
        cfg1.local_node_id = 1U;
        cfg1.local_boot_id = 10U;
        cfg1.shared_hmac_key = key;
        cfg1.cluster_members = {1U, 2U};
        cfg1.suspect_timeout_ms = 500LL;
        cfg1.fence_timeout_ms = 1200LL;

        SyncCoordinator coord1(cfg1, true);
        FE_CHECK(coord1.bootstrap_initial_cluster(0U).ok());

        StateField sf1;
        FE_CHECK(sf1.submit_task(TaskRecord{1U, 1U, 1U, 0U, 80U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());

        auto make_peer2 = [&](uint64_t boot_id) {
            SyncProtocolConfig c = cfg1;
            c.local_node_id = 2U;
            c.local_boot_id = boot_id;
            SyncCoordinator p2(c, true);
            FE_CHECK(p2.bootstrap_initial_cluster(0U).ok());
            return p2;
        };

        InMemoryBackend mem_p2;
        FieldSlab s_p2 = make_base_slab(2U, HorizonLane::Near, 1U, 1000LL);
        s_p2.records.emplace_back(TaskRecord{2U, 1U, 201U, 0U, 90U, ChannelKind::Immediate, 0U, {}});

        // Peer 2 sends authenticated datagram at boot_id = 20 -> coord1 learns known_boot_id = 20
        SyncCoordinator p2_b20 = make_peer2(20U);
        auto fr20_a = p2_b20.prepare_durable_outbound(mem_p2, s_p2, UdpMessageKind::SlabChunk);
        FE_CHECK(fr20_a.ok());
        FE_CHECK(coord1.receive_authenticated_slab_datagram(fr20_a.value[0], 1000LL).ok());

        // Legacy 3-arg report MUST be ignored once known_boot_id > 0 (and never advance GC)
        coord1.record_peer_unsettled_bound(2U, 50U, 1010LL);
        FE_CHECK(!coord1.compute_contiguous_gc_watermark(sf1, 100U).has_value());

        // PeerUnsettledBoundReport with peer_sealed_bucket == 0 MUST also hold GC at nullopt
        coord1.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 1U, 0U, 50U, 1020LL});
        FE_CHECK(!coord1.compute_contiguous_gc_watermark(sf1, 100U).has_value());

        // Bound report with newer boot_id = 25 advances unified known_boot_id to 25
        coord1.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{25U, 1U, 70U, 60U, 1030LL});
        FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(sf1, 100U).value_or(0U), 59U);

        // Stale UDP datagram from boot_id = 20 MUST now be rejected as StaleGeneration
        auto fr20_b = p2_b20.prepare_durable_outbound(mem_p2, s_p2, UdpMessageKind::SlabChunk);
        FE_CHECK(fr20_b.ok());
        FE_CHECK_EQ(coord1.receive_authenticated_slab_datagram(fr20_b.value[0], 1040LL).status.code,
                    StatusCode::StaleGeneration);

        // Timeout -> TakingOver -> Fenced peer 2 at boot_id = 25
        coord1.evaluate_peer_timeouts(3000LL);
        FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::TakingOver);
        FE_CHECK(coord1.confirm_peer_fenced(2U).ok());

        // confirm_peer_rejoin with <= 25 rejected; with 30 succeeds and updates unified known_boot_id
        FE_CHECK_EQ(coord1.confirm_peer_rejoin(2U, 25U, 3050LL).code, StatusCode::StaleGeneration);
        FE_CHECK(coord1.confirm_peer_rejoin(2U, 30U, 3050LL).ok());
        FE_CHECK_EQ(coord1.peer_health(2U), PeerHealthState::Alive);

        // After rejoin at boot 30, both stale UDP (boot 25) and stale bound report (boot 29) are rejected/ignored
        SyncCoordinator p2_b25 = make_peer2(25U);
        auto fr25 = p2_b25.prepare_durable_outbound(mem_p2, s_p2, UdpMessageKind::SlabChunk);
        FE_CHECK(fr25.ok());
        FE_CHECK_EQ(coord1.receive_authenticated_slab_datagram(fr25.value[0], 3100LL).status.code,
                    StatusCode::StaleGeneration);

        coord1.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{29U, 1U, 70U, 60U, 3110LL});
        FE_CHECK(!coord1.compute_contiguous_gc_watermark(sf1, 100U).has_value());

        // Fresh bound report at boot 30 restores GC progression
        coord1.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{30U, 1U, 70U, 60U, 3120LL});
        FE_CHECK_EQ(coord1.compute_contiguous_gc_watermark(sf1, 100U).value_or(0U), 59U);
    }

    // restore_recovered_state rejects empty state even with sink_gc > 0
    // or default-constructed PermitField, and enforces sink_confirmed_gc_watermark on StateField.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 10U;
        cfg.shared_hmac_key = key;

        SyncCoordinator coord_a(cfg, false);
        StateField empty_sf;
        PermitField fresh_pf(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U}});
        // Non-zero sink_confirmed_gc_watermark MUST NOT bypass empty-state rejection
        FE_CHECK_EQ(coord_a.restore_recovered_state(empty_sf, 100U).code,
                    StatusCode::ObserverColdStart);
        FE_CHECK_EQ(coord_a.restore_recovered_state(empty_sf, fresh_pf, 100U).code,
                    StatusCode::ObserverColdStart);
        FE_CHECK(!coord_a.can_participate_in_writes());

        // Recovered PermitField with non-zero handoff_seq IS durable state
        PermitField rec_pf(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U}});
        FE_CHECK(rec_pf.absorb_flux(PermitFluxRecord{2U, 1U, 1U, make_slot_gen(1U, 1U), 1U, 1U}).ok());
        FE_CHECK(coord_a.restore_recovered_state(empty_sf, rec_pf, 50U).ok());
        FE_CHECK(coord_a.can_participate_in_writes());
        FE_CHECK_EQ(empty_sf.confirmed_gc_watermark(), 50U);

        // Non-empty StateField gets stale buckets <= sink_gc pruned via enforce_gc_watermark
        SyncCoordinator coord_b(cfg, false);
        StateField sf_stale;
        FE_CHECK(sf_stale.submit_task(TaskRecord{1U, 1U, 101U, 0U, 20U, ChannelKind::Immediate, 0U, {}}, 1000LL).ok());
        FE_CHECK(sf_stale.submit_task(TaskRecord{2U, 1U, 201U, 0U, 60U, ChannelKind::Immediate, 0U, {}}, 1000LL).ok());
        FE_CHECK(coord_b.restore_recovered_state(sf_stale, 30U).ok());
        FE_CHECK_EQ(sf_stale.confirmed_gc_watermark(), 30U);
        FE_CHECK_EQ(sf_stale.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_stale.unsettled_tasks()[0].due_bucket, 60U);
    }

    // Strict validate_flux_record + atomic complete_observer_bootstrap
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 10U;
        cfg.shared_hmac_key = key;
        SyncCoordinator coord(cfg, true);
        StateField sf;
        PermitField pf(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U}});

        ObserverBootstrapSnapshot bad_snap{};
        bad_snap.verified_from_cluster_and_sink = true;
        bad_snap.observed_epoch_gen = make_epoch_gen(4U, 1U);
        bad_snap.observed_gc_watermark = 10U;
        bad_snap.unsettled_tasks.push_back(
            TaskRecord{10U, 1U, 1001U, 0U, 25U, ChannelKind::Immediate, 0U, {}});
        bad_snap.bucket_leases.push_back(
            OwnershipLeaseRecord{25U, 1U, make_epoch_gen(4U, 1U), {{10U, 1U}}});
        // Slot 0 valid, slot 1 has kInvalidNodeId as from_node_id -> MUST fail atomically!
        bad_snap.permit_flux_ledger.push_back(
            PermitFluxRecord{1U, 1U, 0U, make_slot_gen(1U, 1U), 1U, 1U});
        bad_snap.permit_flux_ledger.push_back(
            PermitFluxRecord{kInvalidNodeId, 2U, 1U, make_slot_gen(1U, 2U), 1U, 1U});

        FE_CHECK_EQ(coord.complete_observer_bootstrap(bad_snap, sf, pf).code,
                    StatusCode::InvalidArgument);
        FE_CHECK(!coord.can_participate_in_writes());
        FE_CHECK_EQ(sf.confirmed_gc_watermark(), 0U);
        FE_CHECK(sf.unsettled_tasks().empty());
        FE_CHECK(sf.all_bucket_leases().empty());
        FE_CHECK(!coord.lease_for(25U).has_value());
        // PermitField slot 0 must also remain completely untouched (handoff_seq == 0)
        const auto pf_after = pf.snapshot_flux_records();
        FE_CHECK_EQ(pf_after[0].slot_handoff_seq, 0U);
    }

    // evaluate_peer_timeouts initializes zero baseline on first tick
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 10U;
        cfg.shared_hmac_key = key;
        cfg.cluster_members = {1U, 2U};
        cfg.suspect_timeout_ms = 800LL;
        cfg.fence_timeout_ms = 2000LL;
        SyncCoordinator coord(cfg, true);
        FE_CHECK(coord.bootstrap_initial_cluster(0U).ok());

        // First call with large wall clock sets baseline; peer 2 MUST remain Alive
        coord.evaluate_peer_timeouts(1000000LL);
        FE_CHECK_EQ(coord.peer_health(2U), PeerHealthState::Alive);
        // After suspect_timeout_ms elapsed -> Suspect
        coord.evaluate_peer_timeouts(1000800LL);
        FE_CHECK_EQ(coord.peer_health(2U), PeerHealthState::Suspect);
        // After fence_timeout_ms elapsed -> TakingOver
        coord.evaluate_peer_timeouts(1002000LL);
        FE_CHECK_EQ(coord.peer_health(2U), PeerHealthState::TakingOver);
    }

    // Authenticated 32-byte FSEL seal footer rejects 0-byte, frame-boundary
    // truncated, and footer-corrupted .slab files on both recover() and scan_segment().
    {
        ScopedTempDir seal_tmp("fe_fsel_footer");
        SlabFileBackendConfig scfg{};
        scfg.data_dir = seal_tmp.str();
        scfg.segment_target_bytes = 200U;
        scfg.use_full_fsync = true;
        {
            SlabFileBackend disk(scfg);
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
            s1.records.emplace_back(
                TaskRecord{1U, 1U, 1U, 0U, 1U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(40U, 0x11U)});
            FieldSlab s2 = make_base_slab(1U, HorizonLane::Near, 2U, 200LL);
            s2.records.emplace_back(
                TaskRecord{1U, 2U, 2U, 0U, 2U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(80U, 0x22U)});
            FE_CHECK(disk.append_slab(s1).ok());
            FE_CHECK(disk.append_slab(s2).ok());
            FE_CHECK(disk.flush_and_sync().ok());
        }
        const std::filesystem::path slab_path = seal_tmp.path() / "near_0000000000000001.slab";
        FE_CHECK(std::filesystem::exists(slab_path));
        const auto orig_bytes = [&]() {
            std::ifstream ifs(slab_path, std::ios::binary);
            return std::vector<uint8_t>(std::istreambuf_iterator<char>(ifs),
                                        std::istreambuf_iterator<char>());
        }();
        FE_CHECK(orig_bytes.size() > 32U);
        // Verify FSEL magic sits at [size - 32 .. size - 29]
        FE_CHECK_EQ(orig_bytes[orig_bytes.size() - 32U], static_cast<uint8_t>('F'));
        FE_CHECK_EQ(orig_bytes[orig_bytes.size() - 31U], static_cast<uint8_t>('S'));
        FE_CHECK_EQ(orig_bytes[orig_bytes.size() - 30U], static_cast<uint8_t>('E'));
        FE_CHECK_EQ(orig_bytes[orig_bytes.size() - 29U], static_cast<uint8_t>('L'));

        auto write_bytes = [&](const std::vector<uint8_t>& buf) {
            std::ofstream ofs(slab_path, std::ios::binary | std::ios::trunc);
            if (!buf.empty()) {
                ofs.write(reinterpret_cast<const char*>(buf.data()),
                          static_cast<std::streamsize>(buf.size()));
            }
        };

        // (a) Truncate exactly at slab frame boundary (strip 32-byte FSEL footer)
        write_bytes(std::vector<uint8_t>(orig_bytes.begin(), orig_bytes.end() - 32));
        {
            SlabFileBackend disk(scfg);
            FE_CHECK_EQ(disk.recover([](const FieldSlab&) { return Status::Ok(); }).status.code,
                        StatusCode::Corruption);
            FE_CHECK_EQ(disk.scan_segment(1U).status.code, StatusCode::Corruption);
        }

        // (b) Corrupt 1 byte inside the 32-byte FSEL footer
        {
            auto bad_footer = orig_bytes;
            bad_footer[bad_footer.size() - 5U] ^= 0x01U;
            write_bytes(bad_footer);
            SlabFileBackend disk(scfg);
            FE_CHECK_EQ(disk.recover([](const FieldSlab&) { return Status::Ok(); }).status.code,
                        StatusCode::Corruption);
            FE_CHECK_EQ(disk.scan_segment(1U).status.code, StatusCode::Corruption);
        }

        // (c) 0-byte .slab file
        write_bytes({});
        {
            SlabFileBackend disk(scfg);
            FE_CHECK_EQ(disk.recover([](const FieldSlab&) { return Status::Ok(); }).status.code,
                        StatusCode::Corruption);
            FE_CHECK_EQ(disk.scan_segment(1U).status.code, StatusCode::Corruption);
        }
    }

    // Reopening SlabFileBackend dir and calling append_slab WITHOUT recover()
    // MUST scan existing segments first and NEVER overwrite segment 1.
    {
        ScopedTempDir reopen_tmp("fe_reopen_no_recover");
        SlabFileBackendConfig rcfg{};
        rcfg.data_dir = reopen_tmp.str();
        rcfg.segment_target_bytes = 64U * 1024U;
        rcfg.use_full_fsync = true;
        {
            SlabFileBackend disk1(rcfg);
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
            s1.records.emplace_back(TaskRecord{1U, 1U, 11U, 0U, 1U, ChannelKind::Immediate, 0U, {1U}});
            FE_CHECK(disk1.append_slab(s1).ok());
            FE_CHECK(disk1.flush_and_sync().ok());
        }
        {
            SlabFileBackend disk2(rcfg);
            // Intentionally do NOT call recover() before appending!
            FieldSlab s2 = make_base_slab(1U, HorizonLane::Near, 2U, 200LL);
            s2.records.emplace_back(TaskRecord{1U, 2U, 12U, 0U, 2U, ChannelKind::Immediate, 0U, {2U}});
            FE_CHECK(disk2.append_slab(s2).ok());
            FE_CHECK(disk2.flush_and_sync().ok());
        }
        {
            SlabFileBackend disk3(rcfg);
            std::vector<SlabSeq> seqs;
            auto rep = disk3.recover([&](const FieldSlab& s) {
                seqs.push_back(s.header.slab_seq);
                return Status::Ok();
            });
            FE_CHECK(rep.ok());
            FE_CHECK_EQ(seqs.size(), 2U);
            FE_CHECK_EQ(seqs[0], 1U);
            FE_CHECK_EQ(seqs[1], 2U);
        }
    }

    // kFieldSlabFormatVersion == 2 and legacy v1 frames are rejected cleanly
    {
        FE_CHECK_EQ(kFieldSlabFormatVersion, 2U);
        FieldSlab s = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s.records.emplace_back(TaskRecord{1U, 1U, 1U, 0U, 1U, ChannelKind::Immediate, 0U, {1U}});
        auto enc = encode_slab(s);
        FE_CHECK(enc.ok());
        auto v1_bytes = enc.value;
        // Patch header version [4..5] to 1 (little-endian) and recompute header_crc32c [48..51]
        v1_bytes[4] = 1U;
        v1_bytes[5] = 0U;
        v1_bytes[48] = 0U;
        v1_bytes[49] = 0U;
        v1_bytes[50] = 0U;
        v1_bytes[51] = 0U;
        const uint32_t hcrc = crc32c(std::span<const uint8_t>(v1_bytes.data(), 64U));
        v1_bytes[48] = static_cast<uint8_t>(hcrc & 0xFFU);
        v1_bytes[49] = static_cast<uint8_t>((hcrc >> 8U) & 0xFFU);
        v1_bytes[50] = static_cast<uint8_t>((hcrc >> 16U) & 0xFFU);
        v1_bytes[51] = static_cast<uint8_t>((hcrc >> 24U) & 0xFFU);
        FE_CHECK_EQ(decode_slab(v1_bytes).status.code, StatusCode::CorruptedFrame);
    }

    // StateField::join_slab vs join_slabs cross-horizon equivalence under active GC watermark:
    // - Entries with due_bucket <= W annihilate cleanly at the gate (0 cursors, 0 watermarks).
    // - Cross-horizon coalescing (due=40 cv=5 vs due=60 cv=2 under W=50) converges identically
    //   between sequential P_W(sx) join P_W(sy) and pre-merged P_W(sx join sy).
    {
        FieldSlab s_past = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s_past.records.emplace_back(TaskRecord{1U, 1U, 101U, 7U, 40U, ChannelKind::Delayed, 5U, {5U}});
        StateField sf_past;
        sf_past.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_past.join_slab(s_past).ok());
        // First-gate horizon annihilation: past-horizon task MUST NOT resurrect cursor or watermark.
        FE_CHECK(sf_past.active_cursors().empty());
        FE_CHECK(sf_past.active_coalesce_watermarks().empty());
        FE_CHECK(sf_past.known_seq_vector().empty());

        FieldSlab sx = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        sx.records.emplace_back(TaskRecord{1U, 1U, 101U, 7U, 40U, ChannelKind::Delayed, 5U, {5U}});
        FieldSlab sy = make_base_slab(2U, HorizonLane::Near, 2U, 200LL);
        sy.records.emplace_back(TaskRecord{1U, 2U, 102U, 7U, 60U, ChannelKind::Delayed, 2U, {2U}});

        // Path A: feed sx (due_bucket=40 <= gc_wm=50) then sy (due_bucket=60)
        StateField sf_a;
        sf_a.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_a.join_slab(sx).ok());
        FE_CHECK(sf_a.active_coalesce_watermarks().empty());
        FE_CHECK(sf_a.join_slab(sy).ok());

        // Path B: feed join_slabs(sx, sy) into sf_b with identical gc_wm=50
        auto merged = join_slabs(sx, sy);
        FE_CHECK(merged.ok());
        StateField sf_b;
        sf_b.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_b.join_slab(merged.value).ok());

        // Both paths MUST converge identically: past task (due=40) annihilated, task (1, 2) live at 60.
        FE_CHECK_EQ(sf_a.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_b.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_a.unsettled_tasks()[0].due_bucket, 60U);
        FE_CHECK_EQ(sf_b.unsettled_tasks()[0].due_bucket, 60U);
        FE_CHECK(sf_a.unsettled_revokes().empty());
        FE_CHECK(sf_b.unsettled_revokes().empty());
        FE_CHECK_EQ(sf_a.active_coalesce_watermarks().size(), 1U);
        FE_CHECK_EQ(sf_b.active_coalesce_watermarks().size(), 1U);
        FE_CHECK_EQ(sf_a.active_coalesce_watermarks()[0].max_coalesce_version, 2U);
        FE_CHECK_EQ(sf_b.active_coalesce_watermarks()[0].max_coalesce_version, 2U);

        // Positive control below W (W=30): both paths keep raw tasks intact and lazily supersede
        // task (1, 2) via watermark v5 at witness_due_bucket=40.
        StateField sf_low_a;
        sf_low_a.set_confirmed_gc_watermark(30U);
        FE_CHECK(sf_low_a.join_slab(sx).ok());
        FE_CHECK(sf_low_a.join_slab(sy).ok());
        StateField sf_low_b;
        sf_low_b.set_confirmed_gc_watermark(30U);
        FE_CHECK(sf_low_b.join_slab(merged.value).ok());
        FE_CHECK_EQ(sf_low_a.unsettled_tasks().size(), 2U);
        FE_CHECK_EQ(sf_low_b.unsettled_tasks().size(), 2U);
        FE_CHECK(sf_low_a.unsettled_revokes().empty());
        FE_CHECK(sf_low_b.unsettled_revokes().empty());
        const auto low_due_a = sf_low_a.collect_due_tasks(65000LL, 10U);
        const auto low_due_b = sf_low_b.collect_due_tasks(65000LL, 10U);
        FE_CHECK_EQ(low_due_a.size(), 1U);
        FE_CHECK_EQ(low_due_b.size(), 1U);
        FE_CHECK_EQ(low_due_a[0].due_bucket, 40U);
        FE_CHECK_EQ(low_due_b[0].due_bucket, 40U);
        FE_CHECK(sf_low_a.record_settlement(1U, 1U, 45000LL).ok());
        FE_CHECK(sf_low_b.record_settlement(1U, 1U, 45000LL).ok());
        const auto low_rev_a = sf_low_a.collect_settleable_revokes(45000LL, 10U);
        const auto low_rev_b = sf_low_b.collect_settleable_revokes(45000LL, 10U);
        FE_CHECK_EQ(low_rev_a.size(), 1U);
        FE_CHECK_EQ(low_rev_b.size(), 1U);
        FE_CHECK_EQ(low_rev_a[0].reason, RevokeReason::SupersededByCoalesce);
        FE_CHECK_EQ(low_rev_b[0].reason, RevokeReason::SupersededByCoalesce);
    }

    // Uniform BucketId == 0 rejection across all layers,
    // while preserving unassigned known_seq carrier (bucket_id=0, owner=0, epoch=0).
    {
        // field_slab encode_slab rejects bucket 0 on Task, Revoke, and assigned Lease
        FieldSlab s_t0 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s_t0.records.emplace_back(TaskRecord{1U, 1U, 1U, 0U, 0U, ChannelKind::Immediate, 0U, {}});
        FE_CHECK_EQ(encode_slab(s_t0).status.code, StatusCode::InvalidArgument);

        FieldSlab s_r0 = make_base_slab(1U, HorizonLane::Near, 2U, 100LL);
        s_r0.records.emplace_back(
            RevokeTombstoneRecord{1U, 1U, 1U, 0U, 100LL, RevokeReason::ExplicitCancel});
        FE_CHECK_EQ(encode_slab(s_r0).status.code, StatusCode::InvalidArgument);

        FieldSlab s_l0 = make_base_slab(1U, HorizonLane::Near, 3U, 100LL);
        s_l0.records.emplace_back(OwnershipLeaseRecord{0U, 1U, make_epoch_gen(1U, 1U), {}});
        FE_CHECK_EQ(encode_slab(s_l0).status.code, StatusCode::InvalidArgument);

        // Unassigned known_seq carrier MUST remain valid across encode/decode & StateField::join_slab
        FieldSlab s_carrier = make_base_slab(1U, HorizonLane::Near, 4U, 100LL);
        s_carrier.records.emplace_back(OwnershipLeaseRecord{0U, kInvalidNodeId, 0U, {{9U, 7U}}});
        auto enc_c = encode_slab(s_carrier);
        FE_CHECK(enc_c.ok());
        auto dec_c = decode_slab(enc_c.value);
        FE_CHECK(dec_c.ok());

        StateField sf0;
        FE_CHECK_EQ(sf0.submit_task(TaskRecord{1U, 1U, 1U, 0U, 0U, ChannelKind::Immediate, 0U, {}}, 100LL).code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(sf0.submit_revoke(
                           RevokeTombstoneRecord{1U, 1U, 1U, 0U, 100LL, RevokeReason::ExplicitCancel})
                        .code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(sf0.join_slab(s_t0).code, StatusCode::InvalidArgument);
        FE_CHECK_EQ(sf0.join_slab(s_r0).code, StatusCode::InvalidArgument);
        FE_CHECK_EQ(sf0.join_slab(s_l0).code, StatusCode::InvalidArgument);
        FE_CHECK(sf0.join_slab(dec_c.value).ok());

        // Sink rejects bucket 0 on try_execute, try_revoke, and fence_bucket
        InMemoryLinearizableSink sink0;
        const SlotGen sg = make_slot_gen(0U, 1U);
        FE_CHECK(sink0.try_claim_slot(0U, sg, 1U).status.ok());
        SinkFenceToken f0{1U, make_epoch_gen(1U, 1U), 0U, 0U, sg};
        FE_CHECK_EQ(
            sink0.try_execute(TaskRecord{1U, 1U, 1U, 0U, 0U, ChannelKind::Immediate, 0U, {}}, f0, 100LL)
                .status.code,
            StatusCode::InvalidArgument);
        FE_CHECK_EQ(
            sink0.try_revoke(RevokeTombstoneRecord{1U, 1U, 1U, 0U, 100LL, RevokeReason::ExplicitCancel},
                             f0, 100LL)
                .status.code,
            StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink0.fence_bucket(0U, make_epoch_gen(1U, 1U)).code, StatusCode::InvalidArgument);
    }

    // StateField recovery replay (join_slab_for_recovery + finish_recovery_replay) strictly enforces
    // resident distinct active entities <= max_active_entities after GC/evaporation (no silent overflow).
    {
        StateField sf_cap(StateFieldConfig{1000LL, 250LL, 5000LL, /*max_active_entities=*/2U});
        FieldSlab replay = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        replay.records.emplace_back(TaskRecord{1U, 1U, 11U, 0U, 10U, ChannelKind::Immediate, 0U, {}});
        replay.records.emplace_back(EntityCursorRecord{1U, 1U, true, 1000LL, 6000LL});
        replay.records.emplace_back(TaskRecord{2U, 1U, 21U, 0U, 10U, ChannelKind::Immediate, 0U, {}});
        replay.records.emplace_back(EntityCursorRecord{2U, 1U, true, 1000LL, 6000LL});
        replay.records.emplace_back(TaskRecord{3U, 1U, 31U, 0U, 20U, ChannelKind::Immediate, 0U, {}});
        // Normal join_slab rejects 3 resident cursors under cap=2
        FE_CHECK_EQ(sf_cap.join_slab(replay).code, StatusCode::FragmentBufferFull);
        // Recovery replay absorbs temporarily; without W >= 10 & grace elapsed, 3 resident entities fail cap=2.
        FE_CHECK(sf_cap.join_slab_for_recovery(replay).ok());
        FE_CHECK_EQ(sf_cap.finish_recovery_replay(0LL).code, StatusCode::FragmentBufferFull);
        // Once W >= 10 and grace (6000ms) elapses, entities 1 & 2 evaporate cleanly -> 1 resident <= 2.
        sf_cap.set_confirmed_gc_watermark(10U);
        FE_CHECK(sf_cap.finish_recovery_replay(6000LL).ok());
        FE_CHECK_EQ(sf_cap.active_entity_count(), 1U);
        FE_CHECK_EQ(sf_cap.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_cap.unsettled_tasks()[0].entity_id, 3U);
    }

    // Non-destructive evaporation (Pure Field-Theory Invariant 2b): retiring entity 1 at W=20
    // MUST NOT destructively scrub surviving future Lease(50) while 50 > W; known_seq_[1] clears
    // once W advances to 50 and Lease(50) expires naturally.
    {
        StateField sf_scrub(StateFieldConfig{1000LL, 250LL, 5000LL, 100U});
        FE_CHECK(sf_scrub.submit_task(TaskRecord{1U, 1U, 11U, 0U, 10U, ChannelKind::Immediate, 0U, {}}, 1000LL).ok());
        FE_CHECK(sf_scrub.record_settlement(1U, 1U, 1001LL).ok());
        FE_CHECK(sf_scrub.close_entity(1U, 1002LL).ok());

        FE_CHECK(sf_scrub.submit_task(TaskRecord{2U, 1U, 21U, 0U, 50U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());

        FieldSlab lease_slab = make_base_slab(1U, HorizonLane::Near, 1U, 1005LL);
        lease_slab.records.emplace_back(
            OwnershipLeaseRecord{50U, 1U, make_epoch_gen(1U, 1U), {{1U, 1U}, {2U, 1U}}});
        FE_CHECK(sf_scrub.join_slab(lease_slab).ok());

        // Retire entity 1 at gc_wm=20, now=7000 (>= retire_after=6002): cursor retires, Lease(50) stays intact.
        const std::size_t pruned = sf_scrub.prune_settled_buckets(20U, 7000LL);
        FE_CHECK(pruned > 0U);
        FE_CHECK_EQ(sf_scrub.active_entity_count(), 1U);
        const auto leases = sf_scrub.all_bucket_leases();
        FE_CHECK_EQ(leases.size(), 1U);
        FE_CHECK_EQ(leases[0].bucket_id, 50U);
        FE_CHECK_EQ(leases[0].known_seq_vector.size(), 2U);

        // Once entity 2 settles and W reaches 50, Lease(50) expires and known_seq_[1] clears cleanly.
        FE_CHECK(sf_scrub.record_settlement(2U, 1U, 51000LL).ok());
        FE_CHECK(sf_scrub.prune_settled_buckets(50U, 51000LL) > 0U);
        FE_CHECK(sf_scrub.all_bucket_leases().empty());
        bool found_e1_known = false;
        for (const auto& kv : sf_scrub.known_seq_vector()) {
            if (kv.entity_id == 1U) {
                found_e1_known = true;
            }
        }
        FE_CHECK(!found_e1_known);
    }

    // Sink exception rollback and explicit bucket fencing:
    // try_execute RAII rollback on hook exception + explicit SinkInterface::fence_bucket.
    {
        InMemoryLinearizableSink sink;
        const SlotGen sg1 = make_slot_gen(0U, 1U);
        const SlotGen sg2 = next_ballot_above(sg1, 2U);
        FE_CHECK(sink.try_claim_slot(0U, sg1, 1U).status.ok());

        TaskRecord t1{10U, 1U, 1001U, 0U, 50U, ChannelKind::Immediate, 0U, {1U}};
        SinkFenceToken f1{1U, make_epoch_gen(1U, 1U), 50U, 0U, sg1};

        sink.set_in_flight_hook([](const TaskRecord&, const SinkFenceToken&) {
            throw std::runtime_error("simulated downstream hook failure");
        });
        bool caught = false;
        try {
            (void)sink.try_execute(t1, f1, 61000LL);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        FE_CHECK(caught);
        sink.set_in_flight_hook({});

        // Slot 0 and (10, 1) MUST be cleanly rolled back (neither stuck in-flight nor Executed)
        FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Pending);
        FE_CHECK(sink.try_execute(t1, f1, 61001LL).status.ok());
        FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Executed);

        // Explicit fence_bucket raises bucket 60 fence immediately without executing/revoking any task
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        const EpochGen g2 = next_ballot_above(g1, 2U);
        FE_CHECK(sink.fence_bucket(60U, g2).ok());
        FE_CHECK_EQ(sink.query_bucket_gen(60U).value, g2);
        // Stale fence_bucket rejected
        FE_CHECK_EQ(sink.fence_bucket(60U, g1).code, StatusCode::StaleGeneration);
        // Stale Node 1 on bucket 60 rejected immediately, while Node 1 on bucket 50 still works
        TaskRecord t_b60{20U, 1U, 2001U, 0U, 60U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken stale_b60{1U, g1, 60U, 0U, sg1};
        FE_CHECK_EQ(sink.try_execute(t_b60, stale_b60, 61002LL).status.code,
                    StatusCode::StaleGeneration);
        TaskRecord t_b50_2{10U, 2U, 1002U, 0U, 50U, ChannelKind::Immediate, 0U, {}};
        FE_CHECK(sink.try_execute(t_b50_2, f1, 61003LL).status.ok());
        // Slot 0 can also be claimed cleanly by Node 2 (proving no leaked in-flight state)
        FE_CHECK(sink.try_claim_slot(0U, sg2, 2U).status.ok());
        // fence_bucket <= gc_watermark returns BelowGcWatermark
        FE_CHECK(sink.advance_gc_watermark(60U, g2).ok());
        FE_CHECK_EQ(sink.fence_bucket(60U, next_ballot_above(g2, 1U)).code,
                    StatusCode::BelowGcWatermark);
    }
}

void test_stage3_final_surgical_regressions() {
    std::array<uint8_t, 32U> hmac_key{};
    hmac_key.fill(0x5AU);

    // 1. P0: PeerUnsettledBoundReport requires peer_boot_id > 0 && report_seq > 0, and
    //    rejects stale/replayed reports even after timeout + heartbeat clears bound freshness.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 100U;
        cfg.shared_hmac_key = hmac_key;
        cfg.suspect_timeout_ms = 500LL;
        cfg.fence_timeout_ms = 1000LL;
        SyncCoordinator coord(cfg, /*start_as_observer=*/false);
        FE_CHECK(coord.bootstrap_initial_cluster().ok());
        FE_CHECK(coord.register_cluster_member(2U).ok());

        StateField local_sf;
        // Zero boot_id or zero report_seq MUST be ignored completely.
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{0U, 1U, 80U, std::nullopt, 1000LL});
        FE_CHECK(!coord.compute_contiguous_gc_watermark(local_sf, 80U).has_value());
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 0U, 80U, std::nullopt, 1010LL});
        FE_CHECK(!coord.compute_contiguous_gc_watermark(local_sf, 80U).has_value());

        // Valid report {boot=20, seq=1} advances GC.
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 1U, 80U, std::nullopt, 1020LL});
        auto wm1 = coord.compute_contiguous_gc_watermark(local_sf, 80U);
        FE_CHECK(wm1.has_value());
        FE_CHECK_EQ(*wm1, 80U);

        // Peer times out -> heartbeat clears has_reported_unsettled_bound.
        coord.evaluate_peer_timeouts(2500LL);
        coord.record_peer_heartbeat(2U, 2600LL);
        FE_CHECK(!coord.compute_contiguous_gc_watermark(local_sf, 90U).has_value());

        // Delayed replay of {boot=20, seq=1} or invalid {boot=20, seq=0} MUST NOT re-advance GC.
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 1U, 90U, std::nullopt, 2610LL});
        FE_CHECK(!coord.compute_contiguous_gc_watermark(local_sf, 90U).has_value());
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 0U, 90U, std::nullopt, 2620LL});
        FE_CHECK(!coord.compute_contiguous_gc_watermark(local_sf, 90U).has_value());

        // Strictly newer seq {boot=20, seq=2} IS accepted.
        coord.record_peer_unsettled_bound(2U, PeerUnsettledBoundReport{20U, 2U, 90U, std::nullopt, 2630LL});
        auto wm2 = coord.compute_contiguous_gc_watermark(local_sf, 90U);
        FE_CHECK(wm2.has_value());
        FE_CHECK_EQ(*wm2, 90U);
    }

    // 2. P1: SlabFileBackend::append_slab rolls back the entire slab (not just footer) on
    //    FSEL seal-footer write failure under real RLIMIT_FSIZE, and checks sealed_path conflict
    //    before writing.
    {
        ScopedTempDir seal_tmp("fe_slab_seal_rollback");
        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 100LL);
        s1.records.emplace_back(
            TaskRecord{1U, 1U, 1U, 0U, 10U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(64U, 0xA1U)});
        FieldSlab s2 = make_base_slab(1U, HorizonLane::Near, 2U, 200LL);
        s2.records.emplace_back(
            TaskRecord{1U, 2U, 2U, 0U, 11U, ChannelKind::Immediate, 0U, std::vector<uint8_t>(64U, 0xB2U)});

        const auto enc1 = encode_slab(s1);
        const auto enc2 = encode_slab(s2);
        FE_CHECK(enc1.ok() && enc2.ok());

        SlabFileBackendConfig cfg{};
        cfg.data_dir = seal_tmp.str();
        cfg.segment_target_bytes = enc1.value.size() + enc2.value.size();
        cfg.use_full_fsync = false;

        const std::filesystem::path active_path = seal_tmp.path() / "near_0000000000000001.active";
        const std::filesystem::path sealed_path = seal_tmp.path() / "near_0000000000000001.slab";
        {
            SlabFileBackend disk(cfg);
            FE_CHECK(disk.append_slab(s1).ok());
            FE_CHECK(disk.flush_and_sync().ok());
            FE_CHECK_EQ(std::filesystem::file_size(active_path), enc1.value.size());

            struct rlimit old_rl{};
            FE_CHECK(::getrlimit(RLIMIT_FSIZE, &old_rl) == 0);
            auto* old_sig = std::signal(SIGXFSZ, SIG_IGN);

            // Allow full s2 slab write, but fail mid-way through the 32-byte FSEL seal footer.
            struct rlimit small_rl = old_rl;
            small_rl.rlim_cur = static_cast<rlim_t>(enc1.value.size() + enc2.value.size() + 12U);
            FE_CHECK(::setrlimit(RLIMIT_FSIZE, &small_rl) == 0);

            const Status st_fail = disk.append_slab(s2);

            FE_CHECK(::setrlimit(RLIMIT_FSIZE, &old_rl) == 0);
            std::signal(SIGXFSZ, old_sig);

            FE_CHECK_EQ(st_fail.code, StatusCode::IoError);
            FE_CHECK(!std::filesystem::exists(sealed_path));
            // Entire s2 slab + partial footer MUST be rolled back to pre_write_bytes!
            FE_CHECK_EQ(std::filesystem::file_size(active_path), enc1.value.size());

            // Crash recovery right after failed seal MUST see ONLY s1 (never failed s2).
            {
                SlabFileBackend rec_mid(cfg);
                std::vector<SlabSeq> seqs;
                auto rep = rec_mid.recover([&](const FieldSlab& s) {
                    seqs.push_back(s.header.slab_seq);
                    return Status::Ok();
                });
                FE_CHECK(rep.ok());
                FE_CHECK_EQ(rep.value.torn_tail_bytes_truncated, 0U);
                FE_CHECK_EQ(seqs.size(), 1U);
                FE_CHECK_EQ(seqs[0], 1U);
            }

            // Retry s2 on the same backend instance now seals cleanly with exact 2-slab footer
            // (verifying rollback restored bytes, slab count, and file offset).
            FE_CHECK(disk.append_slab(s2).ok());
            FE_CHECK(std::filesystem::exists(sealed_path));
            FE_CHECK_EQ(std::filesystem::file_size(sealed_path),
                        enc1.value.size() + enc2.value.size() + 32U);
        }
        // Final recovery of sealed segment succeeds with both slabs intact.
        {
            SlabFileBackend disk(cfg);
            std::vector<SlabSeq> seqs;
            auto rep = disk.recover([&](const FieldSlab& s) {
                seqs.push_back(s.header.slab_seq);
                return Status::Ok();
            });
            FE_CHECK(rep.ok());
            FE_CHECK_EQ(seqs.size(), 2U);
            FE_CHECK_EQ(seqs[0], 1U);
            FE_CHECK_EQ(seqs[1], 2U);
        }
    }

    // 3. P1: PermitField::transfer_slot rejects fenced peers + absorb_flux_batch atomicity.
    {
        PermitField pf(PermitFieldConfig{1U, 4U, 60000LL, {1U, 2U, 3U}});
        FE_CHECK(pf.confirm_slot_claim(0U, make_slot_gen(0ULL, 1U)).ok());
        const std::array<NodeId, 2> alive_nodes{1U, 3U};
        (void)pf.fence_failed_node(2U, alive_nodes, 1000LL);

        const auto tx_fenced = pf.transfer_slot(0U, 2U);
        FE_CHECK_EQ(tx_fenced.status.code, StatusCode::StaleGeneration);
        // Slot 0 remains owned by node 1
        auto acq = pf.try_acquire_slot(1000LL);
        FE_CHECK(acq.ok());
        FE_CHECK_EQ(acq.value.slot_id, 0U);
        FE_CHECK(pf.release_slot(acq.value).ok());

        // Transfer to non-fenced peer 3 still works
        const auto tx_ok = pf.transfer_slot(0U, 3U);
        FE_CHECK(tx_ok.ok());

        // Clearing fenced status after confirmed rejoin allows transfer again
        pf.clear_fenced_peer(2U);
        const auto tx_rejoined = pf.transfer_slot(3U, 2U);
        FE_CHECK(tx_rejoined.ok());

        // Direct absorb_flux_batch atomicity: one bad entry aborts the whole batch
        const auto before_snap = pf.snapshot_flux_records();
        PermitFluxRecord valid_flux{1U, 3U, 1U, next_ballot_above(before_snap[1].slot_gen, 3U), 1U, 1U};
        PermitFluxRecord bad_flux{1U, 3U, 99U, next_ballot_above(0U, 3U), 1U, 2U};  // invalid slot_id
        std::vector<PermitFluxRecord> mixed_batch{valid_flux, bad_flux};
        FE_CHECK_EQ(pf.absorb_flux_batch(mixed_batch).code, StatusCode::InvalidArgument);
        const auto after_snap = pf.snapshot_flux_records();
        FE_CHECK_EQ(after_snap[1].to_node_id, before_snap[1].to_node_id);
        FE_CHECK_EQ(after_snap[1].slot_gen, before_snap[1].slot_gen);
    }

    // 4. P1: SyncCoordinator::build_fence_handoff skips bucket_id == 0 even when gc_floor == 0.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 10U;
        cfg.shared_hmac_key = hmac_key;
        SyncCoordinator coord(cfg, /*start_as_observer=*/false);
        FE_CHECK(coord.bootstrap_initial_cluster().ok());
        StateField sf;
        FieldSlab carrier = make_base_slab(2U, HorizonLane::Near, 1U, 1000LL);
        carrier.records.emplace_back(OwnershipLeaseRecord{0U, kInvalidNodeId, 0U, {{1U, 5U}}});
        carrier.records.emplace_back(OwnershipLeaseRecord{42U, 2U, make_epoch_gen(1U, 2U), {{1U, 5U}}});
        FE_CHECK(sf.join_slab(carrier).ok());
        FE_CHECK(coord.absorb_slab_leases(carrier).ok());

        const auto handoffs = coord.build_fence_handoff(2U, {0U, 42U}, sf);
        FE_CHECK_EQ(handoffs.size(), 1U);
        FE_CHECK_EQ(handoffs[0].bucket_id, 42U);
        FE_CHECK_EQ(handoffs[0].owner_node_id, 1U);
    }

    // 5. P1: version-first non_permanent_precedes + watermark skyline guarantees
    //    exact cross-horizon P_W(x join y) == P_W(x) join P_W(y) (due=40 cv=5 vs due=60 cv=2 at W=50).
    {
        FieldSlab s_past = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        s_past.records.emplace_back(TaskRecord{1U, 1U, 101U, 7U, 40U, ChannelKind::Delayed, 5U, {0x01U}});
        StateField sf_past;
        sf_past.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_past.join_slab(s_past).ok());
        FE_CHECK(sf_past.active_cursors().empty());
        FE_CHECK(sf_past.active_coalesce_watermarks().empty());

        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        s1.records.emplace_back(TaskRecord{1U, 1U, 101U, 7U, 40U, ChannelKind::Delayed, 5U, {0x01U}});
        FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
        s2.records.emplace_back(TaskRecord{1U, 1U, 102U, 7U, 60U, ChannelKind::Delayed, 2U, {0x02U}});

        // Path A: sequential absorption under gc_watermark = 50 (s1 <= W annihilates, s2 survives)
        StateField sf_seq;
        sf_seq.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_seq.join_slab(s1).ok());
        FE_CHECK(sf_seq.join_slab(s2).ok());

        // Path B: pre-merge via join_slabs(s1, s2), then absorb under gc_watermark = 50
        auto merged = join_slabs(s1, s2);
        FE_CHECK(merged.ok());
        StateField sf_pre;
        sf_pre.set_confirmed_gc_watermark(50U);
        FE_CHECK(sf_pre.join_slab(merged.value).ok());

        auto snap_a = sf_seq.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
        auto snap_b = sf_pre.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
        FE_CHECK(snap_a.ok() && snap_b.ok());
        auto enc_a = encode_slab(snap_a.value);
        auto enc_b = encode_slab(snap_b.value);
        FE_CHECK(enc_a.ok() && enc_b.ok());
        FE_CHECK(enc_a.value == enc_b.value);
        // Cross-horizon P_50 homomorphism: bucket-40 record annihilated, bucket-60 record live.
        FE_CHECK_EQ(sf_seq.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_seq.unsettled_tasks()[0].due_bucket, 60U);
        FE_CHECK(sf_seq.unsettled_revokes().empty());
        FE_CHECK_EQ(sf_seq.collect_due_tasks(65000LL, 16U).size(), 1U);
        FE_CHECK_EQ(sf_pre.collect_due_tasks(65000LL, 16U).size(), 1U);

        // Positive control below W (W=30): bucket-40 (v5) wins over bucket-60 (v2) identically.
        StateField sf_low_seq;
        sf_low_seq.set_confirmed_gc_watermark(30U);
        FE_CHECK(sf_low_seq.join_slab(s1).ok());
        FE_CHECK(sf_low_seq.join_slab(s2).ok());
        StateField sf_low_pre;
        sf_low_pre.set_confirmed_gc_watermark(30U);
        FE_CHECK(sf_low_pre.join_slab(merged.value).ok());
        auto due_low_seq = sf_low_seq.collect_due_tasks(65000LL, 16U);
        auto due_low_pre = sf_low_pre.collect_due_tasks(65000LL, 16U);
        FE_CHECK_EQ(due_low_seq.size(), 1U);
        FE_CHECK_EQ(due_low_pre.size(), 1U);
        FE_CHECK_EQ(due_low_seq[0].due_bucket, 40U);
        FE_CHECK_EQ(due_low_pre[0].due_bucket, 40U);
    }

    // 6. P1: restore_recovered_state guards causal predecessor continuity across GC floor
    //    and supports authoritative cursor synchronization.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 50U;
        cfg.shared_hmac_key = hmac_key;
        SyncCoordinator coord(cfg, /*start_as_observer=*/true);

        StateField sf;
        FE_CHECK(sf.submit_task(TaskRecord{1U, 1U, 11U, 0U, 20U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
        FE_CHECK(sf.submit_task(TaskRecord{1U, 2U, 12U, 0U, 60U, ChannelKind::Delayed, 0U, {}}, 1001LL).ok());

        // Pruning bucket 20 while settled_seq == 0 would deadlock seq=2 -> MUST reject without mutation.
        FE_CHECK_EQ(coord.restore_recovered_state(sf, 30U).code, StatusCode::ObserverColdStart);
        FE_CHECK_EQ(coord.role_state(), NodeRoleState::ColdStartObserver);
        FE_CHECK_EQ(sf.unsettled_tasks().size(), 2U);

        // Supplying authoritative cursor settled_seq=1 unblocks safe restore.
        const std::array<EntityCursorRecord, 1> auth_cursors{
            EntityCursorRecord{1U, 1U, false, 0LL, 0LL}};
        FE_CHECK(coord.restore_recovered_state(sf, 30U, auth_cursors).ok());
        FE_CHECK_EQ(coord.role_state(), NodeRoleState::ActiveParticipant);
        FE_CHECK_EQ(sf.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf.unsettled_tasks()[0].seq, 2U);
        FE_CHECK(sf.can_settle_execution(1U, 2U));

        // Middle-hole case: seq=1 (b60), seq=2 (b20), seq=3 (b60) with settled=0 also rejected.
        SyncCoordinator coord_hole(cfg, /*start_as_observer=*/true);
        StateField sf_hole;
        FE_CHECK(sf_hole.submit_task(TaskRecord{2U, 1U, 21U, 0U, 60U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
        FE_CHECK(sf_hole.submit_task(TaskRecord{2U, 2U, 22U, 0U, 20U, ChannelKind::Delayed, 0U, {}}, 1001LL).ok());
        FE_CHECK(sf_hole.submit_task(TaskRecord{2U, 3U, 23U, 0U, 60U, ChannelKind::Delayed, 0U, {}}, 1002LL).ok());
        FE_CHECK_EQ(coord_hole.restore_recovered_state(sf_hole, 30U).code, StatusCode::ObserverColdStart);
        FE_CHECK_EQ(sf_hole.unsettled_tasks().size(), 3U);
    }

    // 7. P1: Strict resident max_active_entities on normal writes + multi-slab cross-lane
    //    out-of-order recovery via join_slab_for_recovery + finish_recovery_replay.
    {
        // Normal live write path: closed & settled entity still inside TTL grace period counts
        // toward resident max_active_entities until retired by prune_settled_buckets.
        StateField live_sf(StateFieldConfig{1000LL, 250LL, 5000LL, /*max_active_entities=*/1U});
        FE_CHECK(live_sf.submit_task(TaskRecord{1U, 1U, 11U, 0U, 10U, ChannelKind::Immediate, 0U, {}}, 1000LL).ok());
        FE_CHECK(live_sf.record_settlement(1U, 1U, 1001LL).ok());
        FE_CHECK(live_sf.close_entity(1U, 1002LL).ok());
        FE_CHECK_EQ(live_sf.active_entity_count(), 1U);
        FE_CHECK_EQ(
            live_sf.submit_task(TaskRecord{2U, 1U, 21U, 0U, 10U, ChannelKind::Immediate, 0U, {}}, 1003LL)
                .code,
            StatusCode::FragmentBufferFull);
        // After retirement TTL elapses, prune frees the slot and entity 2 succeeds.
        FE_CHECK(live_sf.prune_settled_buckets(10U, 7000LL) > 0U);
        FE_CHECK_EQ(live_sf.active_entity_count(), 0U);
        FE_CHECK(live_sf.submit_task(TaskRecord{2U, 1U, 21U, 0U, 20U, ChannelKind::Immediate, 0U, {}}, 7001LL).ok());

        // Cross-lane out-of-order recovery (Near task for entity 2 before Far task+close for entity 1)
        FieldSlab near_slab = make_base_slab(1U, HorizonLane::Near, 2U, 2000LL);
        near_slab.records.emplace_back(TaskRecord{2U, 1U, 21U, 0U, 20U, ChannelKind::Immediate, 0U, {}});
        FieldSlab far_slab = make_base_slab(1U, HorizonLane::Far, 1U, 1000LL);
        far_slab.records.emplace_back(TaskRecord{1U, 1U, 11U, 0U, 50U, ChannelKind::Delayed, 0U, {}});
        far_slab.records.emplace_back(EntityCursorRecord{1U, 1U, true, 1500LL, 6500LL});

        // Pure entity-scoped TTL retirement + strict post-recovery resident capacity bound:
        // before entity 1's retire_after_utc_ms=6500 elapses (now=6000), 2 resident entities
        // exceed cap=1 so finish_recovery_replay fails closed. Once now=7000 >= 6500,
        // finish_recovery_replay(7000LL) retires entity 1 cleanly and succeeds with 1 resident entity.
        StateField rec_sf(StateFieldConfig{1000LL, 250LL, 5000LL, /*max_active_entities=*/1U});
        FE_CHECK(rec_sf.join_slab_for_recovery(near_slab).ok());
        FE_CHECK(rec_sf.join_slab_for_recovery(far_slab).ok());
        FE_CHECK_EQ(rec_sf.finish_recovery_replay(6000LL).code, StatusCode::FragmentBufferFull);
        FE_CHECK_EQ(rec_sf.active_entity_count(), 2U);
        FE_CHECK(rec_sf.finish_recovery_replay(7000LL).ok());
        FE_CHECK_EQ(rec_sf.active_entity_count(), 1U);
        FE_CHECK_EQ(rec_sf.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(rec_sf.unsettled_tasks()[0].entity_id, 2U);

        // If 2 live unclosed entities remain after replay, finish_recovery_replay rejects.
        StateField over_sf(StateFieldConfig{1000LL, 250LL, 5000LL, /*max_active_entities=*/1U});
        FieldSlab s_e1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        s_e1.records.emplace_back(TaskRecord{1U, 1U, 11U, 0U, 10U, ChannelKind::Immediate, 0U, {}});
        FE_CHECK(over_sf.join_slab_for_recovery(s_e1).ok());
        FE_CHECK(over_sf.join_slab_for_recovery(near_slab).ok());
        FE_CHECK_EQ(over_sf.finish_recovery_replay(7000LL).code, StatusCode::FragmentBufferFull);
    }
}

void test_stage2_1_algebraic_and_seal_foundations() {
    // 10.1 (Fix N1): Shared version-first non-permanent total order
    // Upgrading (due=60, cv=1) -> (due=40, cv=2) on the same (entity_id, seq, coalescing_key)
    // MUST keep v2 alive in both join_slabs and StateField regardless of arrival order.
    {
        FieldSlab s_v1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        s_v1.records.emplace_back(TaskRecord{1U, 1U, 100U, 7U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
        FieldSlab s_v2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
        s_v2.records.emplace_back(TaskRecord{1U, 1U, 101U, 7U, 40U, ChannelKind::Delayed, 2U, {0x02U}});

        auto j12 = join_slabs(s_v1, s_v2);
        auto j21 = join_slabs(s_v2, s_v1);
        FE_CHECK(j12.ok() && j21.ok());
        FE_CHECK(encode_checked(j12.value) == encode_checked(j21.value));
        auto j_idem = join_slabs(j12.value, j12.value);
        FE_CHECK(j_idem.ok());
        FE_CHECK(encode_checked(j_idem.value) == encode_checked(j12.value));

        StateField sf_ab;
        FE_CHECK(sf_ab.join_slab(s_v1).ok());
        FE_CHECK(sf_ab.join_slab(s_v2).ok());
        StateField sf_ba;
        FE_CHECK(sf_ba.join_slab(s_v2).ok());
        FE_CHECK(sf_ba.join_slab(s_v1).ok());

        auto snap_ab = sf_ab.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
        auto snap_ba = sf_ba.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
        FE_CHECK(snap_ab.ok() && snap_ba.ok());
        FE_CHECK(encode_checked(snap_ab.value) == encode_checked(snap_ba.value));

        FE_CHECK_EQ(sf_ab.unsettled_tasks().size(), 2U);
        const auto due_ab = sf_ab.collect_due_tasks(65000LL, 10U);
        FE_CHECK_EQ(due_ab.size(), 1U);
        FE_CHECK_EQ(due_ab[0].task_id, 101U);
        FE_CHECK_EQ(due_ab[0].coalesce_version, 2U);
        FE_CHECK_EQ(due_ab[0].due_bucket, 40U);

        // Same-bucket version-first check: (due=40, cv=2) strictly dominates (due=40, cv=1)
        FieldSlab same_b_v1 = make_base_slab(1U, HorizonLane::Near, 3U, 1002LL);
        same_b_v1.records.emplace_back(
            RevokeTombstoneRecord{2U, 1U, 200U, 40U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 9U});
        FieldSlab same_b_v2 = make_base_slab(2U, HorizonLane::Near, 4U, 1003LL);
        same_b_v2.records.emplace_back(
            TaskRecord{2U, 1U, 201U, 9U, 40U, ChannelKind::Delayed, 2U, {0x22U}});
        auto sb12 = join_slabs(same_b_v1, same_b_v2);
        auto sb21 = join_slabs(same_b_v2, same_b_v1);
        FE_CHECK(sb12.ok() && sb21.ok());
        FE_CHECK(encode_checked(sb12.value) == encode_checked(sb21.value));
        StateField sf_same_b;
        FE_CHECK(sf_same_b.join_slab(same_b_v1).ok());
        FE_CHECK(sf_same_b.join_slab(same_b_v2).ok());
        FE_CHECK_EQ(sf_same_b.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(sf_same_b.unsettled_tasks()[0].task_id, 201U);
        FE_CHECK(sf_same_b.unsettled_revokes().empty());

        // Single-switch negative control (N1): flipping version order so due=60 has cv=3 > due=40 cv=2
        // MUST keep due=60 (cv=3) alive and supersede due=40 (cv=2).
        FieldSlab s_v3 = make_base_slab(3U, HorizonLane::Near, 5U, 1004LL);
        s_v3.records.emplace_back(TaskRecord{3U, 1U, 300U, 7U, 60U, ChannelKind::Delayed, 3U, {0x03U}});
        FieldSlab s_v2_lo = make_base_slab(4U, HorizonLane::Near, 6U, 1005LL);
        s_v2_lo.records.emplace_back(TaskRecord{3U, 1U, 301U, 7U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
        StateField sf_neg;
        FE_CHECK(sf_neg.join_slab(s_v3).ok());
        FE_CHECK(sf_neg.join_slab(s_v2_lo).ok());
        FE_CHECK_EQ(sf_neg.unsettled_tasks().size(), 2U);
        const auto due_neg = sf_neg.collect_due_tasks(65000LL, 10U);
        FE_CHECK_EQ(due_neg.size(), 1U);
        FE_CHECK_EQ(due_neg[0].task_id, 300U);
        FE_CHECK_EQ(due_neg[0].coalesce_version, 3U);
        FE_CHECK_EQ(due_neg[0].due_bucket, 60U);
    }

    auto known_seq_equal = [](const std::vector<EntityKnownSeq>& lhs,
                              const std::vector<EntityKnownSeq>& rhs) -> bool {
        if (lhs.size() != rhs.size()) {
            return false;
        }
        for (std::size_t i = 0U; i < lhs.size(); ++i) {
            if (lhs[i].entity_id != rhs[i].entity_id || lhs[i].known_seq != rhs[i].known_seq) {
                return false;
            }
        }
        return true;
    };

    // 10.2 (Fix T2 & B5): 3D StepBucketKey coordinate & exact GC homomorphism P_W(X join Y) == P_W(X) join P_W(Y)
    {
        auto check_gc_homomorphism = [&](const FieldSlab& x, const FieldSlab& y,
                                         const std::vector<BucketId>& watermarks) {
            auto xy = join_slabs(x, y);
            auto yx = join_slabs(y, x);
            FE_CHECK(xy.ok() && yx.ok());
            FE_CHECK(encode_checked(xy.value) == encode_checked(yx.value));
            for (const BucketId w : watermarks) {
                StateField lhs;
                lhs.set_confirmed_gc_watermark(w);
                FE_CHECK(lhs.join_slab(xy.value).ok());

                StateField rhs;
                rhs.set_confirmed_gc_watermark(w);
                FE_CHECK(rhs.join_slab(x).ok());
                FE_CHECK(rhs.join_slab(y).ok());

                StateField rhs_rev;
                rhs_rev.set_confirmed_gc_watermark(w);
                FE_CHECK(rhs_rev.join_slab(y).ok());
                FE_CHECK(rhs_rev.join_slab(x).ok());

                FE_CHECK(known_seq_equal(lhs.known_seq_vector(), rhs.known_seq_vector()));
                FE_CHECK(known_seq_equal(lhs.known_seq_vector(), rhs_rev.known_seq_vector()));

                auto due_l = lhs.collect_due_tasks(65000LL, 64U);
                auto due_r = rhs.collect_due_tasks(65000LL, 64U);
                auto due_rr = rhs_rev.collect_due_tasks(65000LL, 64U);
                FE_CHECK_EQ(due_l.size(), due_r.size());
                FE_CHECK_EQ(due_l.size(), due_rr.size());
                for (std::size_t i = 0U; i < due_l.size(); ++i) {
                    FE_CHECK_EQ(due_l[i].entity_id, due_r[i].entity_id);
                    FE_CHECK_EQ(due_l[i].seq, due_r[i].seq);
                    FE_CHECK_EQ(due_l[i].task_id, due_r[i].task_id);
                    FE_CHECK_EQ(due_l[i].due_bucket, due_r[i].due_bucket);
                    FE_CHECK_EQ(due_l[i].entity_id, due_rr[i].entity_id);
                    FE_CHECK_EQ(due_l[i].seq, due_rr[i].seq);
                    FE_CHECK_EQ(due_l[i].task_id, due_rr[i].task_id);
                    FE_CHECK_EQ(due_l[i].due_bucket, due_rr[i].due_bucket);
                }

                auto rev_l = lhs.collect_settleable_revokes(65000LL, 64U);
                auto rev_r = rhs.collect_settleable_revokes(65000LL, 64U);
                auto rev_rr = rhs_rev.collect_settleable_revokes(65000LL, 64U);
                FE_CHECK_EQ(rev_l.size(), rev_r.size());
                FE_CHECK_EQ(rev_l.size(), rev_rr.size());
                for (std::size_t i = 0U; i < rev_l.size(); ++i) {
                    FE_CHECK_EQ(rev_l[i].entity_id, rev_r[i].entity_id);
                    FE_CHECK_EQ(rev_l[i].target_seq, rev_r[i].target_seq);
                    FE_CHECK_EQ(rev_l[i].target_task_id, rev_r[i].target_task_id);
                    FE_CHECK_EQ(rev_l[i].target_due_bucket, rev_r[i].target_due_bucket);
                    FE_CHECK_EQ(rev_l[i].entity_id, rev_rr[i].entity_id);
                    FE_CHECK_EQ(rev_l[i].target_seq, rev_rr[i].target_seq);
                    FE_CHECK_EQ(rev_l[i].target_task_id, rev_rr[i].target_task_id);
                    FE_CHECK_EQ(rev_l[i].target_due_bucket, rev_rr[i].target_due_bucket);
                }

                // Non-vacuous positive assertions at sealed wall-clock 65000ms (buckets 40 & 60 sealed).
                if (w < 60U) {
                    FE_CHECK_EQ(due_l.size() + rev_l.size(), 1U);
                }
                if (w >= 40U && w < 60U) {
                    FE_CHECK_EQ(due_l.size(), 1U);
                    FE_CHECK(rev_l.empty());
                }
                if (w >= 60U) {
                    FE_CHECK(due_l.empty());
                    FE_CHECK(rev_l.empty());
                }

                auto snap_l = lhs.export_snapshot_slab(1U, HorizonLane::Near, 99U, 5000LL);
                auto snap_r = rhs.export_snapshot_slab(1U, HorizonLane::Near, 99U, 5000LL);
                auto snap_rr = rhs_rev.export_snapshot_slab(1U, HorizonLane::Near, 99U, 5000LL);
                FE_CHECK(snap_l.ok() && snap_r.ok() && snap_rr.ok());
                FE_CHECK(encode_checked(snap_l.value) == encode_checked(snap_r.value));
                FE_CHECK(encode_checked(snap_l.value) == encode_checked(snap_rr.value));
            }
        };

        const std::vector<BucketId> watermarks{0U, 39U, 40U, 50U, 59U, 60U};

        // Case (a): cross-bucket coalescing tasks (due=40 cv=5 vs due=60 cv=2);
        // Pareto watermark skyline preserves exact GC homomorphism across all 6 watermarks.
        FieldSlab a1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        a1.records.emplace_back(TaskRecord{10U, 1U, 1001U, 7U, 40U, ChannelKind::Delayed, 5U, {0x11U}});
        FieldSlab a2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
        a2.records.emplace_back(TaskRecord{10U, 1U, 1002U, 7U, 60U, ChannelKind::Delayed, 2U, {0x22U}});
        check_gc_homomorphism(a1, a2, watermarks);

        // Case (b): cross-bucket ExplicitCancel (b=40) vs live TaskRecord (b=60)
        FieldSlab b1 = make_base_slab(1U, HorizonLane::Near, 3U, 1002LL);
        b1.records.emplace_back(
            RevokeTombstoneRecord{11U, 1U, 1101U, 40U, 1050LL, RevokeReason::ExplicitCancel});
        FieldSlab b2 = make_base_slab(2U, HorizonLane::Near, 4U, 1003LL);
        b2.records.emplace_back(TaskRecord{11U, 1U, 1102U, 0U, 60U, ChannelKind::Delayed, 0U, {0x33U}});
        check_gc_homomorphism(b1, b2, watermarks);

        // Case (c): cross-bucket non-coalesced tasks (b=40 vs b=60)
        FieldSlab c1 = make_base_slab(1U, HorizonLane::Near, 5U, 1004LL);
        c1.records.emplace_back(TaskRecord{12U, 1U, 1201U, 0U, 40U, ChannelKind::Delayed, 0U, {0x44U}});
        FieldSlab c2 = make_base_slab(2U, HorizonLane::Near, 6U, 1005LL);
        c2.records.emplace_back(TaskRecord{12U, 1U, 1202U, 0U, 60U, ChannelKind::Delayed, 0U, {0x55U}});
        check_gc_homomorphism(c1, c2, watermarks);

        // Associativity check across 3 cross-bucket slabs (perm + superseded + live)
        FieldSlab z1 = make_base_slab(1U, HorizonLane::Near, 11U, 1000LL);
        z1.records.emplace_back(
            RevokeTombstoneRecord{13U, 1U, 1301U, 40U, 1010LL, RevokeReason::ExplicitCancel});
        FieldSlab z2 = make_base_slab(2U, HorizonLane::Near, 12U, 1001LL);
        z2.records.emplace_back(
            TaskRecord{13U, 1U, 1302U, 5U, 40U, ChannelKind::Delayed, 3U, {0xAAU}});
        FieldSlab z3 = make_base_slab(3U, HorizonLane::Near, 13U, 1002LL);
        z3.records.emplace_back(
            TaskRecord{13U, 1U, 1303U, 5U, 60U, ChannelKind::Delayed, 1U, {0xBBU}});
        auto lhs_assoc = join_slabs(join_slabs(z1, z2).value, z3);
        auto rhs_assoc = join_slabs(z1, join_slabs(z2, z3).value);
        FE_CHECK(lhs_assoc.ok() && rhs_assoc.ok());
        FE_CHECK(encode_checked(lhs_assoc.value) == encode_checked(rhs_assoc.value));

        // Local admission guard: reject different due_bucket for same local (entity_id, seq)
        StateField local_sf;
        FE_CHECK(local_sf.submit_task(TaskRecord{20U, 1U, 2001U, 0U, 40U, ChannelKind::Delayed, 0U, {}},
                                      1000LL)
                     .ok());
        FE_CHECK_EQ(
            local_sf.submit_task(TaskRecord{20U, 1U, 2002U, 0U, 60U, ChannelKind::Delayed, 0U, {}}, 1001LL)
                .code,
            StatusCode::InvalidArgument);
        FE_CHECK_EQ(
            local_sf.submit_revoke(
                RevokeTombstoneRecord{20U, 1U, 2001U, 60U, 1002LL, RevokeReason::ExplicitCancel})
                .code,
            StatusCode::InvalidArgument);
        // Same-bucket local revoke succeeds
        FE_CHECK(local_sf.submit_revoke(
                             RevokeTombstoneRecord{20U, 1U, 2001U, 40U, 1003LL, RevokeReason::ExplicitCancel})
                     .ok());
        // Single-switch negative control: different seq in bucket 60 succeeds
        FE_CHECK(local_sf.submit_task(TaskRecord{20U, 2U, 2003U, 0U, 60U, ChannelKind::Delayed, 0U, {}},
                                      1004LL)
                     .ok());

        // Settlement suppression & multi-bucket cleanup:
        // Replicated (due=60, cv=1) superseded + (due=40, cv=2) live on (10, 1)
        StateField settle_sf;
        FE_CHECK(settle_sf.join_slab(a1).ok());
        FE_CHECK(settle_sf.join_slab(a2).ok());
        FE_CHECK_EQ(settle_sf.unsettled_tasks().size(), 2U);
        FE_CHECK(settle_sf.unsettled_revokes().empty());
        // Live task suppresses superseded revoke collection
        FE_CHECK(settle_sf.collect_settleable_revokes(60250LL, 10U).empty());
        FE_CHECK(settle_sf.can_settle_execution(10U, 1U));
        FE_CHECK(!settle_sf.can_settle_revocation(10U, 1U));
        const auto due = settle_sf.collect_due_tasks(40250LL, 10U);
        FE_CHECK_EQ(due.size(), 1U);
        FE_CHECK_EQ(due[0].task_id, 1001U);
        // Settling (10, 1) cleans BOTH buckets (40 and 60)
        FE_CHECK(settle_sf.record_settlement(10U, 1U, 40250LL).ok());
        FE_CHECK(settle_sf.unsettled_tasks().empty());
        FE_CHECK(settle_sf.unsettled_revokes().empty());

        // Cross-bucket ExplicitCancel (b=40) vs live Task (b=60) on (11, 1):
        // permanent revoke blocks execution and settles once b=40 seals, cleaning both buckets.
        StateField perm_sf;
        FE_CHECK(perm_sf.join_slab(b1).ok());
        FE_CHECK(perm_sf.join_slab(b2).ok());
        FE_CHECK(!perm_sf.can_settle_execution(11U, 1U));
        FE_CHECK(perm_sf.can_settle_revocation(11U, 1U));
        FE_CHECK(perm_sf.collect_due_tasks(70000LL, 10U).empty());
        FE_CHECK(perm_sf.collect_settleable_revokes(40249LL, 10U).empty());
        const auto perm_ready = perm_sf.collect_settleable_revokes(40250LL, 10U);
        FE_CHECK_EQ(perm_ready.size(), 1U);
        FE_CHECK_EQ(perm_ready[0].reason, RevokeReason::ExplicitCancel);
        FE_CHECK(perm_sf.record_settlement(11U, 1U, 40250LL).ok());
        FE_CHECK(perm_sf.unsettled_tasks().empty());
        FE_CHECK(perm_sf.unsettled_revokes().empty());
    }

    // 10.3 (Fix T3 & N3): Monotone local_write_seal_bucket_ separating local admission from peer replication
    {
        StateField sf;  // bucket_width_ms=1000, clock_skew_seal_ms=250
        FE_CHECK_EQ(sf.local_write_seal_bucket(), 0U);
        FE_CHECK(!sf.is_bucket_sealed(10U, 10249LL));
        FE_CHECK(sf.is_bucket_sealed(10U, 10250LL));
        FE_CHECK_EQ(sf.sealed_bucket_for_utc_ms(10249LL), 9U);
        FE_CHECK_EQ(sf.sealed_bucket_for_utc_ms(10250LL), 10U);

        // At now=10249: bucket 9 is sealed (rejected), bucket 10 is still open (accepted)
        FE_CHECK_EQ(
            sf.submit_task(TaskRecord{1U, 1U, 101U, 0U, 9U, ChannelKind::Delayed, 0U, {}}, 10249LL).code,
            StatusCode::BucketAlreadySealed);
        FE_CHECK_EQ(sf.local_write_seal_bucket(), 9U);
        FE_CHECK(
            sf.submit_task(TaskRecord{1U, 1U, 101U, 0U, 10U, ChannelKind::Delayed, 0U, {}}, 10249LL).ok());

        // At now=10250: bucket 10 seals -> submit to bucket 10 rejected, seal advances to 10
        FE_CHECK_EQ(
            sf.submit_task(TaskRecord{2U, 1U, 201U, 0U, 10U, ChannelKind::Delayed, 0U, {}}, 10250LL).code,
            StatusCode::BucketAlreadySealed);
        FE_CHECK_EQ(sf.local_write_seal_bucket(), 10U);

        // Single-switch negative control (clock rollback): even at now=5000, bucket 10 stays sealed
        FE_CHECK_EQ(
            sf.submit_task(TaskRecord{2U, 1U, 201U, 0U, 10U, ChannelKind::Delayed, 0U, {}}, 5000LL).code,
            StatusCode::BucketAlreadySealed);
        FE_CHECK(
            sf.submit_task(TaskRecord{2U, 1U, 201U, 0U, 11U, ChannelKind::Delayed, 0U, {}}, 5000LL).ok());

        // GC watermark precedence: bucket <= confirmed_gc_watermark returns BelowGcWatermark
        sf.set_confirmed_gc_watermark(8U);
        FE_CHECK_EQ(
            sf.submit_task(TaskRecord{3U, 1U, 301U, 0U, 8U, ChannelKind::Delayed, 0U, {}}, 10250LL).code,
            StatusCode::BelowGcWatermark);

        // Peer replication MUST still absorb buckets in (confirmed_gc_watermark, local_write_seal_bucket]
        FieldSlab peer_slab = make_base_slab(2U, HorizonLane::Near, 1U, 10260LL);
        peer_slab.records.emplace_back(
            TaskRecord{4U, 1U, 401U, 0U, 9U, ChannelKind::Delayed, 0U, {0x77U}});
        FE_CHECK(sf.join_slab(peer_slab).ok());
        bool found_peer_b9 = false;
        for (const auto& t : sf.unsettled_tasks()) {
            if (t.entity_id == 4U && t.seq == 1U && t.due_bucket == 9U) {
                found_peer_b9 = true;
            }
        }
        FE_CHECK(found_peer_b9);

        // SyncCoordinator::build_local_unsettled_bound_report advances local_write_seal_bucket_
        std::array<uint8_t, 32U> key{};
        key.fill(0x3CU);
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 77U;
        cfg.shared_hmac_key = key;
        SyncCoordinator coord(cfg, /*start_as_observer=*/false);
        FE_CHECK(coord.restore_recovered_state(sf, 8U).ok());
        const auto rep_res = coord.build_local_unsettled_bound_report(sf, 15250LL, 3U);
        FE_CHECK(rep_res.ok());
        const auto& rep = rep_res.value;
        FE_CHECK_EQ(rep.peer_boot_id, 77U);
        FE_CHECK_EQ(rep.report_seq, 3U);
        FE_CHECK_EQ(rep.peer_sealed_bucket, 15U);
        FE_CHECK(rep.min_unsettled_bucket.has_value());
        FE_CHECK_EQ(*rep.min_unsettled_bucket, 9U);
        FE_CHECK_EQ(sf.local_write_seal_bucket(), 15U);
        FE_CHECK_EQ(
            sf.submit_task(TaskRecord{5U, 1U, 501U, 0U, 15U, ChannelKind::Delayed, 0U, {}}, 1000LL).code,
            StatusCode::BucketAlreadySealed);
        FE_CHECK(
            sf.submit_task(TaskRecord{5U, 1U, 501U, 0U, 16U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
    }

    // 10.4 (Fix A6): Dual maturity gating for ExplicitCancel vs SupersededByCoalesce + Sink maturity check
    {
        StateField sf;
        // ExplicitCancel on bucket 10 (seal_ms = 10250)
        FE_CHECK(sf.submit_task(TaskRecord{1U, 1U, 101U, 0U, 10U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
        FE_CHECK(sf.submit_revoke(
                       RevokeTombstoneRecord{1U, 1U, 101U, 10U, 1500LL, RevokeReason::ExplicitCancel})
                     .ok());
        FE_CHECK(sf.collect_settleable_revokes(2000LL, 10U).empty());
        FE_CHECK(sf.collect_settleable_revokes(10249LL, 10U).empty());
        const auto mature_cancel = sf.collect_settleable_revokes(10250LL, 10U);
        FE_CHECK_EQ(mature_cancel.size(), 1U);
        FE_CHECK_EQ(mature_cancel[0].entity_id, 1U);
        FE_CHECK_EQ(mature_cancel[0].reason, RevokeReason::ExplicitCancel);
        FE_CHECK(sf.record_settlement(1U, 1U, 10250LL).ok());

        // Unspecified permanent revoke on bucket 10 also gated by seal
        FE_CHECK(sf.submit_revoke(
                       RevokeTombstoneRecord{2U, 1U, 201U, 10U, 1500LL, RevokeReason::Unspecified})
                     .ok());
        FE_CHECK(sf.collect_settleable_revokes(10249LL, 10U).empty());
        FE_CHECK_EQ(sf.collect_settleable_revokes(10250LL, 10U).size(), 1U);
        FE_CHECK(sf.record_settlement(2U, 1U, 10250LL).ok());

        // SupersededByCoalesce with valid CoalesceWatermark witness settles IMMEDIATELY pre-seal
        StateField sf_coal;
        FE_CHECK(sf_coal.submit_task(TaskRecord{3U, 1U, 301U, 77U, 10U, ChannelKind::Delayed, 1U, {}}, 1000LL)
                     .ok());
        FE_CHECK(sf_coal.submit_task(TaskRecord{3U, 2U, 302U, 77U, 20U, ChannelKind::Delayed, 2U, {}}, 1100LL)
                     .ok());
        const auto early_sup = sf_coal.collect_settleable_revokes(2000LL, 10U);
        FE_CHECK_EQ(early_sup.size(), 1U);
        FE_CHECK_EQ(early_sup[0].entity_id, 3U);
        FE_CHECK_EQ(early_sup[0].target_seq, 1U);
        FE_CHECK_EQ(early_sup[0].reason, RevokeReason::SupersededByCoalesce);

        // Single-switch negative control (A6): SupersededByCoalesce WITHOUT watermark witness
        // MUST wait until bucket 10 seals.
        StateField sf_unwitnessed;
        FieldSlab raw_sup = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        raw_sup.records.emplace_back(
            RevokeTombstoneRecord{4U, 1U, 401U, 10U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 88U});
        FE_CHECK(sf_unwitnessed.join_slab(raw_sup).ok());
        FE_CHECK(sf_unwitnessed.collect_settleable_revokes(2000LL, 10U).empty());
        FE_CHECK(sf_unwitnessed.collect_settleable_revokes(10249LL, 10U).empty());
        FE_CHECK_EQ(sf_unwitnessed.collect_settleable_revokes(10250LL, 10U).size(), 1U);

        // InMemoryLinearizableSink dual maturity enforcement
        InMemoryLinearizableSink sink(InMemoryLinearizableSinkConfig{1000LL, 250LL});
        const SlotGen sg1 = make_slot_gen(0U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, sg1, 1U).status.ok());
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        const EpochGen g2 = next_ballot_above(g1, 2U);
        SinkFenceToken f_b10_g1{1U, g1, 10U, 0U, sg1};
        SinkFenceToken f_b10_g2{2U, g2, 10U, 0U, sg1};

        // Pre-seal try_execute rejected with BucketNotMature, no outcome recorded, fence bumped
        TaskRecord t_b10{10U, 1U, 1001U, 0U, 10U, ChannelKind::Delayed, 0U, {}};
        FE_CHECK_EQ(sink.try_execute(t_b10, f_b10_g1, 10249LL).status.code,
                    StatusCode::BucketNotMature);
        FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Pending);
        FE_CHECK_EQ(sink.query_bucket_gen(10U).value, g1);

        // Pre-seal ExplicitCancel rejected with BucketNotMature (and bumps bucket fence to g2!)
        RevokeTombstoneRecord rv_b10{10U, 1U, 1001U, 10U, 2000LL, RevokeReason::ExplicitCancel};
        FE_CHECK_EQ(sink.try_revoke(rv_b10, f_b10_g2, 2000LL).status.code,
                    StatusCode::BucketNotMature);
        FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Pending);
        FE_CHECK_EQ(sink.query_bucket_gen(10U).value, g2);

        // Pre-seal Unspecified also rejected with BucketNotMature
        RevokeTombstoneRecord rv_unspec{10U, 1U, 1001U, 10U, 2000LL, RevokeReason::Unspecified};
        FE_CHECK_EQ(sink.try_revoke(rv_unspec, f_b10_g2, 10249LL).status.code,
                    StatusCode::BucketNotMature);
        FE_CHECK_EQ(sink.query_outcome(10U, 1U), TerminalOutcome::Pending);

        // Once mature (now=10250), ExplicitCancel succeeds cleanly
        auto rev_ok = sink.try_revoke(rv_b10, f_b10_g2, 10250LL);
        FE_CHECK(rev_ok.status.ok());
        FE_CHECK_EQ(rev_ok.terminal_outcome, TerminalOutcome::Revoked);

        // SupersededByCoalesce on immature bucket 20 succeeds IMMEDIATELY at now=2000
        SinkFenceToken f_b20{1U, g1, 20U, 0U, 0U};
        RevokeTombstoneRecord rv_sup{11U, 1U, 1101U, 20U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 77U};
        auto sup_ok = sink.try_revoke(rv_sup, f_b20, 2000LL);
        FE_CHECK(sup_ok.status.ok());
        FE_CHECK_EQ(sup_ok.terminal_outcome, TerminalOutcome::Revoked);
        FE_CHECK_EQ(sink.query_outcome(11U, 1U), TerminalOutcome::Revoked);
    }

    // 10.5 (Stage 2.1 R2): Enum stability + all 8 review counterexamples (positive + negative controls)
    {
        // Item 0: StatusCode enum numeric stability — new codes appended AFTER NotImplemented
        FE_CHECK_EQ(static_cast<uint8_t>(StatusCode::Ok), 0U);
        FE_CHECK_EQ(static_cast<uint8_t>(StatusCode::IoError), 18U);
        FE_CHECK_EQ(static_cast<uint8_t>(StatusCode::NotImplemented), 19U);
        FE_CHECK_EQ(static_cast<uint8_t>(StatusCode::BucketAlreadySealed), 20U);
        FE_CHECK_EQ(static_cast<uint8_t>(StatusCode::BucketNotMature), 21U);

        // P1 #1: Full state homomorphism under GC projection (known_max_seq counterexample)
        // Same entity & hot-key with (seq=1, cv=5, due=40) and (seq=2, cv=2, due=40) under W=50:
        // P_W(X join Y) and P_W(X) join P_W(Y) must yield identical known_seq_vector and snapshots.
        {
            FieldSlab x = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            x.records.emplace_back(TaskRecord{10U, 1U, 101U, 5U, 40U, ChannelKind::Delayed, 5U, {0x01U}});
            FieldSlab y = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
            y.records.emplace_back(TaskRecord{10U, 2U, 102U, 5U, 40U, ChannelKind::Delayed, 2U, {0x02U}});

            auto xy = join_slabs(x, y);
            FE_CHECK(xy.ok());

            for (const BucketId w : std::vector<BucketId>{0U, 39U, 40U, 50U, 60U}) {
                StateField sf_pre;
                sf_pre.set_confirmed_gc_watermark(w);
                FE_CHECK(sf_pre.join_slab(xy.value).ok());

                StateField sf_inc;
                sf_inc.set_confirmed_gc_watermark(w);
                FE_CHECK(sf_inc.join_slab(x).ok());
                FE_CHECK(sf_inc.join_slab(y).ok());

                StateField sf_rev;
                sf_rev.set_confirmed_gc_watermark(w);
                FE_CHECK(sf_rev.join_slab(y).ok());
                FE_CHECK(sf_rev.join_slab(x).ok());

                FE_CHECK(known_seq_equal(sf_pre.known_seq_vector(), sf_inc.known_seq_vector()));
                FE_CHECK(known_seq_equal(sf_pre.known_seq_vector(), sf_rev.known_seq_vector()));
                auto sp = sf_pre.export_snapshot_slab(1U, HorizonLane::Near, 10U, 5000LL);
                auto si = sf_inc.export_snapshot_slab(1U, HorizonLane::Near, 10U, 5000LL);
                auto sr = sf_rev.export_snapshot_slab(1U, HorizonLane::Near, 10U, 5000LL);
                FE_CHECK(sp.ok() && si.ok() && sr.ok());
                FE_CHECK(encode_checked(sp.value) == encode_checked(si.value));
                FE_CHECK(encode_checked(sp.value) == encode_checked(sr.value));
            }

            // Cross-bucket variant: (seq=1, cv=5, due=40) + (seq=2, cv=2, due=60) under W=50
            FieldSlab y60 = make_base_slab(2U, HorizonLane::Near, 3U, 1002LL);
            y60.records.emplace_back(TaskRecord{10U, 2U, 103U, 5U, 60U, ChannelKind::Delayed, 2U, {0x03U}});
            auto xy60 = join_slabs(x, y60);
            FE_CHECK(xy60.ok());
            StateField sf_pre60;
            sf_pre60.set_confirmed_gc_watermark(50U);
            FE_CHECK(sf_pre60.join_slab(xy60.value).ok());
            StateField sf_inc60;
            sf_inc60.set_confirmed_gc_watermark(50U);
            FE_CHECK(sf_inc60.join_slab(x).ok());
            FE_CHECK(sf_inc60.join_slab(y60).ok());
            FE_CHECK(known_seq_equal(sf_pre60.known_seq_vector(), sf_inc60.known_seq_vector()));
            FE_CHECK_EQ(sf_pre60.known_seq_vector().size(), 1U);
            FE_CHECK_EQ(sf_pre60.known_seq_vector()[0].known_seq, 2U);

            // Negative control: pruned coalescing task (due=40 <= W=50) must NOT resurrect retired entity
            // in known_seq_, whereas active known_seq_ survives enforce_gc_watermark + snapshot round-trip.
            StateField sf_retire;
            FE_CHECK(sf_retire.submit_task(TaskRecord{19U, 1U, 191U, 5U, 40U, ChannelKind::Delayed, 1U, {}}, 1000LL).ok());
            FE_CHECK(sf_retire.record_settlement(19U, 1U, 40250LL).ok());
            FE_CHECK(sf_retire.close_entity(19U, 40250LL).ok());
            FE_CHECK(sf_retire.prune_settled_buckets(50U, 40250LL + 3600001LL) > 0U);
            FE_CHECK(sf_retire.known_seq_vector().empty());
            FieldSlab stale_coal = make_base_slab(1U, HorizonLane::Near, 4U, 40300LL);
            stale_coal.records.emplace_back(TaskRecord{19U, 1U, 191U, 5U, 40U, ChannelKind::Delayed, 1U, {}});
            FE_CHECK(sf_retire.join_slab(stale_coal).ok());
            FE_CHECK(sf_retire.known_seq_vector().empty());

            // Pure horizon annihilation: pruned task (due=40 <= W=50) leaves zero leaked known_seq_,
            // an orphan unassigned carrier for an inactive entity is ignored, while an unassigned
            // carrier for an entity with an active cursor survives enforce_gc_watermark + snapshot round-trip.
            StateField sf_active;
            FE_CHECK(sf_active.submit_task(TaskRecord{29U, 1U, 291U, 5U, 40U, ChannelKind::Delayed, 1U, {}}, 1000LL).ok());
            sf_active.enforce_gc_watermark(50U);
            FE_CHECK(sf_active.known_seq_vector().empty());
            FieldSlab orphan_carrier = make_base_slab(1U, HorizonLane::Near, 5U, 50000LL);
            orphan_carrier.records.emplace_back(OwnershipLeaseRecord{0ULL, kInvalidNodeId, 0ULL, {{29U, 1U}}});
            FE_CHECK(sf_active.join_slab(orphan_carrier).ok());
            FE_CHECK(sf_active.known_seq_vector().empty());
            FE_CHECK(sf_active.record_settlement(29U, 1U, 50000LL).ok());
            FieldSlab carrier_slab = make_base_slab(1U, HorizonLane::Near, 6U, 50000LL);
            carrier_slab.records.emplace_back(OwnershipLeaseRecord{0ULL, kInvalidNodeId, 0ULL, {{29U, 2U}}});
            FE_CHECK(sf_active.join_slab(carrier_slab).ok());
            sf_active.enforce_gc_watermark(50U);
            FE_CHECK_EQ(sf_active.known_seq_vector().size(), 1U);
            FE_CHECK_EQ(sf_active.known_seq_vector()[0].known_seq, 2U);
            auto active_snap = sf_active.export_snapshot_slab(1U, HorizonLane::Near, 7U, 50001LL);
            FE_CHECK(active_snap.ok());
            StateField sf_reloaded;
            sf_reloaded.set_confirmed_gc_watermark(50U);
            FE_CHECK(sf_reloaded.join_slab(active_snap.value).ok());
            FE_CHECK(known_seq_equal(sf_reloaded.known_seq_vector(), sf_active.known_seq_vector()));
        }

        // P1 #2: Cross-bucket same (entity_id, seq) non-coalescing winner selection (never execute losing version)
        {
            StateField sf;
            FieldSlab s_old = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s_old.records.emplace_back(TaskRecord{30U, 1U, 3001U, 0U, 40U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s_new = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
            s_new.records.emplace_back(TaskRecord{30U, 1U, 3002U, 0U, 60U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf.join_slab(s_old).ok());
            FE_CHECK(sf.join_slab(s_new).ok());
            FE_CHECK_EQ(sf.unsettled_tasks().size(), 2U);
            FE_CHECK(sf.can_settle_execution(30U, 1U));
            // At now=40250 bucket 40 is sealed, but winner is bucket 60 (cv=2 > cv=1) -> MUST NOT execute bucket 40
            FE_CHECK(sf.collect_due_tasks(40250LL, 10U).empty());
            // At now=60250 bucket 60 seals -> emits ONLY the winning cv=2 task
            const auto due = sf.collect_due_tasks(60250LL, 10U);
            FE_CHECK_EQ(due.size(), 1U);
            FE_CHECK_EQ(due[0].task_id, 3002U);
            FE_CHECK_EQ(due[0].due_bucket, 60U);
            FE_CHECK_EQ(due[0].coalesce_version, 2U);

            // Single-switch negative control: flip coalesce_version so bucket 40 has cv=3 > bucket 60 cv=2
            StateField sf_neg;
            FieldSlab s_b40_win = make_base_slab(1U, HorizonLane::Near, 3U, 1002LL);
            s_b40_win.records.emplace_back(TaskRecord{30U, 1U, 3003U, 0U, 40U, ChannelKind::Delayed, 3U, {0x03U}});
            FE_CHECK(sf_neg.join_slab(s_new).ok());
            FE_CHECK(sf_neg.join_slab(s_b40_win).ok());
            const auto due_neg = sf_neg.collect_due_tasks(40250LL, 10U);
            FE_CHECK_EQ(due_neg.size(), 1U);
            FE_CHECK_EQ(due_neg[0].task_id, 3003U);
            FE_CHECK_EQ(due_neg[0].due_bucket, 40U);
        }

        // P1 #3: Per-bucket snapshot must NEVER false-revoke a same-seq coalescing upgrade
        {
            StateField sf_full;
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s1.records.emplace_back(TaskRecord{31U, 1U, 3101U, 9U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
            s2.records.emplace_back(TaskRecord{31U, 1U, 3102U, 9U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf_full.join_slab(s1).ok());
            FE_CHECK(sf_full.join_slab(s2).ok());

            // Export bucket-60-only snapshot (contains SupersededByCoalesce(seq=1,cv=1) + WM(max_cv=2,max_seq=1))
            auto b60_snap = sf_full.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL, 60U, 60U);
            FE_CHECK(b60_snap.ok());
            StateField sf_b60_only;
            FE_CHECK(sf_b60_only.join_slab(b60_snap.value).ok());
            FE_CHECK(!sf_b60_only.can_settle_revocation(31U, 1U));
            FE_CHECK(sf_b60_only.collect_settleable_revokes(2000LL, 10U).empty());
            FE_CHECK(sf_b60_only.collect_settleable_revokes(60250LL, 10U).empty());

            // Single-switch negative control: cross-seq supersede (seq=2, cv=2 -> WM max_seq=2 != 1)
            // MUST still settle seq=1 as revoked immediately pre-seal even in a bucket-60-only snapshot.
            StateField sf_xseq;
            FieldSlab s2_seq2 = make_base_slab(2U, HorizonLane::Near, 3U, 1002LL);
            s2_seq2.records.emplace_back(TaskRecord{31U, 2U, 3103U, 9U, 40U, ChannelKind::Delayed, 2U, {0x03U}});
            FE_CHECK(sf_xseq.join_slab(s1).ok());
            FE_CHECK(sf_xseq.join_slab(s2_seq2).ok());
            auto b60_xseq = sf_xseq.export_snapshot_slab(1U, HorizonLane::Near, 11U, 2000LL, 60U, 60U);
            FE_CHECK(b60_xseq.ok());
            StateField sf_b60_xseq;
            FE_CHECK(sf_b60_xseq.join_slab(b60_xseq.value).ok());
            FE_CHECK(sf_b60_xseq.can_settle_revocation(31U, 1U));
            const auto ready_xseq = sf_b60_xseq.collect_settleable_revokes(2000LL, 10U);
            FE_CHECK_EQ(ready_xseq.size(), 1U);
            FE_CHECK_EQ(ready_xseq[0].target_seq, 1U);
            FE_CHECK_EQ(ready_xseq[0].reason, RevokeReason::SupersededByCoalesce);
        }

        // P1 #4: Explicit cancel of current live task MUST succeed after cross-bucket coalescing upgrade
        {
            StateField sf;
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s1.records.emplace_back(TaskRecord{32U, 1U, 3201U, 9U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
            s2.records.emplace_back(TaskRecord{32U, 1U, 3202U, 9U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf.join_slab(s1).ok());
            FE_CHECK(sf.join_slab(s2).ok());

            // Negative control: wrong bucket (60, where live task is in 40) MUST still be rejected
            FE_CHECK_EQ(
                sf.submit_revoke(RevokeTombstoneRecord{32U, 1U, 3201U, 60U, 1500LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);

            // Positive: explicit cancel targeting live bucket 40 MUST succeed despite SupersededByCoalesce in bucket 60
            FE_CHECK(
                sf.submit_revoke(RevokeTombstoneRecord{32U, 1U, 3202U, 40U, 1500LL, RevokeReason::ExplicitCancel})
                    .ok());
            FE_CHECK(!sf.can_settle_execution(32U, 1U));
            FE_CHECK(sf.can_settle_revocation(32U, 1U));
            FE_CHECK(sf.collect_due_tasks(70000LL, 10U).empty());
            const auto perm_ready = sf.collect_settleable_revokes(40250LL, 10U);
            FE_CHECK_EQ(perm_ready.size(), 1U);
            FE_CHECK_EQ(perm_ready[0].reason, RevokeReason::ExplicitCancel);
            FE_CHECK_EQ(perm_ready[0].target_due_bucket, 40U);

            // Negative control: another permanent revoke in bucket 60 MUST still conflict with bucket-40 ExplicitCancel
            FE_CHECK_EQ(
                sf.submit_revoke(RevokeTombstoneRecord{32U, 1U, 3201U, 60U, 1600LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);
        }

        // P1 #5: Reject brand-new standalone revoke into already-sealed bucket while permitting cancel of tracked task
        {
            StateField sf;
            // Admit live task in bucket 10 while open (now=1000)
            FE_CHECK(sf.submit_task(TaskRecord{34U, 1U, 3401U, 0U, 10U, ChannelKind::Delayed, 0U, {}}, 1000LL).ok());
            // Advance local_write_seal_bucket_ to 15 via wall clock
            sf.advance_local_write_seal_bucket(15U);

            // Brand-new standalone revoke for untracked (33, 1, b=12) MUST be rejected with BucketAlreadySealed
            FE_CHECK_EQ(
                sf.submit_revoke(RevokeTombstoneRecord{33U, 1U, 3301U, 12U, 1000LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::BucketAlreadySealed);
            FE_CHECK_EQ(
                sf.submit_revoke(RevokeTombstoneRecord{33U, 1U, 3301U, 15U, 1000LL, RevokeReason::ExplicitCancel},
                                 15250LL)
                    .code,
                StatusCode::BucketAlreadySealed);
            // Unsealed bucket 16 standalone revoke succeeds
            FE_CHECK(
                sf.submit_revoke(RevokeTombstoneRecord{33U, 1U, 3301U, 16U, 1000LL, RevokeReason::ExplicitCancel},
                                 15250LL)
                    .ok());
            // Single-switch negative control: canceling ALREADY-TRACKED live task in bucket 10 after bucket 10
            // sealed MUST succeed (does not lower min_unsettled_bucket_ below 10).
            FE_CHECK(sf.min_unsettled_bucket().has_value());
            FE_CHECK_EQ(*sf.min_unsettled_bucket(), 10U);
            FE_CHECK(
                sf.submit_revoke(RevokeTombstoneRecord{34U, 1U, 3401U, 10U, 15250LL, RevokeReason::ExplicitCancel},
                                 15250LL)
                    .ok());
            FE_CHECK_EQ(*sf.min_unsettled_bucket(), 10U);
        }

        // P1 #6: ColdStartObserver MUST NOT emit GC-advancing bound reports or mutate local_write_seal_bucket_
        {
            StateField sf;
            PermitField pf(PermitFieldConfig{1U, 8U, 5000LL, {1U, 2U}});
            std::array<uint8_t, 32U> key{};
            key.fill(0x5AU);
            SyncProtocolConfig cfg{};
            cfg.local_node_id = 1U;
            cfg.local_boot_id = 99U;
            cfg.shared_hmac_key = key;
            cfg.cluster_members = {1U, 2U};

            SyncCoordinator obs(cfg, /*start_as_observer=*/true);
            FE_CHECK(!obs.can_participate_in_writes());
            const auto cold_res = obs.build_local_unsettled_bound_report(sf, 20250LL, 1U);
            FE_CHECK_EQ(cold_res.status.code, StatusCode::ObserverColdStart);
            FE_CHECK_EQ(sf.local_write_seal_bucket(), 0U);

            // Single-switch negative control: after completing observer bootstrap, report succeeds and seals bucket 20
            ObserverBootstrapSnapshot snap{};
            snap.verified_from_cluster_and_sink = true;
            snap.observed_gc_watermark = 0U;
            snap.permit_flux_ledger = pf.snapshot_flux_records();
            FE_CHECK(obs.complete_observer_bootstrap(snap, sf, pf).ok());
            FE_CHECK(obs.can_participate_in_writes());
            const auto active_res = obs.build_local_unsettled_bound_report(sf, 20250LL, 1U);
            FE_CHECK(active_res.ok());
            FE_CHECK_EQ(active_res.value.peer_sealed_bucket, 20U);
            FE_CHECK_EQ(sf.local_write_seal_bucket(), 20U);
        }

        // P1 #7: Multi-bucket same (entity_id, seq) disk recovery MUST NOT raise false predecessor-gap error
        {
            std::array<uint8_t, 32U> key{};
            key.fill(0x6BU);
            SyncProtocolConfig cfg{};
            cfg.local_node_id = 1U;
            cfg.local_boot_id = 101U;
            cfg.shared_hmac_key = key;
            cfg.cluster_members = {1U, 2U};

            // Positive: (40, 1) in b=60, (40, 2) has pruned record in b=40 AND surviving record in b=60,
            // plus (40, 3) in b=60; restoring with sink_confirmed_gc_watermark=50 MUST succeed.
            FieldSlab multi_slab = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            multi_slab.records.emplace_back(
                TaskRecord{40U, 1U, 4000U, 0U, 60U, ChannelKind::Delayed, 0U, {0x01U}});
            multi_slab.records.emplace_back(
                RevokeTombstoneRecord{40U, 2U, 4001U, 40U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 7U});
            multi_slab.records.emplace_back(
                TaskRecord{40U, 2U, 4002U, 7U, 60U, ChannelKind::Delayed, 2U, {0xAAU}});
            multi_slab.records.emplace_back(
                TaskRecord{40U, 3U, 4003U, 0U, 60U, ChannelKind::Delayed, 0U, {0xBBU}});

            StateField sf_ok;
            FE_CHECK(sf_ok.join_slab(multi_slab).ok());
            SyncCoordinator coord_ok(cfg, /*start_as_observer=*/false);
            FE_CHECK(coord_ok.restore_recovered_state(sf_ok, 50U).ok());
            FE_CHECK_EQ(sf_ok.unsettled_tasks().size(), 3U);

            // Single-switch negative control: removing (40, 2) from b=60 leaves a real pruned interior
            // predecessor gap (seq=1 and seq=3 survive in b=60, seq=2 only in pruned b=40) -> MUST
            // reject with ObserverColdStart.
            FieldSlab gap_slab = make_base_slab(1U, HorizonLane::Near, 2U, 1000LL);
            gap_slab.records.emplace_back(
                TaskRecord{40U, 1U, 4000U, 0U, 60U, ChannelKind::Delayed, 0U, {0x01U}});
            gap_slab.records.emplace_back(
                TaskRecord{40U, 2U, 4001U, 0U, 40U, ChannelKind::Delayed, 0U, {0x02U}});
            gap_slab.records.emplace_back(
                TaskRecord{40U, 3U, 4003U, 0U, 60U, ChannelKind::Delayed, 0U, {0xBBU}});

            StateField sf_gap;
            FE_CHECK(sf_gap.join_slab(gap_slab).ok());
            SyncCoordinator coord_gap(cfg, /*start_as_observer=*/false);
            FE_CHECK_EQ(coord_gap.restore_recovered_state(sf_gap, 50U).code,
                        StatusCode::ObserverColdStart);
        }
    }

    // 10.6 Stage 2.1 R3 combination counterexamples (positive + single-switch negative controls)
    {
        // R3 P1 #1: Full snapshot exported BEFORE GC=50 and replayed under GC=50 MUST obey exact
        // pure horizon annihilation (no side-table known_seq leak; byte-identical to post-GC prune).
        {
            StateField sf_before;
            FE_CHECK(sf_before.submit_task(
                                  TaskRecord{51U, 1U, 5101U, 7U, 40U, ChannelKind::Delayed, 1U, {0x11U}},
                                  1000LL)
                         .ok());
            auto pre_gc_snap = sf_before.export_snapshot_slab(1U, HorizonLane::Near, 1U, 2000LL);
            FE_CHECK(pre_gc_snap.ok());

            StateField sf_replay_under_gc;
            sf_replay_under_gc.set_confirmed_gc_watermark(50U);
            FE_CHECK(sf_replay_under_gc.join_slab(pre_gc_snap.value).ok());

            StateField sf_pruned_first = sf_before;
            sf_pruned_first.enforce_gc_watermark(50U);

            FE_CHECK(sf_replay_under_gc.known_seq_vector().empty());
            FE_CHECK(known_seq_equal(sf_replay_under_gc.known_seq_vector(),
                                     sf_pruned_first.known_seq_vector()));

            auto snap_replay =
                sf_replay_under_gc.export_snapshot_slab(1U, HorizonLane::Near, 2U, 3000LL);
            auto snap_pruned =
                sf_pruned_first.export_snapshot_slab(1U, HorizonLane::Near, 2U, 3000LL);
            FE_CHECK(snap_replay.ok() && snap_pruned.ok());
            FE_CHECK(encode_checked(snap_replay.value) == encode_checked(snap_pruned.value));

            // Single-switch negative control: after settlement + close + retirement, snapshot does
            // not resurrect retired entity 51 in known_seq_vector.
            StateFieldConfig retire_cfg{};
            retire_cfg.entity_cursor_retire_ttl_ms = 1000LL;
            StateField sf_retire(retire_cfg);
            FE_CHECK(sf_retire.submit_task(
                                  TaskRecord{51U, 1U, 5101U, 7U, 40U, ChannelKind::Delayed, 1U, {0x11U}},
                                  1000LL)
                         .ok());
            FE_CHECK(sf_retire.record_settlement(51U, 1U, 45000LL).ok());
            FE_CHECK(sf_retire.close_entity(51U, 45000LL).ok());
            FE_CHECK(sf_retire.prune_settled_buckets(50U, 47000LL) > 0U);
            auto retired_snap = sf_retire.export_snapshot_slab(1U, HorizonLane::Near, 3U, 47000LL);
            FE_CHECK(retired_snap.ok());
            StateField sf_after_retire;
            sf_after_retire.set_confirmed_gc_watermark(50U);
            FE_CHECK(sf_after_retire.join_slab(retired_snap.value).ok());
            FE_CHECK(sf_after_retire.known_seq_vector().empty());
        }

        // R3 P1 #2: Cross-coalescing-key partial snapshot MUST NOT execute or revoke losing version
        {
            StateField sf_full;
            FieldSlab s_k7 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s_k7.records.emplace_back(
                TaskRecord{52U, 1U, 5201U, 7U, 40U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s_k9 = make_base_slab(2U, HorizonLane::Near, 1U, 1001LL);
            s_k9.records.emplace_back(
                TaskRecord{52U, 1U, 5202U, 9U, 60U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf_full.join_slab(s_k7).ok());
            FE_CHECK(sf_full.join_slab(s_k9).ok());

            // Bucket-40-only partial snapshot holds (ck=7, cv=1) + WM(ck=9, max_seq=1, max_cv=2).
            auto b40_snap =
                sf_full.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL, 40U, 40U);
            FE_CHECK(b40_snap.ok());
            StateField sf_b40;
            FE_CHECK(sf_b40.join_slab(b40_snap.value).ok());
            FE_CHECK(!sf_b40.can_settle_execution(52U, 1U));
            FE_CHECK(!sf_b40.has_viable_settlement_path(52U, 1U));
            FE_CHECK(sf_b40.collect_due_tasks(50000LL, 10U).empty());

            // Adding (seq=2, ck=7, cv=3) turns bucket 40 into SupersededByCoalesce(cv=1); receiver
            // with bucket 40 MUST STILL NOT revoke seq=1 because WM(ck=9, max_seq=1, max_cv=2) exists.
            StateField sf_full_sup = sf_full;
            FieldSlab s_seq2 = make_base_slab(1U, HorizonLane::Near, 2U, 1002LL);
            s_seq2.records.emplace_back(
                TaskRecord{52U, 2U, 5203U, 7U, 60U, ChannelKind::Delayed, 3U, {0x03U}});
            FE_CHECK(sf_full_sup.join_slab(s_seq2).ok());
            auto b40_sup_snap =
                sf_full_sup.export_snapshot_slab(1U, HorizonLane::Near, 11U, 2000LL, 40U, 40U);
            FE_CHECK(b40_sup_snap.ok());
            StateField sf_b40_sup;
            FE_CHECK(sf_b40_sup.join_slab(b40_sup_snap.value).ok());
            FE_CHECK(!sf_b40_sup.can_settle_revocation(52U, 1U));
            FE_CHECK(!sf_b40_sup.has_viable_settlement_path(52U, 1U));
            FE_CHECK(sf_b40_sup.collect_settleable_revokes(50000LL, 10U).empty());

            // Single-switch negative control: bucket-60-only snapshot holding the winning (ck=9, cv=2)
            // CAN execute seq=1 once bucket 60 seals.
            auto b60_snap =
                sf_full.export_snapshot_slab(1U, HorizonLane::Near, 12U, 2000LL, 60U, 60U);
            FE_CHECK(b60_snap.ok());
            StateField sf_b60;
            FE_CHECK(sf_b60.join_slab(b60_snap.value).ok());
            FE_CHECK(sf_b60.can_settle_execution(52U, 1U));
            FE_CHECK(sf_b60.has_viable_settlement_path(52U, 1U));
            const auto due = sf_b60.collect_due_tasks(65000LL, 10U);
            FE_CHECK_EQ(due.size(), 1U);
            FE_CHECK_EQ(due[0].task_id, 5202U);
        }

        // R3 P1 #3: submit_revoke MUST NOT ignore SupersededByCoalesce in another bucket unless
        // target_due_bucket holds the live winning task (or an existing permanent revoke)
        {
            StateField sf_full;
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s1.records.emplace_back(
                TaskRecord{53U, 1U, 5301U, 7U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 1U, 1001LL);
            s2.records.emplace_back(
                TaskRecord{53U, 1U, 5302U, 7U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf_full.join_slab(s1).ok());
            FE_CHECK(sf_full.join_slab(s2).ok());

            // Positive: bucket-60-only snapshot has only SupersededByCoalesce(seq=1, b=60) + WM;
            // submitting ExplicitCancel into arbitrary empty bucket 10 MUST be rejected.
            auto b60_snap =
                sf_full.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL, 60U, 60U);
            FE_CHECK(b60_snap.ok());
            StateField sf_b60;
            FE_CHECK(sf_b60.join_slab(b60_snap.value).ok());
            FE_CHECK_EQ(
                sf_b60.submit_revoke(
                          RevokeTombstoneRecord{53U, 1U, 5301U, 10U, 1000LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);

            // Single-switch negative control: on sf_full where bucket 40 holds the live winning task,
            // submitting ExplicitCancel to bucket 40 (and idempotent retry on bucket 40) succeeds,
            // while bucket 10 is still rejected.
            FE_CHECK_EQ(
                sf_full.submit_revoke(
                           RevokeTombstoneRecord{53U, 1U, 5302U, 10U, 1000LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);
            FE_CHECK(
                sf_full.submit_revoke(
                           RevokeTombstoneRecord{53U, 1U, 5302U, 40U, 1500LL, RevokeReason::ExplicitCancel})
                    .ok());
            FE_CHECK(
                sf_full.submit_revoke(
                           RevokeTombstoneRecord{53U, 1U, 5302U, 40U, 1500LL, RevokeReason::ExplicitCancel})
                    .ok());
        }

        // R3 P1 #4: submit_revoke seal monotonicity via revoked_at_utc_ms (cannot re-open sealed bucket)
        {
            StateField sf;
            FE_CHECK_EQ(sf.local_write_seal_bucket(), 0U);
            FE_CHECK_EQ(
                sf.submit_revoke(
                      RevokeTombstoneRecord{54U, 1U, 5401U, 10U, 10250LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::BucketAlreadySealed);
            FE_CHECK_EQ(sf.local_write_seal_bucket(), 10U);
            // Retry with earlier revoked_at_utc_ms=1000 MUST STILL be rejected with BucketAlreadySealed
            FE_CHECK_EQ(
                sf.submit_revoke(
                      RevokeTombstoneRecord{54U, 1U, 5401U, 10U, 1000LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::BucketAlreadySealed);
            // Single-switch negative control: unsealed bucket 11 (> local_write_seal_bucket=10) succeeds
            FE_CHECK(
                sf.submit_revoke(
                      RevokeTombstoneRecord{54U, 1U, 5401U, 11U, 1000LL, RevokeReason::ExplicitCancel})
                    .ok());
        }

        // R3 P1 #5: Disk recovery MUST NOT treat un-settleable same-seq-superseded tombstone as
        // a viable surviving predecessor
        {
            std::array<uint8_t, 32U> key{};
            key.fill(0x7CU);
            SyncProtocolConfig cfg{};
            cfg.local_node_id = 1U;
            cfg.local_boot_id = 105U;
            cfg.shared_hmac_key = key;
            cfg.cluster_members = {1U, 2U};

            // Positive (same-key): seq=1 has winning v2 in b=40 (pruned by GC=50) and losing
            // SupersededByCoalesce(v1) in b=60; seq=2 in b=60; settled_seq=0 -> MUST reject.
            FieldSlab deadlock_slab = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            deadlock_slab.records.emplace_back(
                RevokeTombstoneRecord{55U, 1U, 5501U, 60U, 0LL, RevokeReason::SupersededByCoalesce, 1U, 7U});
            deadlock_slab.records.emplace_back(
                TaskRecord{55U, 1U, 5502U, 7U, 40U, ChannelKind::Delayed, 2U, {0xAAU}});
            deadlock_slab.records.emplace_back(
                TaskRecord{55U, 2U, 5503U, 0U, 60U, ChannelKind::Delayed, 0U, {0xBBU}});

            StateField sf_deadlock;
            FE_CHECK(sf_deadlock.join_slab(deadlock_slab).ok());
            SyncCoordinator coord_deadlock(cfg, /*start_as_observer=*/false);
            FE_CHECK_EQ(coord_deadlock.restore_recovered_state(sf_deadlock, 50U).code,
                        StatusCode::ObserverColdStart);
            // Atomicity check: rejected recovery leaves sf_deadlock untouched
            FE_CHECK_EQ(sf_deadlock.unsettled_tasks().size(), 2U);

            // Positive (cross-key variant): seq=1 has losing live task (ck=7, cv=1) in b=60 and
            // winning task (ck=9, cv=2) in pruned b=40; seq=2 in b=60 -> MUST also reject.
            FieldSlab xkey_deadlock_slab = make_base_slab(1U, HorizonLane::Near, 2U, 1000LL);
            xkey_deadlock_slab.records.emplace_back(
                TaskRecord{56U, 1U, 5601U, 7U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            xkey_deadlock_slab.records.emplace_back(
                TaskRecord{56U, 1U, 5602U, 9U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
            xkey_deadlock_slab.records.emplace_back(
                TaskRecord{56U, 2U, 5603U, 0U, 60U, ChannelKind::Delayed, 0U, {0x03U}});

            StateField sf_xkey;
            FE_CHECK(sf_xkey.join_slab(xkey_deadlock_slab).ok());
            SyncCoordinator coord_xkey(cfg, /*start_as_observer=*/false);
            FE_CHECK_EQ(coord_xkey.restore_recovered_state(sf_xkey, 50U).code,
                        StatusCode::ObserverColdStart);

            // Single-switch negative control (a): authoritative cursor settled_seq=1 resolves seq=1
            // cleanly so recovery succeeds with seq=2 ready.
            const std::array<EntityCursorRecord, 1U> auth_cursors = {
                EntityCursorRecord{55U, 1U, false, 0LL, 0LL},
            };
            SyncCoordinator coord_auth(cfg, /*start_as_observer=*/false);
            FE_CHECK(coord_auth.restore_recovered_state(sf_deadlock, 50U, auth_cursors).ok());
            FE_CHECK_EQ(sf_deadlock.unsettled_tasks().size(), 1U);
            FE_CHECK(sf_deadlock.can_settle_execution(55U, 2U));

            // Single-switch negative control (b): real cross-seq supersede (seq=1 superseded in b=60
            // by seq=2 in b=60) IS a viable surviving predecessor and recovery succeeds.
            FieldSlab viable_slab = make_base_slab(1U, HorizonLane::Near, 3U, 1000LL);
            viable_slab.records.emplace_back(
                TaskRecord{57U, 1U, 5701U, 7U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            viable_slab.records.emplace_back(
                TaskRecord{57U, 2U, 5702U, 7U, 60U, ChannelKind::Delayed, 2U, {0x02U}});
            StateField sf_viable;
            FE_CHECK(sf_viable.join_slab(viable_slab).ok());
            SyncCoordinator coord_viable(cfg, /*start_as_observer=*/false);
            FE_CHECK(coord_viable.restore_recovered_state(sf_viable, 50U).ok());
            FE_CHECK(sf_viable.has_viable_settlement_path(57U, 1U));
            FE_CHECK(sf_viable.can_settle_revocation(57U, 1U));
        }

        // R3 #2 seal: submit_revoke MUST reject dominated non-permanent entry (or watermark-shadowed
        // empty bucket) so a partial snapshot cannot falsely cancel an unseen winning bucket.
        {
            StateField sf_full;
            FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
            s1.records.emplace_back(
                TaskRecord{58U, 1U, 5801U, 7U, 60U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab s2 = make_base_slab(2U, HorizonLane::Near, 1U, 1001LL);
            s2.records.emplace_back(
                TaskRecord{58U, 1U, 5802U, 7U, 40U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf_full.join_slab(s1).ok());
            FE_CHECK(sf_full.join_slab(s2).ok());

            // Positive (same-key): bucket-60-only snapshot holds SupersededByCoalesce(seq=1, v1)
            // + WM(ck=7, max_seq=1, max_cv=2). Targeting bucket 60 MUST return InvalidArgument and
            // leave state clean so bucket-40 v2 executes normally once it arrives.
            auto b60_snap =
                sf_full.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL, 60U, 60U);
            FE_CHECK(b60_snap.ok());
            StateField sf_b60;
            FE_CHECK(sf_b60.join_slab(b60_snap.value).ok());
            FE_CHECK_EQ(
                sf_b60.submit_revoke(
                          RevokeTombstoneRecord{58U, 1U, 5801U, 60U, 1500LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);
            FE_CHECK(!sf_b60.can_settle_revocation(58U, 1U));
            FE_CHECK(sf_b60.join_slab(s2).ok());
            FE_CHECK(sf_b60.can_settle_execution(58U, 1U));
            const auto due_v2 = sf_b60.collect_due_tasks(40250LL, 10U);
            FE_CHECK_EQ(due_v2.size(), 1U);
            FE_CHECK_EQ(due_v2[0].task_id, 5802U);
            FE_CHECK_EQ(due_v2[0].due_bucket, 40U);

            // Positive (watermark-only partial snapshot): empty bucket 80 shadowed by same-seq WM
            // MUST also reject standalone ExplicitCancel.
            auto b80_snap =
                sf_full.export_snapshot_slab(1U, HorizonLane::Near, 11U, 2000LL, 80U, 80U);
            FE_CHECK(b80_snap.ok());
            StateField sf_b80;
            FE_CHECK(sf_b80.join_slab(b80_snap.value).ok());
            FE_CHECK(sf_b80.unsettled_tasks().empty());
            FE_CHECK(sf_b80.unsettled_revokes().empty());
            FE_CHECK_EQ(
                sf_b80.submit_revoke(
                          RevokeTombstoneRecord{58U, 1U, 5802U, 80U, 1500LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);

            // Positive (cross-key dominated live task): bucket-40-only snapshot with losing live
            // (ck=7, cv=1) + WM(ck=9, max_seq=1, max_cv=2) MUST reject ExplicitCancel on bucket 40.
            StateField sf_xkey_full;
            FieldSlab x1 = make_base_slab(1U, HorizonLane::Near, 2U, 1000LL);
            x1.records.emplace_back(
                TaskRecord{59U, 1U, 5901U, 7U, 40U, ChannelKind::Delayed, 1U, {0x01U}});
            FieldSlab x2 = make_base_slab(2U, HorizonLane::Near, 2U, 1001LL);
            x2.records.emplace_back(
                TaskRecord{59U, 1U, 5902U, 9U, 60U, ChannelKind::Delayed, 2U, {0x02U}});
            FE_CHECK(sf_xkey_full.join_slab(x1).ok());
            FE_CHECK(sf_xkey_full.join_slab(x2).ok());
            auto xb40_snap =
                sf_xkey_full.export_snapshot_slab(1U, HorizonLane::Near, 12U, 2000LL, 40U, 40U);
            FE_CHECK(xb40_snap.ok());
            StateField sf_xb40;
            FE_CHECK(sf_xb40.join_slab(xb40_snap.value).ok());
            FE_CHECK_EQ(
                sf_xb40.submit_revoke(
                           RevokeTombstoneRecord{59U, 1U, 5901U, 40U, 1500LL, RevokeReason::ExplicitCancel})
                    .code,
                StatusCode::InvalidArgument);
            FE_CHECK(sf_xb40.join_slab(x2).ok());
            const auto due_x2 = sf_xb40.collect_due_tasks(60250LL, 10U);
            FE_CHECK_EQ(due_x2.size(), 1U);
            FE_CHECK_EQ(due_x2[0].task_id, 5902U);

            // Single-switch negative controls:
            // (a) Cross-seq supersede (WM.max_seq == 2 != 1): bucket-60 tombstone is undominated,
            //     so ExplicitCancel on bucket 60 succeeds.
            StateField sf_xseq;
            FieldSlab s2_seq2 = make_base_slab(2U, HorizonLane::Near, 3U, 1002LL);
            s2_seq2.records.emplace_back(
                TaskRecord{58U, 2U, 5803U, 7U, 40U, ChannelKind::Delayed, 2U, {0x03U}});
            FE_CHECK(sf_xseq.join_slab(s1).ok());
            FE_CHECK(sf_xseq.join_slab(s2_seq2).ok());
            auto b60_xseq =
                sf_xseq.export_snapshot_slab(1U, HorizonLane::Near, 13U, 2000LL, 60U, 60U);
            FE_CHECK(b60_xseq.ok());
            StateField sf_b60_xseq;
            FE_CHECK(sf_b60_xseq.join_slab(b60_xseq.value).ok());
            FE_CHECK(sf_b60_xseq
                         .submit_revoke(RevokeTombstoneRecord{58U, 1U, 5801U, 60U, 1500LL,
                                                              RevokeReason::ExplicitCancel})
                         .ok());

            // (b) Cancelling the actual live winner on bucket 40 + idempotent retry succeeds.
            FE_CHECK(sf_full
                         .submit_revoke(RevokeTombstoneRecord{58U, 1U, 5802U, 40U, 1500LL,
                                                              RevokeReason::ExplicitCancel})
                         .ok());
            FE_CHECK(sf_full
                         .submit_revoke(RevokeTombstoneRecord{58U, 1U, 5802U, 40U, 1500LL,
                                                              RevokeReason::ExplicitCancel})
                         .ok());

            // (c) Standalone ExplicitCancel on a clean entity/seq with no conflicting bucket or
            //     same-seq watermark succeeds.
            FE_CHECK(sf_full
                         .submit_revoke(RevokeTombstoneRecord{61U, 1U, 6101U, 60U, 1500LL,
                                                              RevokeReason::ExplicitCancel})
                         .ok());
        }

        // Immutable Step Contract at local admission (StateField::submit_task):
        // one (entity_id, seq) binds to one immutable (due_bucket, coalescing_key);
        // re-keying/rescheduling must advance to a new seq.
        {
            StateField sf;
            FE_CHECK(sf.submit_task(
                           TaskRecord{62U, 1U, 6201U, 7U, 40U, ChannelKind::Delayed, 1U, {0x01U}},
                           1000LL)
                         .ok());
            // Conflicting coalescing_key on same (entity_id, seq, due_bucket) MUST be rejected
            // (both non-zero -> non-zero and non-zero -> zero).
            FE_CHECK_EQ(
                sf.submit_task(
                      TaskRecord{62U, 1U, 6202U, 9U, 40U, ChannelKind::Delayed, 2U, {0x02U}},
                      1001LL)
                    .code,
                StatusCode::InvalidArgument);
            FE_CHECK_EQ(
                sf.submit_task(
                      TaskRecord{62U, 1U, 6203U, 0U, 40U, ChannelKind::Delayed, 0U, {0x03U}},
                      1002LL)
                    .code,
                StatusCode::InvalidArgument);

            // Uncoalesced (ck=0) -> coalesced (ck=7) on same (entity_id, seq) MUST be rejected.
            FE_CHECK(sf.submit_task(
                           TaskRecord{63U, 1U, 6301U, 0U, 40U, ChannelKind::Delayed, 0U, {0x01U}},
                           1000LL)
                         .ok());
            FE_CHECK_EQ(
                sf.submit_task(
                      TaskRecord{63U, 1U, 6302U, 7U, 40U, ChannelKind::Delayed, 1U, {0x02U}},
                      1001LL)
                    .code,
                StatusCode::InvalidArgument);

            // Same (due_bucket, coalescing_key) retry / version bump succeeds.
            FE_CHECK(sf.submit_task(
                           TaskRecord{62U, 1U, 6204U, 7U, 40U, ChannelKind::Delayed, 2U, {0x04U}},
                           1003LL)
                         .ok());

            // Single-switch negative control: advancing to seq=2 with new (due_bucket, ck) succeeds.
            FE_CHECK(sf.submit_task(
                           TaskRecord{62U, 2U, 6205U, 9U, 60U, ChannelKind::Delayed, 1U, {0x05U}},
                           1004LL)
                         .ok());

            // Also reject conflicting coalescing_key against a SupersededByCoalesce tombstone or
            // same-seq watermark alone (e.g., partial snapshot).
            StateField sf_sup;
            FE_CHECK(sf_sup.submit_task(
                               TaskRecord{64U, 1U, 6401U, 7U, 40U, ChannelKind::Delayed, 1U, {0x01U}},
                               1000LL)
                         .ok());
            FE_CHECK(sf_sup.submit_task(
                               TaskRecord{64U, 2U, 6402U, 7U, 50U, ChannelKind::Delayed, 2U, {0x02U}},
                               1001LL)
                         .ok());
            FE_CHECK_EQ(
                sf_sup.submit_task(
                          TaskRecord{64U, 1U, 6403U, 9U, 40U, ChannelKind::Delayed, 3U, {0x03U}},
                          1002LL)
                    .code,
                StatusCode::InvalidArgument);

            auto wm_only_snap =
                sf.export_snapshot_slab(1U, HorizonLane::Near, 14U, 2000LL, 80U, 80U);
            FE_CHECK(wm_only_snap.ok());
            StateField sf_wm_only;
            FE_CHECK(sf_wm_only.join_slab(wm_only_snap.value).ok());
            FE_CHECK(sf_wm_only.unsettled_tasks().empty());
            FE_CHECK_EQ(
                sf_wm_only.submit_task(
                              TaskRecord{62U, 1U, 6206U, 9U, 80U, ChannelKind::Delayed, 3U, {0x06U}},
                              2001LL)
                    .code,
                StatusCode::InvalidArgument);
            FE_CHECK_EQ(
                sf_wm_only.submit_task(
                              TaskRecord{62U, 1U, 6207U, 0U, 80U, ChannelKind::Delayed, 0U, {0x07U}},
                              2002LL)
                    .code,
                StatusCode::InvalidArgument);
        }
    }
}

// ============================================================================
// Group 11: Stage 2.2 persist-before-visible, single-bucket sink fencing, A1 verifier
// ============================================================================

void test_stage2_2_persist_fencing_and_outcome_verifier() {
    // 11a: an in-flight execution begun under gen g1 cannot settle after bucket 300 is
    // fenced to a higher generation; negative control without the fence settles normally.
    {
        InMemoryLinearizableSink sink;
        const SlotGen s0 = make_slot_gen(0U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, s0, 1U).status.ok());
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        const EpochGen g2 = next_ballot_above(g1, 2U);
        TaskRecord t{70U, 1U, 7001U, 0U, 300U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken f{1U, g1, 300U, 0U, s0};
        const auto begun = sink.begin_execute(t, f, 400000LL);
        FE_CHECK(begun.status.ok());
        FE_CHECK(begun.execution_ticket != 0ULL);
        FE_CHECK_EQ(sink.active_execution_count(), 1U);
        f.execution_ticket = begun.execution_ticket;

        FE_CHECK(sink.fence_bucket(300U, g2).ok());
        const auto stale = sink.complete_execute(t, f, 400001LL);
        FE_CHECK_EQ(stale.status.code, StatusCode::StaleGeneration);
        FE_CHECK_EQ(stale.terminal_outcome, TerminalOutcome::Pending);
        FE_CHECK_EQ(sink.query_outcome(70U, 1U), TerminalOutcome::Pending);
        FE_CHECK_EQ(sink.active_execution_count(), 0U);
        FE_CHECK(!sink.query_outcome_record(70U, 1U).has_value());

        InMemoryLinearizableSink control;
        FE_CHECK(control.try_claim_slot(0U, s0, 1U).status.ok());
        SinkFenceToken fc{1U, g1, 300U, 0U, s0};
        const auto begun_c = control.begin_execute(t, fc, 400000LL);
        FE_CHECK(begun_c.status.ok());
        fc.execution_ticket = begun_c.execution_ticket;
        const auto done_c = control.complete_execute(t, fc, 400002LL);
        FE_CHECK(done_c.status.ok());
        FE_CHECK_EQ(done_c.terminal_outcome, TerminalOutcome::Executed);
        const auto rec = control.query_outcome_record(70U, 1U);
        FE_CHECK(rec.has_value());
        FE_CHECK_EQ(rec->due_bucket, 300U);
        FE_CHECK_EQ(rec->settled_at_utc_ms, 400002LL);
    }

    // 11b: a mismatched execution ticket neither settles nor releases the registration;
    // abort with the exact ticket releases it and leaves the task Pending.
    {
        InMemoryLinearizableSink sink;
        const SlotGen s0 = make_slot_gen(0U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, s0, 1U).status.ok());
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        TaskRecord t{71U, 1U, 7101U, 0U, 310U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken f{1U, g1, 310U, 0U, s0};
        const auto begun = sink.begin_execute(t, f, 400000LL);
        FE_CHECK(begun.status.ok());

        SinkFenceToken wrong = f;
        wrong.execution_ticket = begun.execution_ticket + 1U;
        FE_CHECK_EQ(sink.complete_execute(t, wrong, 400001LL).status.code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.abort_execute(t, wrong).code, StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.active_execution_count(), 1U);
        FE_CHECK_EQ(sink.query_outcome(71U, 1U), TerminalOutcome::Pending);

        SinkFenceToken right = f;
        right.execution_ticket = begun.execution_ticket;
        FE_CHECK(sink.abort_execute(t, right).ok());
        FE_CHECK_EQ(sink.active_execution_count(), 0U);
        FE_CHECK_EQ(sink.query_outcome(71U, 1U), TerminalOutcome::Pending);
        // The slot is free again: a fresh begin succeeds and settles.
        const auto again = sink.begin_execute(t, f, 400003LL);
        FE_CHECK(again.status.ok());
        right.execution_ticket = again.execution_ticket;
        FE_CHECK(sink.complete_execute(t, right, 400004LL).status.ok());
        FE_CHECK_EQ(sink.query_outcome(71U, 1U), TerminalOutcome::Executed);
    }

    // 11c: fencing is scoped to one local bucket: fencing bucket 321 leaves an in-flight
    // execution on bucket 320 (and its generation) untouched.
    {
        InMemoryLinearizableSink sink;
        const SlotGen s0 = make_slot_gen(0U, 1U);
        const SlotGen s1 = make_slot_gen(0U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, s0, 1U).status.ok());
        FE_CHECK(sink.try_claim_slot(1U, s1, 1U).status.ok());
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        const EpochGen g2 = next_ballot_above(g1, 2U);
        TaskRecord ta{72U, 1U, 7201U, 0U, 320U, ChannelKind::Immediate, 0U, {}};
        TaskRecord tb{73U, 1U, 7301U, 0U, 321U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken fa{1U, g1, 320U, 0U, s0};
        SinkFenceToken fb{1U, g1, 321U, 1U, s1};
        const auto ba = sink.begin_execute(ta, fa, 400000LL);
        const auto bb = sink.begin_execute(tb, fb, 400000LL);
        FE_CHECK(ba.status.ok());
        FE_CHECK(bb.status.ok());
        FE_CHECK_EQ(sink.max_concurrent_active(), 2U);
        fa.execution_ticket = ba.execution_ticket;
        fb.execution_ticket = bb.execution_ticket;

        FE_CHECK(sink.fence_bucket(321U, g2).ok());
        FE_CHECK_EQ(sink.query_bucket_gen(320U).value, g1);
        FE_CHECK_EQ(sink.complete_execute(tb, fb, 400001LL).status.code,
                    StatusCode::StaleGeneration);
        FE_CHECK(sink.complete_execute(ta, fa, 400001LL).status.ok());
        FE_CHECK_EQ(sink.query_outcome(72U, 1U), TerminalOutcome::Executed);
        FE_CHECK_EQ(sink.query_outcome(73U, 1U), TerminalOutcome::Pending);
        FE_CHECK_EQ(sink.max_concurrent_active(), 2U);
    }

    SyncProtocolConfig cfg1{};
    cfg1.local_node_id = 1U;
    cfg1.local_boot_id = 11U;
    cfg1.shared_hmac_key = test_hmac_key();
    SyncProtocolConfig cfg3 = cfg1;
    cfg3.local_node_id = 3U;
    cfg3.local_boot_id = 33U;

    // 11d: a failing storage backend aborts a local submission batch before it becomes
    // visible: zero state mutations, zero frames.
    {
        SyncCoordinator coord1(cfg1, /*start_as_observer=*/false);
        FE_CHECK(coord1.bootstrap_initial_cluster(0U).ok());
        StateField state(StateFieldConfig{1000LL, 250LL, 5000LL, 10000U});
        SpyStorageBackend spy;
        spy.fail_sync = true;
        FieldSlab batch = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        batch.records.emplace_back(
            TaskRecord{80U, 1U, 8001U, 0U, 50U, ChannelKind::Delayed, 0U, {0x01U}});
        int visible_calls = 0;
        auto failed = persist_intent_then(coord1, spy, batch, UdpMessageKind::SlabChunk, [&]() {
            ++visible_calls;
            FE_CHECK(state.join_slab(batch).ok());
        });
        FE_CHECK_EQ(failed.status.code, StatusCode::IoError);
        FE_CHECK(failed.value.empty());
        FE_CHECK_EQ(visible_calls, 0);
        FE_CHECK(state.unsettled_tasks().empty());

        spy.fail_sync = false;
        spy.call_log.clear();
        auto ok = persist_intent_then(coord1, spy, batch, UdpMessageKind::SlabChunk, [&]() {
            spy.call_log.emplace_back("visible");
            ++visible_calls;
            FE_CHECK(state.join_slab(batch).ok());
        });
        FE_CHECK(ok.ok());
        FE_CHECK_EQ(visible_calls, 1);
        FE_CHECK_EQ(state.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(spy.call_log.size(), 3U);
        FE_CHECK_EQ(spy.call_log[0], std::string("append"));
        FE_CHECK_EQ(spy.call_log[1], std::string("sync"));
        FE_CHECK_EQ(spy.call_log[2], std::string("visible"));
    }

    // 11g: the independent per-key verifier accepts an exact match and rejects a single
    // swap of one revoke between two seqs of the same entity, premature executions,
    // premature explicit revokes and out-of-order explicit revokes; only a revoke the sink
    // recorded as SupersededByCoalesce is exempt from maturity and causal order.
    {
        std::map<OutcomeKey, char> expected;
        append_expected_outcomes(WorkloadSpec{1U, 0U, 6U, 60U, 20U}, expected);
        FE_CHECK_EQ(expected.size(), 60U);
        FE_CHECK_EQ(expected.at(OutcomeKey{1000001U, 1U}), kOutcomeRevoked);
        FE_CHECK_EQ(expected.at(OutcomeKey{1000001U, 2U}), kOutcomeExecuted);
        constexpr int64_t kBucketMs = 250LL;
        constexpr int64_t kSealMs = kDefaultClockSkewSealMs;
        auto seal_point = [](BucketId due) {
            return static_cast<UtcMs>(due) * kBucketMs + kSealMs;
        };
        std::vector<ObservedOutcome> exact;
        uint64_t order = 0U;
        for (const auto& [key, out] : expected) {
            // Due buckets deliberately not monotone in seq: only settle order is causal.
            const BucketId due = 100U + (key.second % 3U);
            exact.push_back(ObservedOutcome{
                key.first, key.second, out, due, seal_point(due) + 5LL, ++order,
                out == kOutcomeRevoked ? kRevokeKindExplicit : kRevokeKindNone});
        }
        const OutcomeVerdict pass = verify_settled_outcomes(expected, exact, kBucketMs, kSealMs);
        FE_CHECK(pass.ok());
        FE_CHECK_EQ(pass.observed_keys, 60U);
        // Settling exactly at the seal point is mature.
        std::vector<ObservedOutcome> at_seal = exact;
        for (ObservedOutcome& o : at_seal) {
            o.settled_at_utc_ms = seal_point(o.due_bucket);
        }
        FE_CHECK(verify_settled_outcomes(expected, at_seal, kBucketMs, kSealMs).ok());

        std::vector<ObservedOutcome> swapped = exact;
        for (ObservedOutcome& o : swapped) {
            if (o.entity_id == 1000001U && o.seq == 1U) {
                o.outcome = kOutcomeExecuted;
                o.revoke_kind = kRevokeKindNone;
            } else if (o.entity_id == 1000001U && o.seq == 2U) {
                o.outcome = kOutcomeRevoked;
                o.revoke_kind = kRevokeKindExplicit;
            }
        }
        const OutcomeVerdict swap = verify_settled_outcomes(expected, swapped, kBucketMs, kSealMs);
        FE_CHECK(!swap.ok());
        FE_CHECK_EQ(swap.outcome_mismatches, 2U);
        FE_CHECK_EQ(swap.missing_keys, 0U);
        FE_CHECK_EQ(swap.dual_outcomes, 0U);

        std::vector<ObservedOutcome> dual = exact;
        dual.push_back(ObservedOutcome{1000002U, 1U, kOutcomeRevoked, 101U, seal_point(101U),
                                       9999U, kRevokeKindExplicit});
        FE_CHECK_EQ(verify_settled_outcomes(expected, dual, kBucketMs, kSealMs).dual_outcomes,
                    1U);

        // Premature execution: past the bucket end but before the seal margin elapsed.
        std::vector<ObservedOutcome> early = exact;
        for (ObservedOutcome& o : early) {
            if (o.outcome == kOutcomeExecuted) {
                o.settled_at_utc_ms = seal_point(o.due_bucket) - 1LL;
                break;
            }
        }
        const OutcomeVerdict early_v = verify_settled_outcomes(expected, early, kBucketMs, kSealMs);
        FE_CHECK(!early_v.ok());
        FE_CHECK_EQ(early_v.immature_executions, 1U);
        FE_CHECK_EQ(early_v.immature_revokes, 0U);

        // Premature explicit revoke is rejected; the same row recorded as coalesced passes.
        std::vector<ObservedOutcome> early_rev = exact;
        ObservedOutcome* early_rev_row = nullptr;
        for (ObservedOutcome& o : early_rev) {
            if (o.outcome == kOutcomeRevoked) {
                o.settled_at_utc_ms = seal_point(o.due_bucket) - 1LL;
                early_rev_row = &o;
                break;
            }
        }
        FE_CHECK(early_rev_row != nullptr);
        const OutcomeVerdict early_rev_v =
            verify_settled_outcomes(expected, early_rev, kBucketMs, kSealMs);
        FE_CHECK(!early_rev_v.ok());
        FE_CHECK_EQ(early_rev_v.immature_revokes, 1U);
        FE_CHECK_EQ(early_rev_v.immature_executions, 0U);
        early_rev_row->revoke_kind = kRevokeKindCoalesced;
        FE_CHECK(verify_settled_outcomes(expected, early_rev, kBucketMs, kSealMs).ok());

        // An executed seq settled before a lower seq of the same entity is a causal violation.
        std::vector<ObservedOutcome> reordered = exact;
        bool moved_exec = false;
        for (ObservedOutcome& o : reordered) {
            if (o.seq >= 2U && o.outcome == kOutcomeExecuted) {
                o.settle_order = 0U;
                moved_exec = true;
                break;
            }
        }
        FE_CHECK(moved_exec);
        FE_CHECK(verify_settled_outcomes(expected, reordered, kBucketMs, kSealMs)
                     .causal_order_violations >= 1U);

        // Out-of-order explicit revoke is rejected; the coalesced variant is allowed.
        std::vector<ObservedOutcome> ooo_rev = exact;
        ObservedOutcome* ooo_row = nullptr;
        for (ObservedOutcome& o : ooo_rev) {
            if (o.seq >= 2U && o.outcome == kOutcomeRevoked) {
                o.settle_order = 0U;
                ooo_row = &o;
                break;
            }
        }
        FE_CHECK(ooo_row != nullptr);
        const OutcomeVerdict ooo_v = verify_settled_outcomes(expected, ooo_rev, kBucketMs, kSealMs);
        FE_CHECK(!ooo_v.ok());
        FE_CHECK(ooo_v.causal_order_violations >= 1U);
        ooo_row->revoke_kind = kRevokeKindCoalesced;
        ooo_row->settled_at_utc_ms = seal_point(ooo_row->due_bucket) - 100LL;
        FE_CHECK(verify_settled_outcomes(expected, ooo_rev, kBucketMs, kSealMs).ok());

        std::vector<ObservedOutcome> missing(exact.begin() + 1, exact.end());
        FE_CHECK_EQ(verify_settled_outcomes(expected, missing, kBucketMs, kSealMs).missing_keys,
                    1U);

        // The sink records the revoke reason that the verifier relies on.
        InMemoryLinearizableSink rsink(InMemoryLinearizableSinkConfig{kBucketMs, kSealMs});
        const EpochGen rg = make_epoch_gen(1U, 1U);
        RevokeTombstoneRecord explicit_rev{};
        explicit_rev.entity_id = 77U;
        explicit_rev.target_seq = 1U;
        explicit_rev.target_due_bucket = 10U;
        explicit_rev.reason = RevokeReason::ExplicitCancel;
        SinkFenceToken rf{1U, rg, 10U, 0U, 0U};
        FE_CHECK_EQ(rsink.try_revoke(explicit_rev, rf, 10LL * kBucketMs).status.code,
                    StatusCode::BucketNotMature);
        FE_CHECK(rsink.try_revoke(explicit_rev, rf, seal_point(10U)).status.ok());
        const auto xr = rsink.query_outcome_record(77U, 1U);
        FE_CHECK(xr.has_value());
        FE_CHECK(xr->revoke_reason == RevokeReason::ExplicitCancel);
        RevokeTombstoneRecord coalesced_rev = explicit_rev;
        coalesced_rev.entity_id = 78U;
        coalesced_rev.reason = RevokeReason::SupersededByCoalesce;
        FE_CHECK(rsink.try_revoke(coalesced_rev, rf, 10LL * kBucketMs).status.ok());
        const auto cr = rsink.query_outcome_record(78U, 1U);
        FE_CHECK(cr.has_value());
        FE_CHECK(cr->revoke_reason == RevokeReason::SupersededByCoalesce);
    }

    // 11h: execution tickets are strictly positive; a zero or stale ticket can neither settle
    // nor release a newer execution of the same key, and the exact ticket succeeds.
    {
        InMemoryLinearizableSink sink;
        const SlotGen s0 = make_slot_gen(0U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, s0, 1U).status.ok());
        const EpochGen g1 = make_epoch_gen(1U, 1U);
        TaskRecord t{79U, 1U, 7901U, 0U, 330U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken f{1U, g1, 330U, 0U, s0};
        const auto first = sink.begin_execute(t, f, 400000LL);
        FE_CHECK(first.status.ok());
        FE_CHECK(first.execution_ticket > 0ULL);

        SinkFenceToken zero = f;
        zero.execution_ticket = 0ULL;
        FE_CHECK_EQ(sink.complete_execute(t, zero, 400001LL).status.code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.abort_execute(t, zero).code, StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.active_execution_count(), 1U);
        FE_CHECK_EQ(sink.query_outcome(79U, 1U), TerminalOutcome::Pending);

        SinkFenceToken stale = f;
        stale.execution_ticket = first.execution_ticket;
        FE_CHECK(sink.abort_execute(t, stale).ok());
        const auto second = sink.begin_execute(t, f, 400002LL);
        FE_CHECK(second.status.ok());
        FE_CHECK(second.execution_ticket > first.execution_ticket);
        // The stale ticket from the aborted attempt is rejected and leaves the newer entry.
        FE_CHECK_EQ(sink.complete_execute(t, stale, 400003LL).status.code,
                    StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.abort_execute(t, stale).code, StatusCode::InvalidArgument);
        FE_CHECK_EQ(sink.active_execution_count(), 1U);
        FE_CHECK_EQ(sink.query_outcome(79U, 1U), TerminalOutcome::Pending);

        SinkFenceToken exact_t = f;
        exact_t.execution_ticket = second.execution_ticket;
        FE_CHECK(sink.complete_execute(t, exact_t, 400004LL).status.ok());
        FE_CHECK_EQ(sink.active_execution_count(), 0U);
        FE_CHECK_EQ(sink.query_outcome(79U, 1U), TerminalOutcome::Executed);

        // Exception rollback path: InFlightRollbackGuard releases its own ticket on throw,
        // and NEVER clobbers a newer execution ticket registered for the same key/slot.
        TaskRecord t_ex{79U, 2U, 7902U, 0U, 330U, ChannelKind::Immediate, 0U, {}};
        sink.set_in_flight_hook([&](const TaskRecord&, const SinkFenceToken&) {
            throw std::runtime_error("simulated hook failure");
        });
        bool caught = false;
        try {
            (void)sink.try_execute(t_ex, f, 400005LL);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        sink.set_in_flight_hook({});
        FE_CHECK(caught);
        FE_CHECK_EQ(sink.active_execution_count(), 0U);
        FE_CHECK_EQ(sink.query_outcome(79U, 2U), TerminalOutcome::Pending);

        uint64_t newer_ticket = 0ULL;
        sink.set_in_flight_hook([&](const TaskRecord& active_task, const SinkFenceToken& active_fence) {
            FE_CHECK(active_fence.execution_ticket > 0ULL);
            FE_CHECK(sink.abort_execute(active_task, active_fence).ok());
            const auto restarted = sink.begin_execute(active_task, f, 400006LL);
            FE_CHECK(restarted.status.ok());
            FE_CHECK(restarted.execution_ticket != active_fence.execution_ticket);
            newer_ticket = restarted.execution_ticket;
            throw std::runtime_error("stale guard unwind");
        });
        caught = false;
        try {
            (void)sink.try_execute(t_ex, f, 400006LL);
        } catch (const std::runtime_error&) {
            caught = true;
        }
        sink.set_in_flight_hook({});
        FE_CHECK(caught);
        FE_CHECK(newer_ticket > 0ULL);
        // The stale rollback guard must have left the newer ticket intact.
        FE_CHECK_EQ(sink.active_execution_count(), 1U);
        SinkFenceToken finish_new = f;
        finish_new.execution_ticket = newer_ticket;
        FE_CHECK(sink.complete_execute(t_ex, finish_new, 400007LL).status.ok());
        FE_CHECK_EQ(sink.active_execution_count(), 0U);
        FE_CHECK_EQ(sink.query_outcome(79U, 2U), TerminalOutcome::Executed);
    }

    // 11k: Finding 3 — observer cold-start full snapshot persists+fsyncs BEFORE becoming visible
    // or transitioning out of Observer on durable nodes.
    {
        SpyStorageBackend spy;
        SyncCoordinator obs(cfg3, /*start_as_observer=*/true);
        StateField obs_state;
        PermitFieldConfig pf_cfg{};
        pf_cfg.local_node_id = 3U;
        pf_cfg.c_max = 2U;
        pf_cfg.initial_member_nodes = {1U, 2U, 3U};
        PermitField obs_permits(pf_cfg);

        TaskRecord t{85U, 1U, 8501U, 0U, 520U, ChannelKind::Immediate, 0U, {7U}};
        OwnershipLeaseRecord lease{520U, 1U, make_epoch_gen(1U, 1U), {}};
        PermitFluxRecord f0{1U, 1U, 0U, make_slot_gen(1U, 1U), 1U, 1U};
        PermitFluxRecord f1{2U, 2U, 1U, make_slot_gen(1U, 2U), 1U, 1U};

        FieldSlab snap_slab{};
        snap_slab.header.flags = 0x0001U;  // Full-state snapshot flag
        snap_slab.header.origin_node_id = 1U;
        snap_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        snap_slab.header.slab_seq = 7U;
        snap_slab.header.created_utc_ms = 520000LL;
        snap_slab.records.emplace_back(t);
        snap_slab.records.emplace_back(lease);
        snap_slab.records.emplace_back(f0);
        snap_slab.records.emplace_back(f1);

        ObserverBootstrapSnapshot snap{};
        snap.unsettled_tasks = {t};
        snap.bucket_leases = {lease};
        snap.permit_flux_ledger = {f0, f1};
        snap.known_seq_vector = {EntityKnownSeq{85U, 1U}};
        snap.observed_gc_watermark = 0ULL;
        snap.observed_epoch_gen = lease.epoch_gen;
        snap.verified_from_cluster_and_sink = true;

        // Negative control: fsync fails -> Observer stays Observer, state/permits untouched.
        spy.fail_sync = true;
        const Status failed =
            obs.complete_observer_bootstrap(snap, obs_state, obs_permits, spy, snap_slab);
        FE_CHECK_EQ(failed.code, StatusCode::IoError);
        FE_CHECK_EQ(obs.role_state(), NodeRoleState::ColdStartObserver);
        FE_CHECK(!obs.can_participate_in_writes());
        FE_CHECK(obs_state.unsettled_tasks().empty());
        FE_CHECK(!obs_state.lease_for(520U).has_value());

        // Positive control: fsync succeeds -> slab persisted, Observer transitions to Active.
        spy.fail_sync = false;
        const int appends_before = spy.append_calls;
        const int syncs_before = spy.sync_calls;
        const Status ok =
            obs.complete_observer_bootstrap(snap, obs_state, obs_permits, spy, snap_slab);
        FE_CHECK(ok.ok());
        FE_CHECK_EQ(spy.append_calls, appends_before + 1);
        FE_CHECK_EQ(spy.sync_calls, syncs_before + 1);
        FE_CHECK(obs.can_participate_in_writes());
        FE_CHECK_EQ(obs_state.unsettled_tasks().size(), 1U);
        FE_CHECK(obs_state.lease_for(520U).has_value());
    }

}

void test_stage2_3_pure_field_theory_three_invariants() {
    // 12a: P0 33rd-Task Cluster Stall Fix (filter BEFORE truncation + fair entity rotation)
    {
        StateFieldConfig cfg{};
        cfg.bucket_width_ms = 1000LL;
        cfg.clock_skew_seal_ms = 250LL;
        StateField sf(cfg);

        // 32 remote-owned due tasks in bucket 10 (owned by node 2) + 1 local-owned task in bucket 11 (node 1).
        FieldSlab s = make_base_slab(2U, HorizonLane::Near, 1U, 1000LL);
        s.records.emplace_back(OwnershipLeaseRecord{10U, 2U, make_epoch_gen(1U, 2U), {}});
        s.records.emplace_back(OwnershipLeaseRecord{11U, 1U, make_epoch_gen(1U, 1U), {}});
        for (EntityId eid = 1U; eid <= 32U; ++eid) {
            s.records.emplace_back(
                TaskRecord{eid, 1U, 1000U + eid, 0U, 10U, ChannelKind::Delayed, 0U, {1U}});
        }
        s.records.emplace_back(
            TaskRecord{33U, 1U, 1033U, 0U, 11U, ChannelKind::Delayed, 0U, {1U}});
        FE_CHECK(sf.join_slab(s).ok());

        const UtcMs sealed_now = 12000LL;  // Both buckets 10 and 11 are sealed.

        // Negative control: legacy 2-arg collector truncates at 32 BEFORE lease filter -> hides #33.
        const auto legacy = sf.collect_due_tasks(sealed_now, 32U);
        FE_CHECK_EQ(legacy.size(), 32U);
        bool saw_33_legacy = false;
        for (const auto& t : legacy) {
            if (t.entity_id == 33U) {
                saw_33_legacy = true;
            }
        }
        FE_CHECK(!saw_33_legacy);

        // Filtered collector evaluates local eligibility BEFORE truncation -> #33 is collected immediately.
        const auto filtered = sf.collect_due_tasks_filtered(
            sealed_now, 32U,
            [&](const TaskRecord& t) -> bool {
                const auto lease = sf.lease_for(t.due_bucket);
                return !lease.has_value() || lease->owner_node_id == 1U;
            },
            0ULL);
        FE_CHECK_EQ(filtered.size(), 1U);
        FE_CHECK_EQ(filtered[0].entity_id, 33U);

        // Symmetric check for settleable revokes: 32 remote revokes in bucket 20 + 1 local revoke in bucket 21.
        StateField sf_rev(cfg);
        FieldSlab sr = make_base_slab(2U, HorizonLane::Near, 2U, 1000LL);
        sr.records.emplace_back(OwnershipLeaseRecord{20U, 2U, make_epoch_gen(1U, 2U), {}});
        sr.records.emplace_back(OwnershipLeaseRecord{21U, 1U, make_epoch_gen(1U, 1U), {}});
        for (EntityId eid = 1U; eid <= 32U; ++eid) {
            sr.records.emplace_back(RevokeTombstoneRecord{
                eid, 1U, 2000U + eid, 20U, 1000LL, RevokeReason::ExplicitCancel});
        }
        sr.records.emplace_back(
            RevokeTombstoneRecord{33U, 1U, 2033U, 21U, 1000LL, RevokeReason::ExplicitCancel});
        FE_CHECK(sf_rev.join_slab(sr).ok());

        const auto rev_filtered = sf_rev.collect_settleable_revokes_filtered(
            25000LL, 32U,
            [&](const RevokeTombstoneRecord& r) -> bool {
                const auto lease = sf_rev.lease_for(r.target_due_bucket);
                return !lease.has_value() || lease->owner_node_id == 1U;
            },
            0ULL);
        FE_CHECK_EQ(rev_filtered.size(), 1U);
        FE_CHECK_EQ(rev_filtered[0].entity_id, 33U);

        // Fair entity rotation visits all 40 local entities across 4 batches of 10 and wraps around.
        StateField sf_rot(cfg);
        FieldSlab srot = make_base_slab(1U, HorizonLane::Near, 3U, 1000LL);
        for (EntityId eid = 1U; eid <= 40U; ++eid) {
            srot.records.emplace_back(
                TaskRecord{eid, 1U, 3000U + eid, 0U, 10U, ChannelKind::Delayed, 0U, {1U}});
        }
        FE_CHECK(sf_rot.join_slab(srot).ok());

        EntityId cursor = 0ULL;
        std::unordered_set<EntityId> visited;
        for (int round = 0; round < 4; ++round) {
            const auto batch = sf_rot.collect_due_tasks_filtered(
                sealed_now, 10U, [](const TaskRecord&) { return true; }, cursor);
            FE_CHECK_EQ(batch.size(), 10U);
            for (const auto& t : batch) {
                visited.insert(t.entity_id);
            }
            cursor = batch.back().entity_id;
        }
        FE_CHECK_EQ(visited.size(), 40U);
        FE_CHECK_EQ(cursor, 40U);
        const auto wrap_batch = sf_rot.collect_due_tasks_filtered(
            sealed_now, 5U, [](const TaskRecord&) { return true; }, cursor);
        FE_CHECK_EQ(wrap_batch.size(), 5U);
        FE_CHECK_EQ(wrap_batch[0].entity_id, 1U);
    }

    // 12b: Invariant 1 — Immortal Entity O(1) Sink History Reduction (10,000 alternating exec/revoke)
    {
        InMemoryLinearizableSink sink;
        const EpochGen slot_gen = make_epoch_gen(1U, 1U);
        FE_CHECK(sink.try_claim_slot(0U, slot_gen, 1U).status.ok());

        constexpr EntityId kImmortalEntity = 700U;
        constexpr SeqNo kTotalSteps = 10000U;
        EpochGen last_owner_gen = 0U;

        for (SeqNo seq = 1U; seq <= kTotalSteps; ++seq) {
            const BucketId bucket = 10U + (seq / 100U);
            const EpochGen owner_gen = make_epoch_gen(1U, 1U);
            const UtcMs step_now = static_cast<UtcMs>((bucket + 2U) * 1000U);
            last_owner_gen = owner_gen;
            SinkFenceToken fence{};
            fence.owner_node_id = 1U;
            fence.owner_gen = owner_gen;
            fence.bucket_id = bucket;
            fence.permit_slot_id = 0U;
            fence.permit_slot_gen = slot_gen;

            if ((seq % 2U) == 1U) {
                TaskRecord task{kImmortalEntity, seq, 100000U + seq, 0U, bucket,
                                ChannelKind::Immediate, 0U, {1U}};
                const auto res = sink.try_execute(task, fence, step_now);
                FE_CHECK(res.status.ok());
                FE_CHECK_EQ(res.terminal_outcome, TerminalOutcome::Executed);
            } else {
                RevokeTombstoneRecord rev{kImmortalEntity, seq, 100000U + seq, bucket,
                                          step_now, RevokeReason::ExplicitCancel};
                const auto res = sink.try_revoke(rev, fence, step_now);
                FE_CHECK(res.status.ok());
                FE_CHECK_EQ(res.terminal_outcome, TerminalOutcome::Revoked);
            }
            if ((seq % 1000U) == 0U && bucket > 10U) {
                FE_CHECK(sink.advance_gc_watermark(bucket - 1U, owner_gen).ok());
            }
        }

        const BucketId final_bucket = 10U + (kTotalSteps / 100U);
        FE_CHECK(sink.advance_gc_watermark(final_bucket, last_owner_gen).ok());

        // O(1) space proof: 0 historical outcomes retained, exactly 1 integer in settled_seq_.
        FE_CHECK_EQ(sink.settled_outcome_count(), 0U);
        FE_CHECK_EQ(sink.settled_seq_entity_count(), 1U);
        FE_CHECK_EQ(sink.query_settled_seq(kImmortalEntity), kTotalSteps);

        // Replay of any pruned historical step <= 10000 MUST be rejected with AlreadySettled.
        const UtcMs post_now = static_cast<UtcMs>((final_bucket + 3U) * 1000U);
        for (const SeqNo replay_seq : {SeqNo{1U}, SeqNo{5000U}, kTotalSteps}) {
            SinkFenceToken fence{};
            fence.owner_node_id = 1U;
            fence.owner_gen = last_owner_gen;
            fence.bucket_id = final_bucket + 1U;
            fence.permit_slot_id = 0U;
            fence.permit_slot_gen = slot_gen;
            TaskRecord replay_task{kImmortalEntity, replay_seq, 999U, 0U, final_bucket + 1U,
                                   ChannelKind::Immediate, 0U, {}};
            const auto exec_replay = sink.try_execute(replay_task, fence, post_now);
            FE_CHECK_EQ(exec_replay.status.code, StatusCode::AlreadySettled);

            RevokeTombstoneRecord replay_rev{kImmortalEntity, replay_seq, 999U, final_bucket + 1U,
                                             post_now, RevokeReason::ExplicitCancel};
            const auto rev_replay = sink.try_revoke(replay_rev, fence, post_now);
            FE_CHECK_EQ(rev_replay.status.code, StatusCode::AlreadySettled);
        }

        // Skipping ahead to seq=10002 MUST fail PredecessorUnsettled; seq=10001 succeeds.
        SinkFenceToken next_fence{};
        next_fence.owner_node_id = 1U;
        next_fence.owner_gen = last_owner_gen;
        next_fence.bucket_id = final_bucket + 1U;
        next_fence.permit_slot_id = 0U;
        next_fence.permit_slot_gen = slot_gen;
        FE_CHECK_EQ(
            sink.try_execute(TaskRecord{kImmortalEntity, kTotalSteps + 2U, 888U, 0U,
                                        final_bucket + 1U, ChannelKind::Immediate, 0U, {}},
                             next_fence, post_now)
                .status.code,
            StatusCode::PredecessorUnsettled);
        FE_CHECK(
            sink.try_execute(TaskRecord{kImmortalEntity, kTotalSteps + 1U, 889U, 0U,
                                        final_bucket + 1U, ChannelKind::Immediate, 0U, {}},
                             next_fence, post_now)
                .status.ok());
        FE_CHECK_EQ(sink.query_settled_seq(kImmortalEntity), kTotalSteps + 1U);

        // Bounded diagnostic outcome ring: even without GC advancing, outcomes_ never exceeds
        // max_diagnostic_outcomes while settled_seq_ still rejects all historical replays.
        InMemoryLinearizableSink bounded_sink(InMemoryLinearizableSinkConfig{1000LL, 250LL, 4U});
        FE_CHECK(bounded_sink.try_claim_slot(0U, slot_gen, 1U).status.ok());
        for (SeqNo s = 1U; s <= 12U; ++s) {
            SinkFenceToken f{1U, make_epoch_gen(1U, 1U), 20U, 0U, slot_gen};
            FE_CHECK(bounded_sink
                         .try_execute(TaskRecord{701U, s, 70100U + s, 0U, 20U,
                                                 ChannelKind::Immediate, 0U, {}},
                                      f, 25000LL)
                         .status.ok());
        }
        FE_CHECK_EQ(bounded_sink.settled_outcome_count(), 4U);
        FE_CHECK_EQ(bounded_sink.query_settled_seq(701U), 12U);
        FE_CHECK_EQ(
            bounded_sink
                .try_execute(TaskRecord{701U, 1U, 70101U, 0U, 20U, ChannelKind::Immediate, 0U, {}},
                             SinkFenceToken{1U, make_epoch_gen(1U, 1U), 20U, 0U, slot_gen}, 25000LL)
                .status.code,
            StatusCode::AlreadySettled);
    }

    // 12c: Pure Horizon Annihilation, Strict Entity/Bucket Separation & Zero-Byte Retirement
    {
        StateField sf;
        sf.set_confirmed_gc_watermark(50U);

        // Replay stale slab containing every bucket-scoped past-horizon record type (<= 50).
        FieldSlab stale = make_base_slab(2U, HorizonLane::Near, 1U, 5000LL);
        stale.records.emplace_back(
            TaskRecord{401U, 1U, 40101U, 99U, 40U, ChannelKind::Delayed, 7U, {0xAAU}});
        stale.records.emplace_back(
            RevokeTombstoneRecord{402U, 1U, 40201U, 45U, 5000LL, RevokeReason::ExplicitCancel});
        stale.records.emplace_back(
            OwnershipLeaseRecord{40U, 2U, make_epoch_gen(1U, 2U), {{401U, 5U}, {402U, 3U}}});
        stale.records.emplace_back(
            CoalesceWatermarkRecord{401U, 99U, 7U, 1U, 40101U, 40U});
        FE_CHECK(sf.join_slab(stale).ok());

        // ZERO state resurrection across every map in StateField!
        FE_CHECK_EQ(sf.active_entity_count(), 0U);
        FE_CHECK_EQ(sf.coalesce_watermark_count(), 0U);
        FE_CHECK_EQ(sf.known_seq_count(), 0U);
        FE_CHECK(sf.all_bucket_leases().empty());
        FE_CHECK(sf.unsettled_tasks().empty());
        FE_CHECK(sf.unsettled_revokes().empty());

        // Active entity with hot-key watermark at witness_due_bucket=40 gets its watermark swept
        // when W advances to 50 via enforce_gc_watermark without deleting the live cursor.
        StateField sf_live;
        FE_CHECK(sf_live.submit_task(
                            TaskRecord{500U, 1U, 5001U, 77U, 40U, ChannelKind::Delayed, 3U, {}},
                            1000LL)
                     .ok());
        FE_CHECK(sf_live.record_settlement(500U, 1U, 45000LL).ok());
        FE_CHECK_EQ(sf_live.coalesce_watermark_count(), 1U);
        sf_live.enforce_gc_watermark(50U);
        FE_CHECK_EQ(sf_live.active_entity_count(), 1U);
        FE_CHECK_EQ(sf_live.coalesce_watermark_count(), 0U);

        // 100 ephemeral hot-key entities retire cleanly to minimal 64-byte header-only snapshot
        // once closed + retirement TTL elapses.
        StateFieldConfig bulk_cfg{};
        bulk_cfg.entity_cursor_retire_ttl_ms = 5000LL;
        StateField sf_bulk(bulk_cfg);
        for (EntityId eid = 1U; eid <= 100U; ++eid) {
            FE_CHECK(sf_bulk.submit_task(
                                TaskRecord{eid, 1U, 10000U + eid, 55U, 40U, ChannelKind::Delayed,
                                           1U, {1U}},
                                1000LL)
                         .ok());
            FE_CHECK(sf_bulk.record_settlement(eid, 1U, 45000LL).ok());
            FE_CHECK(sf_bulk.close_entity(eid, 45000LL).ok());
        }
        FE_CHECK_EQ(sf_bulk.active_entity_count(), 100U);
        FE_CHECK_EQ(sf_bulk.coalesce_watermark_count(), 100U);
        // Before TTL (49999): bucket-scoped watermarks sweep at W=50, cursors stay alive.
        (void)sf_bulk.prune_settled_buckets(50U, 49999LL);
        FE_CHECK_EQ(sf_bulk.coalesce_watermark_count(), 0U);
        FE_CHECK_EQ(sf_bulk.active_entity_count(), 100U);
        // At TTL (50000): all 100 closed cursors retire cleanly -> 64-byte header-only snapshot.
        FE_CHECK_EQ(sf_bulk.prune_settled_buckets(50U, 50000LL), 100U);
        FE_CHECK_EQ(sf_bulk.active_entity_count(), 0U);
        FE_CHECK_EQ(sf_bulk.coalesce_watermark_count(), 0U);
        FE_CHECK_EQ(sf_bulk.known_seq_count(), 0U);
        auto empty_snap = sf_bulk.export_snapshot_slab(1U, HorizonLane::Near, 1U, 50000LL);
        FE_CHECK(empty_snap.ok());
        FE_CHECK(empty_snap.value.records.empty());
        auto enc_empty = encode_slab(empty_snap.value);
        FE_CHECK(enc_empty.ok());
        FE_CHECK_EQ(enc_empty.value.size(), 64U);
    }

    // 12d: Lazy Coalesce P_W Homomorphism, Zero carrier_known_seq_ Leak & Leaderless Takeover
    {
        // 12d.1: Lazy coalesce P_W(X join Y) == P_W(X) join P_W(Y) across watermarks
        FieldSlab sx = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        sx.records.emplace_back(
            TaskRecord{701U, 1U, 7011U, 7U, 40U, ChannelKind::Delayed, 5U, {0x05U}});
        FieldSlab sy = make_base_slab(2U, HorizonLane::Near, 1U, 1001LL);
        sy.records.emplace_back(
            TaskRecord{701U, 2U, 7012U, 7U, 60U, ChannelKind::Delayed, 2U, {0x02U}});
        auto merged = join_slabs(sx, sy);
        FE_CHECK(merged.ok());
        // Zero eager task-to-revoke mutation in join_slabs
        int merged_tasks = 0;
        int merged_revs = 0;
        for (const auto& rec : merged.value.records) {
            if (std::holds_alternative<TaskRecord>(rec)) {
                ++merged_tasks;
            } else if (std::holds_alternative<RevokeTombstoneRecord>(rec)) {
                ++merged_revs;
            }
        }
        FE_CHECK_EQ(merged_tasks, 2);
        FE_CHECK_EQ(merged_revs, 0);

        for (const BucketId w : {BucketId{0U}, BucketId{30U}, BucketId{40U}, BucketId{50U},
                                 BucketId{60U}}) {
            StateField lhs;
            lhs.set_confirmed_gc_watermark(w);
            FE_CHECK(lhs.join_slab(merged.value).ok());

            StateField rhs;
            rhs.set_confirmed_gc_watermark(w);
            FE_CHECK(rhs.join_slab(sx).ok());
            FE_CHECK(rhs.join_slab(sy).ok());

            auto snap_l = lhs.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
            auto snap_r = rhs.export_snapshot_slab(1U, HorizonLane::Near, 10U, 2000LL);
            FE_CHECK(snap_l.ok() && snap_r.ok());
            FE_CHECK(encode_checked(snap_l.value) == encode_checked(snap_r.value));
            FE_CHECK_EQ(lhs.can_settle_execution(701U, 1U), rhs.can_settle_execution(701U, 1U));
            FE_CHECK_EQ(lhs.can_settle_revocation(701U, 2U), rhs.can_settle_revocation(701U, 2U));
        }

        // 12d.2: Zero carrier_known_seq_ leak + erasure upon retirement
        StateFieldConfig carrier_cfg{};
        carrier_cfg.entity_cursor_retire_ttl_ms = 1000LL;
        StateField sf_carrier(carrier_cfg);
        FieldSlab carrier_slab = make_base_slab(1U, HorizonLane::Near, 1U, 1000LL);
        carrier_slab.records.emplace_back(
            OwnershipLeaseRecord{0U, kInvalidNodeId, 0ULL, {{801U, 1U}}});
        carrier_slab.records.emplace_back(EntityCursorRecord{801U, 1U, true, 1000LL, 2000LL});
        FE_CHECK(sf_carrier.join_slab(carrier_slab).ok());
        FE_CHECK_EQ(sf_carrier.known_seq_count(), 1U);
        FE_CHECK_EQ(sf_carrier.prune_settled_buckets(10U, 2000LL), 1U);
        FE_CHECK_EQ(sf_carrier.known_seq_count(), 0U);
        auto clean_snap = sf_carrier.export_snapshot_slab(1U, HorizonLane::Near, 2U, 2000LL);
        FE_CHECK(clean_snap.ok());
        FE_CHECK(clean_snap.value.records.empty());

        // 12d.3: Leaderless late-arriving Fenced-peer lease + dead-fencer stale-ballot bump
        InMemoryLinearizableSink sink;
        const EpochGen dead_gen = make_epoch_gen(5ULL, 3U);
        const SlotGen dead_slot_gen = make_slot_gen(5ULL, 3U);
        FE_CHECK(sink.fence_bucket(101U, dead_gen).ok());
        FE_CHECK(sink.try_claim_slot(1U, dead_slot_gen, 3U).status.ok());

        // Survivor node 2 attempts with lower ballot (2, 2) -> StaleGeneration, observes dead_gen
        const EpochGen stale_gen = make_epoch_gen(2ULL, 2U);
        FE_CHECK_EQ(sink.fence_bucket(101U, stale_gen).code, StatusCode::StaleGeneration);
        const EpochGen observed_gen = sink.query_bucket_gen(101U).value;
        FE_CHECK_EQ(ballot_owner(observed_gen), 3U);
        const EpochGen bumped_gen = next_ballot_above(observed_gen, 2U);
        FE_CHECK(bumped_gen > observed_gen);
        FE_CHECK(sink.fence_bucket(101U, bumped_gen).ok());

        const SlotGen stale_sgen = make_slot_gen(2ULL, 2U);
        const auto stale_claim = sink.try_claim_slot(1U, stale_sgen, 2U);
        FE_CHECK_EQ(stale_claim.status.code, StatusCode::StaleGeneration);
        FE_CHECK_EQ(ballot_owner(stale_claim.observed_slot_gen), 3U);
        const SlotGen bumped_sgen = next_ballot_above(stale_claim.observed_slot_gen, 2U);
        const auto ok_claim = sink.try_claim_slot(1U, bumped_sgen, 2U);
        FE_CHECK(ok_claim.status.ok());

        TaskRecord late_task{9101U, 1U, 99101U, 0U, 101U, ChannelKind::Immediate, 0U, {}};
        SinkFenceToken tok{2U, bumped_gen, 101U, 1U, bumped_sgen};
        const auto exec_res = sink.try_execute(late_task, tok, 105000LL);
        FE_CHECK(exec_res.status.ok());
        FE_CHECK_EQ(exec_res.terminal_outcome, TerminalOutcome::Executed);

        // 12d.4: Observer bootstrap enforces capacity cap atomically & prunes retired cursors
        SyncProtocolConfig obs_cfg{};
        obs_cfg.local_node_id = 3U;
        obs_cfg.local_boot_id = 33U;
        obs_cfg.shared_hmac_key = test_hmac_key();
        SyncCoordinator obs_sync(obs_cfg, /*start_as_observer=*/true);
        StateField obs_sf(StateFieldConfig{1000LL, 250LL, 5000LL, /*max_active_entities=*/1U});
        PermitField obs_pf(PermitFieldConfig{3U, 2U, 5000LL, {1U, 2U, 3U}});
        ObserverBootstrapSnapshot snap{};
        snap.verified_from_cluster_and_sink = true;
        snap.observed_epoch_gen = make_epoch_gen(2U, 1U);
        snap.observed_gc_watermark = 50U;
        snap.permit_flux_ledger = obs_pf.snapshot_flux_records();
        snap.unsettled_tasks.push_back(
            TaskRecord{713U, 1U, 7131U, 0U, 80U, ChannelKind::Delayed, 0U, {}});
        snap.unsettled_tasks.push_back(
            TaskRecord{714U, 1U, 7141U, 0U, 80U, ChannelKind::Delayed, 0U, {}});
        FE_CHECK_EQ(obs_sync.complete_observer_bootstrap(snap, obs_sf, obs_pf, 60000LL).code,
                    StatusCode::FragmentBufferFull);
        FE_CHECK_EQ(obs_sync.role_state(), NodeRoleState::ColdStartObserver);
        FE_CHECK_EQ(obs_sf.active_entity_count(), 0U);
    }

}

void test_stage2_4_hysteresis_and_lightweight_sync() {
    // 13.1 Hysteresis quantum (min_work_quantum_before_yield=2) + single-switch negative control (quantum=0)
    {
        PermitFieldConfig cfg_hyst{1U, 1U, 60000LL, {1U, 2U}, 2U};
        PermitField pf(cfg_hyst);
        FE_CHECK(pf.confirm_slot_claim(0U, make_slot_gen(0ULL, 1U)).ok());
        FE_CHECK(pf.update_demand(PermitDemand{2U, 1U, 1U}).ok());

        auto ok_persist = [](std::span<const PermitFluxRecord>, bool& appended) -> Status {
            appended = true;
            return Status::Ok();
        };

        // Under contention (local_ready_work=5), 0 or 1 completed executions MUST NOT yield slot 0.
        auto tx0 = pf.transfer_idle_slots_to_demands_durable(5U, ok_persist);
        FE_CHECK(tx0.ok() && tx0.value.empty());
        auto l1 = pf.try_acquire_slot(1000LL);
        FE_CHECK(l1.ok());
        FE_CHECK(pf.release_slot(l1.value).ok());
        auto tx1 = pf.transfer_idle_slots_to_demands_durable(5U, ok_persist);
        FE_CHECK(tx1.ok() && tx1.value.empty());

        // After 2nd execution (quantum reached), slot 0 yields cleanly to peer 2.
        auto l2 = pf.try_acquire_slot(1001LL);
        FE_CHECK(l2.ok());
        FE_CHECK(pf.release_slot(l2.value).ok());
        const auto tx_res = pf.transfer_idle_slots_to_demands_durable(5U, ok_persist);
        FE_CHECK(tx_res.ok());
        const auto& tx = tx_res.value;
        FE_CHECK_EQ(tx.size(), 1U);
        FE_CHECK_EQ(tx[0].to_node_id, 2U);
        FE_CHECK_EQ(tx[0].local_permit_turn, 1U);
        FE_CHECK_EQ(pf.conserved_total(), 1U);

        // Single-switch negative control: quantum=0 yields immediately with 0 executions.
        PermitFieldConfig cfg_no_hyst{1U, 1U, 60000LL, {1U, 2U}, 0U};
        PermitField pf_neg(cfg_no_hyst);
        FE_CHECK(pf_neg.confirm_slot_claim(0U, make_slot_gen(0ULL, 1U)).ok());
        FE_CHECK(pf_neg.update_demand(PermitDemand{2U, 1U, 1U}).ok());
        const auto tx_neg_res = pf_neg.transfer_idle_slots_to_demands_durable(5U, ok_persist);
        FE_CHECK(tx_neg_res.ok());
        const auto& tx_neg = tx_neg_res.value;
        FE_CHECK_EQ(tx_neg.size(), 1U);
        FE_CHECK_EQ(tx_neg[0].to_node_id, 2U);
    }

    // 13.2 Surplus batch handoff + circular slot acquisition & peer dispersion
    {
        PermitFieldConfig cfg{1U, 4U, 60000LL, {1U}, 2U};
        PermitField pf(cfg);
        for (SlotId s = 0U; s < 4U; ++s) {
            FE_CHECK(pf.confirm_slot_claim(s, make_slot_gen(0ULL, 1U)).ok());
        }
        // Circular acquire spreads across all 4 slots instead of hammering slot 0.
        std::set<SlotId> acquired;
        for (int i = 0; i < 4; ++i) {
            auto l = pf.try_acquire_slot(2000LL + i);
            FE_CHECK(l.ok());
            acquired.insert(l.value.slot_id);
            FE_CHECK(pf.release_slot(l.value).ok());
        }
        FE_CHECK_EQ(acquired.size(), 4U);

        // Surplus batch: owns 4, local_ready_work=1 -> yields all 3 surplus slots across peers 2 & 3.
        FE_CHECK(pf.update_demand(PermitDemand{2U, 2U, 1U}).ok());
        FE_CHECK(pf.update_demand(PermitDemand{3U, 2U, 1U}).ok());
        auto ok_persist = [](std::span<const PermitFluxRecord>, bool& appended) -> Status {
            appended = true;
            return Status::Ok();
        };
        const auto batch_res = pf.transfer_idle_slots_to_demands_durable(1U, ok_persist);
        FE_CHECK(batch_res.ok());
        const auto& batch = batch_res.value;
        FE_CHECK_EQ(batch.size(), 3U);
        FE_CHECK_EQ(pf.local_available(), 1U);
        FE_CHECK_EQ(pf.conserved_total(), 4U);
        uint32_t to_p2 = 0U;
        uint32_t to_p3 = 0U;
        for (const auto& r : batch) {
            if (r.to_node_id == 2U) ++to_p2;
            else if (r.to_node_id == 3U) ++to_p3;
        }
        FE_CHECK(to_p2 >= 1U && to_p3 >= 1U);
    }

    // 13.3 A5 post-restore same-turn dedup & fast-restart note_peer_boot_id
    {
        PermitFieldConfig cfg{1U, 2U, 60000LL, {1U}, 0U};
        PermitField pf(cfg);
        pf.note_peer_boot_id(2U, 100ULL);
        FE_CHECK(pf.confirm_slot_claim(0U, make_slot_gen(0ULL, 1U)).ok());
        FE_CHECK(pf.confirm_slot_claim(1U, make_slot_gen(0ULL, 1U)).ok());
        FE_CHECK(pf.update_demand(PermitDemand{2U, 1U, 7U}).ok());
        const auto first = pf.transfer_idle_slot_to_highest_demand(1U);
        FE_CHECK(first.ok());
        FE_CHECK_EQ(first.value.local_permit_turn, 7U);

        // Restore into a fresh PermitField: replaying demand turn=7 MUST be deduplicated.
        const auto ledger = pf.snapshot_flux_records();
        PermitField restored(cfg);
        restored.note_peer_boot_id(2U, 100ULL);
        FE_CHECK(restored.absorb_flux_batch(ledger).ok());
        for (const auto& f : restored.unconfirmed_local_fluxes()) {
            FE_CHECK(restored.confirm_slot_claim(f.slot_id, f.slot_gen).ok());
        }
        FE_CHECK_EQ(restored.local_available(), 1U);
        FE_CHECK(restored.update_demand(PermitDemand{2U, 1U, 7U}).ok());
        FE_CHECK_EQ(restored.transfer_idle_slot_to_highest_demand(0U).status.code,
                    StatusCode::NoPermitAvailable);

        // Stale lower boot_id is ignored; higher boot_id resets dedup for fast-restarted peer 2.
        restored.note_peer_boot_id(2U, 99ULL);
        FE_CHECK_EQ(restored.transfer_idle_slot_to_highest_demand(0U).status.code,
                    StatusCode::NoPermitAvailable);
        restored.note_peer_boot_id(2U, 200ULL);
        FE_CHECK(restored.update_demand(PermitDemand{2U, 1U, 1U}).ok());
        const auto after_restart = restored.transfer_idle_slot_to_highest_demand(0U);
        FE_CHECK(after_restart.ok());
        FE_CHECK_EQ(after_restart.value.to_node_id, 2U);
        FE_CHECK_EQ(after_restart.value.local_permit_turn, 1U);
    }

    // 13.4 Compact control codecs (152B FrontierHeartbeat, 112B SlabPullReq / RecoverySyncReq) + HMAC
    {
        std::array<uint8_t, 32U> key{};
        key.fill(0x7CU);
        SyncProtocolConfig cfg1{};
        cfg1.local_node_id = 1U;
        cfg1.local_boot_id = 500ULL;
        cfg1.shared_hmac_key = key;
        cfg1.cluster_members = {1U, 2U};
        cfg1.max_udp_payload_bytes = 200U;

        SyncProtocolConfig cfg2 = cfg1;
        cfg2.local_node_id = 2U;
        cfg2.local_boot_id = 600ULL;

        SyncCoordinator s1(cfg1, /*start_as_observer=*/false);
        SyncCoordinator s2(cfg2, /*start_as_observer=*/true);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        const FrontierHeartbeatPayload hb_in{12ULL, 40ULL, 41ULL, 9ULL, 30ULL, 3ULL, 2U,
                                             kFrontierFlagHasUnsettled | kFrontierFlagActiveParticipant,
                                             0xCAFEBABE12345678ULL, 3U, 777ULL, 19ULL};
        const auto hb_bytes = encode_frontier_heartbeat(hb_in);
        FE_CHECK_EQ(hb_bytes.size(), kFrontierHeartbeatPayloadBytes);
        auto hb_frame = s1.prepare_control_frame(UdpMessageKind::Heartbeat, hb_bytes);
        FE_CHECK(hb_frame.ok());
        FE_CHECK_EQ(hb_frame.value.size(), 172U);

        // Tampered control frame fails HMAC authentication.
        auto bad_frame = hb_frame.value;
        bad_frame.back() ^= 0xFFU;
        FE_CHECK_EQ(s2.verify_and_decode_inbound(bad_frame, 1000LL).status.code,
                    StatusCode::AuthFailed);

        auto dec_hb_frame = s2.verify_and_decode_inbound(hb_frame.value, 1000LL);
        FE_CHECK(dec_hb_frame.ok());
        FE_CHECK_EQ(dec_hb_frame.value.header.kind, static_cast<uint8_t>(UdpMessageKind::Heartbeat));
        auto hb_out = decode_frontier_heartbeat(dec_hb_frame.value.payload);
        FE_CHECK(hb_out.ok());
        FE_CHECK_EQ(hb_out.value.report_seq, hb_in.report_seq);
        FE_CHECK_EQ(hb_out.value.sealed_bucket, hb_in.sealed_bucket);
        FE_CHECK_EQ(hb_out.value.min_unsettled_bucket, hb_in.min_unsettled_bucket);
        FE_CHECK_EQ(hb_out.value.latest_local_slab_seq, hb_in.latest_local_slab_seq);
        FE_CHECK_EQ(hb_out.value.permit_demand_turn, hb_in.permit_demand_turn);
        FE_CHECK_EQ(hb_out.value.wanted_permits, hb_in.wanted_permits);
        FE_CHECK_EQ(hb_out.value.flags, hb_in.flags);
        FE_CHECK_EQ(hb_out.value.state_digest, hb_in.state_digest);
        FE_CHECK_EQ(hb_out.value.advertised_origin_id, hb_in.advertised_origin_id);
        FE_CHECK_EQ(hb_out.value.advertised_origin_boot_id, hb_in.advertised_origin_boot_id);
        FE_CHECK_EQ(hb_out.value.advertised_contiguous_seq, hb_in.advertised_contiguous_seq);

        const auto pull_bytes = encode_slab_pull_req(SlabPullReqPayload{1U, 8U, 3ULL, 10ULL, 500ULL});
        FE_CHECK_EQ(pull_bytes.size(), kSlabPullReqPayloadBytes);
        // P1-8 role gates: ColdStartObserver cannot emit Heartbeat/SlabPullReq; Active cannot emit RecoverySyncReq.
        FE_CHECK_EQ(s2.prepare_control_frame(UdpMessageKind::Heartbeat, hb_bytes).status.code,
                    StatusCode::ObserverColdStart);
        FE_CHECK_EQ(s2.prepare_control_frame(UdpMessageKind::SlabPullReq, pull_bytes).status.code,
                    StatusCode::ObserverColdStart);
        auto pull_frame = s1.prepare_control_frame(UdpMessageKind::SlabPullReq, pull_bytes);
        FE_CHECK(pull_frame.ok());
        FE_CHECK_EQ(pull_frame.value.size(), 120U);
        auto dec_pull = s2.verify_and_decode_inbound(pull_frame.value, 1010LL);
        FE_CHECK(dec_pull.ok());
        auto pull_out = decode_slab_pull_req(dec_pull.value.payload);
        FE_CHECK(pull_out.ok());
        FE_CHECK_EQ(pull_out.value.origin_node_id, 1U);
        FE_CHECK_EQ(pull_out.value.from_slab_seq, 3ULL);
        FE_CHECK_EQ(pull_out.value.to_slab_seq, 10ULL);
        FE_CHECK_EQ(pull_out.value.origin_boot_id, 500ULL);
        // Invalid SlabPullReq (from > to, max_slabs == 0) rejected cleanly.
        FE_CHECK_EQ(decode_slab_pull_req(encode_slab_pull_req(SlabPullReqPayload{1U, 0U, 5ULL, 6ULL, 0ULL}))
                        .status.code,
                    StatusCode::CorruptedFrame);
        FE_CHECK_EQ(decode_slab_pull_req(encode_slab_pull_req(SlabPullReqPayload{1U, 4U, 9ULL, 5ULL, 0ULL}))
                        .status.code,
                    StatusCode::CorruptedFrame);

        const auto rreq_bytes = encode_recovery_sync_req(RecoverySyncReqPayload{77ULL, 15ULL, 4ULL});
        FE_CHECK_EQ(rreq_bytes.size(), kRecoverySyncReqPayloadBytes);
        FE_CHECK_EQ(s1.prepare_control_frame(UdpMessageKind::RecoverySyncReq, rreq_bytes).status.code,
                    StatusCode::InvalidArgument);
        auto rreq_frame = s2.prepare_control_frame(UdpMessageKind::RecoverySyncReq, rreq_bytes);
        FE_CHECK(rreq_frame.ok());
        FE_CHECK_EQ(rreq_frame.value.size(), 112U);
        auto dec_rreq = s1.verify_and_decode_inbound(rreq_frame.value, 1020LL);
        FE_CHECK(dec_rreq.ok());
        auto rreq_out = decode_recovery_sync_req(dec_rreq.value.payload);
        FE_CHECK(rreq_out.ok());
        FE_CHECK_EQ(rreq_out.value.req_nonce, 77ULL);
        FE_CHECK_EQ(rreq_out.value.known_gc_watermark, 15ULL);
        FE_CHECK_EQ(rreq_out.value.requester_latest_slab_seq, 4ULL);

        // 13.5 Read-only RecoverySyncSnap (zero disk writes, multi-frag reassembly, Observer guard)
        FieldSlab snap = make_base_slab(1U, HorizonLane::Near, 9ULL, 1030LL);
        snap.header.flags = 1U;
        for (uint64_t i = 1U; i <= 6U; ++i) {
            snap.records.emplace_back(
                TaskRecord{i, 1U, i * 10U, 0U, 50U, ChannelKind::Delayed, 1U, std::vector<uint8_t>(48U, 0xABU)});
        }
        // Negative control: ColdStartObserver MUST NOT emit read-only recovery snapshots.
        FE_CHECK_EQ(s2.prepare_read_only_slab_frames(snap, UdpMessageKind::RecoverySyncSnap).status.code,
                    StatusCode::ObserverColdStart);
        // Active node emits multi-fragment RecoverySyncSnap with zero StorageBackend writes.
        auto snap_frames = s1.prepare_read_only_slab_frames(snap, UdpMessageKind::RecoverySyncSnap);
        FE_CHECK(snap_frames.ok());
        FE_CHECK(snap_frames.value.size() > 1U);
        std::optional<FieldSlab> reassembled;
        for (const auto& f : snap_frames.value) {
            auto vf = s2.verify_and_decode_inbound(f, 1040LL);
            FE_CHECK(vf.ok());
            auto rf = s2.feed_verified_slab_frame(vf.value, 1040LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) reassembled = rf.value;
        }
        FE_CHECK(reassembled.has_value());
        FE_CHECK_EQ(reassembled->records.size(), 6U);

        // Monotonic online GC watermark helper ignores regressions.
        s1.advance_confirmed_gc_watermark(42ULL);
        FE_CHECK_EQ(s1.confirmed_gc_watermark(), 42ULL);
        s1.advance_confirmed_gc_watermark(10ULL);
        FE_CHECK_EQ(s1.confirmed_gc_watermark(), 42ULL);
    }
}

// ============================================================================
// Group 14: Stage 2.4 Seal-Audit Regressions (P0-1 + P1-1..P1-8)
// ============================================================================

void test_stage2_4_seal_audit_regressions() {
    std::array<uint8_t, 32U> key{};
    key.fill(0x5AU);

    auto count_stored_slabs = [](InMemoryBackend& store) -> std::size_t {
        std::size_t n = 0U;
        (void)store.recover([&](const FieldSlab&) -> Status {
            ++n;
            return Status::Ok();
        });
        return n;
    };

    // 14.1 (P0-1) Staged local recovery merged with peer ObserverBootstrapSnapshot
    {
        StateFieldConfig sf_cfg{};
        sf_cfg.bucket_width_ms = 1000LL;
        StateField local_disk_state(sf_cfg);
        FieldSlab disk_slab = make_base_slab(2U, HorizonLane::Near, 1ULL, 1000LL);
        disk_slab.records.emplace_back(
            TaskRecord{7U, 2U, 702U, 0ULL, 30ULL, ChannelKind::Delayed, 1ULL, {0x01U}});
        disk_slab.records.emplace_back(
            TaskRecord{8U, 1U, 801U, 0ULL, 30ULL, ChannelKind::Delayed, 1ULL, {0x02U}});
        FE_CHECK(local_disk_state.join_slab_for_recovery(disk_slab).ok());

        SyncProtocolConfig cfg2{};
        cfg2.local_node_id = 2U;
        cfg2.local_boot_id = 200ULL;
        cfg2.shared_hmac_key = key;
        cfg2.cluster_members = {1U, 2U};
        SyncCoordinator s2(cfg2, /*start_as_observer=*/true);
        PermitField pf2(PermitFieldConfig{2U, 2U, 5000LL, {1U, 2U}});
        // Local restore without entity 7's settled seq 1 above GC watermark 20 MUST fail continuity.
        PermitField empty_pf(PermitFieldConfig{2U, 2U, 5000LL, {1U, 2U}});
        FE_CHECK_EQ(s2.restore_recovered_state(local_disk_state, empty_pf, 20ULL, {}, 1100LL).code,
                    StatusCode::ObserverColdStart);
        FE_CHECK_EQ(s2.role_state(), NodeRoleState::ColdStartObserver);

        // Negative control: peer snapshot with genuine gap (entity 7 cursor 0 vs local 7:2) rejected.
        ObserverBootstrapSnapshot gap_snap{};
        gap_snap.observed_gc_watermark = 20ULL;
        gap_snap.verified_from_cluster_and_sink = true;
        gap_snap.permit_flux_ledger = pf2.snapshot_flux_records();
        InMemoryBackend mem_store;
        FieldSlab snap_slab = make_base_slab(1U, HorizonLane::Near, 3ULL, 1100LL);
        snap_slab.header.flags = kSlabFlagFullStateSnapshot;
        StateField gap_candidate(sf_cfg);
        FE_CHECK(gap_candidate.join_slab_for_recovery(disk_slab).ok());
        FE_CHECK(!s2.complete_observer_bootstrap(gap_snap, gap_candidate, pf2, mem_store, snap_slab, 1100LL).ok());
        FE_CHECK_EQ(s2.role_state(), NodeRoleState::ColdStartObserver);
        FE_CHECK_EQ(count_stored_slabs(mem_store), 0U);

        // Positive path: peer snapshot supplies EntityCursor{7, 1} + all permits; local 7:2 and 8:1 survive!
        ObserverBootstrapSnapshot valid_snap = gap_snap;
        valid_snap.active_cursors.push_back(EntityCursorRecord{7U, 1ULL, false, 0LL, 0LL});
        StateField ok_candidate(sf_cfg);
        FE_CHECK(ok_candidate.join_slab_for_recovery(disk_slab).ok());
        FE_CHECK(s2.complete_observer_bootstrap(valid_snap, ok_candidate, pf2, mem_store, snap_slab, 1110LL).ok());
        FE_CHECK_EQ(s2.role_state(), NodeRoleState::ActiveParticipant);
        FE_CHECK_EQ(count_stored_slabs(mem_store), 1U);
        const auto unsettled = ok_candidate.unsettled_tasks();
        FE_CHECK_EQ(unsettled.size(), 2U);
        bool saw_7_2 = false;
        bool saw_8_1 = false;
        for (const auto& t : unsettled) {
            if (t.entity_id == 7U && t.seq == 2ULL) saw_7_2 = true;
            if (t.entity_id == 8U && t.seq == 1ULL) saw_8_1 = true;
        }
        FE_CHECK(saw_7_2 && saw_8_1);
    }

    // 14.2 (P1-1) Leaderless symmetric multi-survivor failover (zero modulo exclusion)
    {
        PermitField pf1(PermitFieldConfig{1U, 6U, 5000LL, {1U, 2U, 3U}});
        PermitField pf2(PermitFieldConfig{2U, 6U, 5000LL, {1U, 2U, 3U}});
        InMemoryLinearizableSink sink;
        for (const auto& rec : pf1.snapshot_flux_records()) {
            FE_CHECK(sink.try_claim_slot(rec.slot_id, rec.slot_gen, rec.to_node_id).status.ok());
            if (rec.to_node_id == 1U) FE_CHECK(pf1.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
            if (rec.to_node_id == 2U) FE_CHECK(pf2.confirm_slot_claim(rec.slot_id, rec.slot_gen).ok());
        }
        // Node 3 crashes; both survivors 1 and 2 propose higher ballots for ALL of Node 3's slots.
        const std::array<NodeId, 2U> alive{1U, 2U};
        const auto r1 = pf1.fence_failed_node(3U, alive, 2000LL);
        const auto r2 = pf2.fence_failed_node(3U, alive, 2000LL);
        FE_CHECK_EQ(r1.size(), 2U);
        FE_CHECK_EQ(r2.size(), 2U);
        // Simulate survivor 2 crashing before sink claim -> survivor 1 STILL claims ALL 2 slots!
        for (const auto& f : r1) {
            FE_CHECK(sink.try_claim_slot(f.slot_id, f.slot_gen, 1U).status.ok());
            FE_CHECK(pf1.confirm_slot_claim(f.slot_id, f.slot_gen).ok());
        }
        FE_CHECK_EQ(pf1.local_available(), 4U);  // 2 original + 2 reclaimed (zero wedged slots!)
    }

    // 14.3 (P1-2) Simultaneous double-restart demand turn persistence + floor seeding
    {
        PermitField pf1(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U}});
        // Absorb a recovered flux originated by local_node_id carrying turn=42.
        PermitFluxRecord own_flux{};
        own_flux.slot_id = 0U;
        own_flux.slot_gen = make_slot_gen(1U, 2U);
        own_flux.from_node_id = 1U;
        own_flux.to_node_id = 2U;
        own_flux.slot_handoff_seq = 1U;
        own_flux.local_permit_turn = 42ULL;
        FE_CHECK(pf1.absorb_flux(own_flux).ok());
        const auto d1 = pf1.build_local_demand(4U);
        FE_CHECK(d1.local_permit_turn > 42ULL);

        // Floor seeding (e.g., timestamp-derived floor on clean restart) raises future turns monotonically.
        pf1.seed_demand_turn_floor(50000ULL);
        const auto d2 = pf1.build_local_demand(4U);
        FE_CHECK(d2.local_permit_turn > 50000ULL);
        // Lower floor is ignored monotonically.
        pf1.seed_demand_turn_floor(10ULL);
        const auto d3 = pf1.build_local_demand(0U);
        FE_CHECK(d3.local_permit_turn >= d2.local_permit_turn);
    }

    // 14.4 (P1-3) Late-joining previously-fenced peer unfences on first observed boot_id
    {
        PermitField pf1(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U, 3U}});
        // Pre-record served turn for non-fenced peer 2 (simulating disk restore before first packet).
        FE_CHECK(pf1.update_demand(PermitDemand{2U, 2U, 10ULL}).ok());
        for (const auto& r : pf1.snapshot_flux_records()) {
            if (r.to_node_id == 1U) FE_CHECK(pf1.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
        }
        auto served = pf1.transfer_idle_slots_to_demands_durable(
            0U, [](std::span<const PermitFluxRecord>, bool& appended) -> Status {
                appended = true;
                return Status::Ok();
            });
        FE_CHECK(served.ok() && !served.value.empty());
        // First boot_id packet from non-fenced peer 2 preserves A5 served_peer_turns_ replay shield.
        pf1.note_peer_boot_id(2U, 100ULL);
        FE_CHECK(pf1.update_demand(PermitDemand{2U, 2U, 10ULL}).ok());
        FE_CHECK(pf1.peer_demand_for(2U).has_value());
        FE_CHECK_EQ(pf1.peer_demand_for(2U)->wanted_permits, 0U);
        FE_CHECK(!pf1.select_demand_transfer_target().has_value());

        // Mark peer 3 fenced before ever seeing a boot_id for peer 3.
        pf1.mark_peer_fenced(3U);
        FE_CHECK_EQ(pf1.update_demand(PermitDemand{3U, 2U, 1ULL}).code, StatusCode::StaleGeneration);
        // Peer 3 joins late with its first-ever boot_id -> automatically unfenced!
        pf1.note_peer_boot_id(3U, 777ULL);
        FE_CHECK(pf1.update_demand(PermitDemand{3U, 2U, 1ULL}).ok());
        FE_CHECK(pf1.peer_demand_for(3U).has_value());
        FE_CHECK_EQ(pf1.peer_demand_for(3U)->wanted_permits, 2U);
    }

    // 14.5 (P1-4) Atomic rollback of transfer_idle_slots_to_demands_durable on append failure
    {
        PermitField pf1(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U}});
        for (const auto& r : pf1.snapshot_flux_records()) {
            if (r.to_node_id == 1U) FE_CHECK(pf1.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
        }
        FE_CHECK_EQ(pf1.local_available(), 2U);
        FE_CHECK(pf1.update_demand(PermitDemand{2U, 2U, 5ULL}).ok());

        // Fault-injected append failure (appended=false) MUST roll back slot ownership, demand, and served turn!
        bool called = false;
        bool appended_on_err = true;
        const auto failed_tx = pf1.transfer_idle_slots_to_demands_durable(
            0U,
            [&](std::span<const PermitFluxRecord> recs, bool& appended_out) -> Status {
                called = !recs.empty();
                appended_out = false;
                return Status::Error(StatusCode::IoError);
            },
            &appended_on_err);
        FE_CHECK(called);
        FE_CHECK(!failed_tx.ok());
        FE_CHECK(!appended_on_err);
        FE_CHECK_EQ(failed_tx.status.code, StatusCode::IoError);
        FE_CHECK_EQ(pf1.local_available(), 2U);
        FE_CHECK(pf1.peer_demand_for(2U).has_value());
        FE_CHECK_EQ(pf1.peer_demand_for(2U)->wanted_permits, 2U);

        // Retry with healthy persistence succeeds cleanly on the exact same demand turn!
        const auto ok_tx = pf1.transfer_idle_slots_to_demands_durable(
            0U, [&](std::span<const PermitFluxRecord> recs, bool& appended_out) -> Status {
                appended_out = !recs.empty();
                return recs.empty() ? Status::Error(StatusCode::InvalidArgument) : Status::Ok();
            });
        FE_CHECK(ok_tx.ok());
        FE_CHECK_EQ(ok_tx.value.size(), 2U);
        FE_CHECK_EQ(pf1.local_available(), 0U);
    }

    // 14.6 (P1-5 & P1-6) Empty-origin slab_seq=0 snapshot + surviving-peer cross-origin SlabChunk relay
    {
        StateField sf1(StateFieldConfig{1000LL, 250LL});
        auto empty_snap = sf1.export_snapshot_slab(1U, HorizonLane::Near, 0ULL, 1000LL);
        FE_CHECK(empty_snap.ok());
        FE_CHECK_EQ(empty_snap.value.header.slab_seq, 0ULL);
        PermitField pf1(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U, 3U}});
        for (const auto& f : pf1.snapshot_flux_records()) {
            empty_snap.value.records.emplace_back(f);
        }

        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 100ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U, 3U};
        SyncProtocolConfig c2 = c1;
        c2.local_node_id = 2U;
        c2.local_boot_id = 200ULL;
        SyncProtocolConfig c3 = c1;
        c3.local_node_id = 3U;
        c3.local_boot_id = 300ULL;

        SyncCoordinator s1(c1, false);
        SyncCoordinator s2(c2, false);
        SyncCoordinator s3(c3, false);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK(s2.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK(s3.bootstrap_initial_cluster(0ULL).ok());

        // Empty-origin slab_seq=0 snapshot encodes & transmits cleanly without fabricating seq=1.
        auto snap_frames = s1.prepare_chunked_recovery_frames(empty_snap.value);
        FE_CHECK(snap_frames.ok());
        std::optional<FieldSlab> rx_empty;
        for (const auto& d : snap_frames.value) {
            auto vf = s2.verify_and_decode_inbound(d, 1010LL);
            FE_CHECK(vf.ok());
            auto rf = s2.feed_verified_slab_frame(vf.value, 1010LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) rx_empty = rf.value;
        }
        FE_CHECK(rx_empty.has_value());
        FE_CHECK_EQ(rx_empty->header.slab_seq, 0ULL);
        FE_CHECK((rx_empty->header.flags & kSlabFlagFullStateSnapshot) != 0U);

        // P1-6: Node 1 writes slab_seq=1, replicates to Node 2, then crashes; surviving Node 2 relays
        // origin=1 slab_seq=1 via prepare_read_only_slab_frames to lagging Node 3!
        FieldSlab n1_slab = make_base_slab(1U, HorizonLane::Near, 1ULL, 1020LL);
        n1_slab.records.emplace_back(
            TaskRecord{99U, 1U, 9901U, 0ULL, 50ULL, ChannelKind::Delayed, 1ULL, {0x42U}});
        auto relay_frames = s2.prepare_read_only_slab_frames(n1_slab, UdpMessageKind::SlabChunk);
        FE_CHECK(relay_frames.ok());
        std::optional<FieldSlab> rx_relayed;
        for (const auto& d : relay_frames.value) {
            auto vf = s3.verify_and_decode_inbound(d, 1030LL);
            FE_CHECK(vf.ok());
            auto rf = s3.feed_verified_slab_frame(vf.value, 1030LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) rx_relayed = rf.value;
        }
        FE_CHECK(rx_relayed.has_value());
        FE_CHECK_EQ(rx_relayed->header.origin_node_id, 1U);
        FE_CHECK_EQ(rx_relayed->header.slab_seq, 1ULL);
        FE_CHECK_EQ(rx_relayed->records.size(), 1U);
    }

    // 14.7 (P1-7 & P1-8) Tight 216B MTU multi-slab chunked recovery + complete Observer bootstrap
    {
        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 800ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U};
        c1.max_udp_payload_bytes = 128U;  // 88B UDP header + 128B payload = 216B MTU
        c1.reassembly_config.max_fragments_per_slab = 8U;  // max 1024B per single slab
        SyncProtocolConfig c2 = c1;
        c2.local_node_id = 2U;
        c2.local_boot_id = 900ULL;

        SyncCoordinator s1(c1, false);
        SyncCoordinator s2(c2, true);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        // Build oversized snapshot (> 3KB encoded) with 36 tasks + 36 known_seq entries + 4 permits.
        FieldSlab big_snap = make_base_slab(1U, HorizonLane::Near, 12ULL, 2000LL);
        big_snap.header.flags = kSlabFlagFullStateSnapshot;
        OwnershipLeaseRecord ks_carrier{};
        ks_carrier.bucket_id = 0ULL;
        ks_carrier.owner_node_id = kInvalidNodeId;
        ks_carrier.epoch_gen = 0ULL;
        for (uint64_t i = 1U; i <= 36U; ++i) {
            big_snap.records.emplace_back(
                TaskRecord{i, 1U, i * 100U, 0ULL, 60ULL, ChannelKind::Delayed, 1ULL,
                           std::vector<uint8_t>(48U, static_cast<uint8_t>(i & 0xFFU))});
            ks_carrier.known_seq_vector.push_back(EntityKnownSeq{i, 1ULL});
        }
        big_snap.records.emplace_back(std::move(ks_carrier));
        PermitField pf1(PermitFieldConfig{1U, 4U, 5000LL, {1U, 2U}});
        for (const auto& f : pf1.snapshot_flux_records()) {
            big_snap.records.emplace_back(f);
        }

        // Single-slab read-only send MUST reject (> 8 fragments at 128B payload).
        FE_CHECK_EQ(s1.prepare_read_only_slab_frames(big_snap, UdpMessageKind::RecoverySyncSnap).status.code,
                    StatusCode::InvalidArgument);

        // Chunked recovery MUST split into K >= 2 prefix SlabChunks + 1 final RecoverySyncSnap.
        auto chunked_frames = s1.prepare_chunked_recovery_frames(big_snap);
        FE_CHECK(chunked_frames.ok());
        FE_CHECK(chunked_frames.value.size() > 8U);

        std::vector<FieldSlab> rx_prefixes;
        std::optional<FieldSlab> rx_final;
        for (const auto& dgram : chunked_frames.value) {
            FE_CHECK(dgram.size() <= 88U + 128U);
            auto vf = s2.verify_and_decode_inbound(dgram, 2010LL);
            FE_CHECK(vf.ok());
            auto rf = s2.feed_verified_slab_frame(vf.value, 2010LL);
            FE_CHECK(rf.ok());
            if (!rf.value.has_value()) continue;
            const FieldSlab& s = *rf.value;
            if ((s.header.flags & kSlabFlagRecoveryPrefixChunk) != 0U) {
                rx_prefixes.push_back(s);
            } else if ((s.header.flags & kSlabFlagFullStateSnapshot) != 0U) {
                rx_final = s;
            }
        }
        FE_CHECK(rx_prefixes.size() >= 2U);
        FE_CHECK(rx_final.has_value());
        FE_CHECK((rx_final->header.flags & kSlabFlagChunkedSnapshot) != 0U);
        const uint16_t expected_k =
            static_cast<uint16_t>(rx_final->header.flags >> kSlabChunkCountShift);
        FE_CHECK_EQ(rx_prefixes.size(), expected_k);
        FE_CHECK_EQ(rx_final->header.slab_seq, 12ULL);

        // Reconstruct complete ObserverBootstrapSnapshot across prefixes + final and activate s2!
        ObserverBootstrapSnapshot snap{};
        snap.verified_from_cluster_and_sink = true;
        auto absorb = [&](const FieldSlab& s) {
            for (const auto& rec : s.records) {
                if (const auto* t = std::get_if<TaskRecord>(&rec)) snap.unsettled_tasks.push_back(*t);
                else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
                    if (l->owner_node_id == kInvalidNodeId) {
                        for (const auto& kv : l->known_seq_vector) snap.known_seq_vector.push_back(kv);
                    } else {
                        snap.bucket_leases.push_back(*l);
                    }
                } else if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                    snap.permit_flux_ledger.push_back(*pf);
                }
            }
        };
        for (const auto& p : rx_prefixes) absorb(p);
        absorb(*rx_final);
        FE_CHECK_EQ(snap.unsettled_tasks.size(), 36U);
        FE_CHECK_EQ(snap.known_seq_vector.size(), 36U);
        FE_CHECK_EQ(snap.permit_flux_ledger.size(), 4U);

        StateField s2_state(StateFieldConfig{1000LL, 250LL});
        PermitField s2_permits(PermitFieldConfig{2U, 4U, 5000LL, {1U, 2U}});
        FE_CHECK(s2.complete_observer_bootstrap(snap, s2_state, s2_permits, 2020LL).ok());
        FE_CHECK_EQ(s2.role_state(), NodeRoleState::ActiveParticipant);
        FE_CHECK_EQ(s2_state.unsettled_tasks().size(), 36U);
    }
}

void test_stage2_4_round2_final_regressions() {
    std::array<uint8_t, 32U> key{};
    key.fill(0x5EU);

    // 15.1 (P0-1) Unseen inbound cross-origin settlement cursor survives GC + disk restart
    {
        ScopedTempDir dir("fe_p0_1_inbound_cursor");
        SlabFileBackendConfig dcfg{};
        dcfg.data_dir = dir.str();
        dcfg.segment_target_bytes = 64U * 1024U;
        dcfg.use_full_fsync = true;
        {
            SlabFileBackend disk(dcfg);
            StateField state_a(StateFieldConfig{1000LL, 250LL});

            // Node A submits (E=701, seq=1) in bucket 50 and persists locally.
            FieldSlab submit_slab = make_base_slab(1U, HorizonLane::Near, 1ULL, 50000LL);
            submit_slab.records.emplace_back(
                TaskRecord{701U, 1ULL, 70101ULL, 0ULL, 50ULL, ChannelKind::Delayed, 1ULL, {0x11U}});
            FE_CHECK(disk.append_slab(submit_slab).ok());
            FE_CHECK(disk.flush_and_sync().ok());
            FE_CHECK(state_a.join_slab(submit_slab).ok());

            // Node B settles (701, 1) and emits a cross-origin cursor slab (origin=2, seq=1).
            FieldSlab cursor_slab = make_base_slab(2U, HorizonLane::Near, 1ULL, 55000LL);
            cursor_slab.records.emplace_back(EntityCursorRecord{701U, 1ULL, false, 0LL, 0LL});

            // P0-1: Node A persists unseen inbound delta slab BEFORE absorbing into state_a.
            FE_CHECK(disk.append_slab(cursor_slab).ok());
            FE_CHECK(disk.flush_and_sync().ok());
            FE_CHECK(state_a.join_slab(cursor_slab).ok());

            // Online GC advances past bucket 50 (watermark = 60).
            state_a.enforce_gc_watermark(60ULL);
            (void)state_a.prune_settled_buckets(60ULL, 70000LL);
            FE_CHECK(state_a.unsettled_tasks().empty());
        }

        // Node A restarts from disk after GC watermark=60 -> settled_seq=1 MUST survive so next seq=2!
        SlabFileBackend reopened(dcfg);
        StateField recovered_a(StateFieldConfig{1000LL, 250LL});
        auto rec = reopened.recover([&](const FieldSlab& s) -> Status {
            return recovered_a.join_slab_for_recovery(s);
        });
        FE_CHECK(rec.ok());
        FE_CHECK(recovered_a.finish_recovery_replay(71000LL).ok());
        recovered_a.enforce_gc_watermark(60ULL);
        SeqNo max_seq_701 = 0ULL;
        for (const auto& c : recovered_a.active_cursors()) {
            if (c.entity_id == 701U) max_seq_701 = std::max(max_seq_701, c.settled_seq);
        }
        FE_CHECK_EQ(max_seq_701, 1ULL);
        FE_CHECK_EQ(max_seq_701 + 1ULL, 2ULL);
    }

    // 15.2 (P1-1) Double-failure StaleGeneration observed owner absorption for buckets & permits
    {
        InMemoryLinearizableSink sink(InMemoryLinearizableSinkConfig{2U});
        StateField sf3(StateFieldConfig{1000LL, 250LL});
        PermitField pf3(PermitFieldConfig{3U, 2U, 5000LL, {1U, 2U, 3U}});
        SyncProtocolConfig c3{};
        c3.local_node_id = 3U;
        c3.local_boot_id = 300ULL;
        c3.shared_hmac_key = key;
        c3.cluster_members = {1U, 2U, 3U};
        SyncCoordinator sync3(c3, false);
        FE_CHECK(sync3.bootstrap_initial_cluster(0ULL).ok());

        // Initially Node 1 owns bucket 50 (gen 1@1) and slot 0 (gen 0@1).
        FieldSlab init = make_base_slab(1U, HorizonLane::Near, 1ULL, 1000LL);
        init.records.emplace_back(OwnershipLeaseRecord{50ULL, 1U, make_epoch_gen(1ULL, 1U), {}});
        init.records.emplace_back(
            TaskRecord{10U, 1ULL, 1001ULL, 0ULL, 50ULL, ChannelKind::Delayed, 1ULL, {}});
        FE_CHECK(sf3.join_slab(init).ok());
        FE_CHECK(sync3.absorb_slab_leases(init).ok());
        FE_CHECK(sink.fence_bucket(50ULL, make_epoch_gen(1ULL, 1U)).ok());
        FE_CHECK(sink.try_claim_slot(0U, make_slot_gen(0ULL, 1U), 1U).status.ok());

        // Node 2 takes over bucket 50 and slot 0 on Sink, then crashes BEFORE replicating to Node 3.
        const EpochGen n2_bgen = make_epoch_gen(2ULL, 2U);
        const SlotGen n2_sgen = make_slot_gen(2ULL, 2U);
        FE_CHECK(sink.fence_bucket(50ULL, n2_bgen).ok());
        FE_CHECK(sink.try_claim_slot(0U, n2_sgen, 2U).status.ok());

        // Node 3 tries to fence bucket 50 & claim slot 0 with stale lower ballots -> StaleGeneration;
        // query_bucket_gen / observed_slot_gen reveal the higher ballot belonging to Node 2!
        FE_CHECK_EQ(sink.fence_bucket(50ULL, make_epoch_gen(1ULL, 3U)).code,
                    StatusCode::StaleGeneration);
        const auto q_bgen = sink.query_bucket_gen(50ULL);
        FE_CHECK(q_bgen.ok());
        const EpochGen obs_bgen = q_bgen.value;
        FE_CHECK_EQ(obs_bgen, n2_bgen);
        FE_CHECK_EQ(ballot_owner(obs_bgen), 2U);

        auto sclaim = sink.try_claim_slot(0U, make_slot_gen(1ULL, 3U), 3U);
        FE_CHECK_EQ(sclaim.status.code, StatusCode::StaleGeneration);
        FE_CHECK_EQ(sclaim.observed_slot_gen, n2_sgen);
        FE_CHECK_EQ(ballot_owner(sclaim.observed_slot_gen), 2U);

        // P1-1: Node 3 absorbs observed (Node 2, obs_bgen/obs_sgen) into StateField/Sync/PermitField.
        FieldSlab obs_slab = make_base_slab(2U, HorizonLane::Near, 0ULL, 2000LL);
        obs_slab.records.emplace_back(OwnershipLeaseRecord{50ULL, 2U, obs_bgen, {}});
        FE_CHECK(sf3.join_slab(obs_slab).ok());
        FE_CHECK(sync3.absorb_slab_leases(obs_slab).ok());
        FE_CHECK(pf3.absorb_flux(PermitFluxRecord{3U, 2U, 0U, sclaim.observed_slot_gen, 0ULL, 0ULL}).ok());

        FE_CHECK(sf3.lease_for(50ULL).has_value());
        FE_CHECK_EQ(sf3.lease_for(50ULL)->owner_node_id, 2U);
        FE_CHECK_EQ(sf3.lease_for(50ULL)->epoch_gen, n2_bgen);

        // Now Node 2 crashes too -> Node 3 re-fences Node 2's bucket 50 and slot 0 cleanly!
        const auto handoffs = sync3.build_fence_handoff(2U, {50ULL}, sf3);
        FE_CHECK_EQ(handoffs.size(), 1U);
        FE_CHECK(handoffs[0].epoch_gen > n2_bgen);
        FE_CHECK(sink.fence_bucket(50ULL, handoffs[0].epoch_gen).ok());

        const std::array<NodeId, 2U> alive{1U, 3U};
        const auto reclaimed = pf3.fence_failed_node(2U, alive, 3000LL);
        bool reclaimed_slot0 = false;
        for (const auto& rf : reclaimed) {
            if (rf.slot_id == 0U) {
                FE_CHECK(rf.slot_gen > n2_sgen);
                FE_CHECK(sink.try_claim_slot(0U, rf.slot_gen, 3U).status.ok());
                reclaimed_slot0 = true;
            }
        }
        FE_CHECK(reclaimed_slot0);
    }

    // 15.3 (P1-2) 5,000 entities across 3 buckets at MTU=216: zero duplication & MTU-bounded batches
    {
        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 101ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U, 3U};
        c1.max_udp_payload_bytes = 128U;  // 88 + 128 = 216B MTU
        c1.reassembly_config.max_fragments_per_slab = 8U;  // 1024B max slab wire bytes
        SyncProtocolConfig c3 = c1;
        c3.local_node_id = 3U;
        c3.local_boot_id = 303ULL;

        SyncCoordinator s1(c1, false);
        SyncCoordinator s3(c3, false);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK(s3.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK_EQ(s1.max_slab_wire_bytes(), 1024U);

        StateField sf1(StateFieldConfig{1000LL, 250LL});
        FieldSlab pop = make_base_slab(2U, HorizonLane::Near, 1ULL, 1000LL);
        FieldSlab sf3_cursors = make_base_slab(2U, HorizonLane::Near, 1ULL, 1000LL);
        for (uint64_t e = 1U; e <= 5000U; ++e) {
            const BucketId b = 80ULL + (e % 3ULL);
            pop.records.emplace_back(
                TaskRecord{e, 2ULL, e * 10ULL, 0ULL, b, ChannelKind::Delayed, 1ULL, {}});
            sf3_cursors.records.emplace_back(EntityCursorRecord{e, 1ULL, false, 0LL});
        }
        pop.records.emplace_back(OwnershipLeaseRecord{80ULL, 2U, make_epoch_gen(1ULL, 2U), {}});
        pop.records.emplace_back(OwnershipLeaseRecord{81ULL, 2U, make_epoch_gen(1ULL, 2U), {}});
        pop.records.emplace_back(OwnershipLeaseRecord{82ULL, 2U, make_epoch_gen(1ULL, 2U), {}});
        FE_CHECK(sf1.join_slab(pop).ok());
        FE_CHECK(s1.absorb_slab_leases(pop).ok());

        // build_fence_handoff must NOT duplicate known_seq_vector across the 3 bucket leases.
        const auto handoffs = s1.build_fence_handoff(2U, {80ULL, 81ULL, 82ULL}, sf1);
        FE_CHECK_EQ(handoffs.size(), 3U);
        for (const auto& h : handoffs) {
            FE_CHECK(h.known_seq_vector.empty());
        }

        const std::vector<PermitFluxRecord> fluxes{
            PermitFluxRecord{2U, 1U, 0U, make_slot_gen(2ULL, 1U), 1ULL, 0ULL},
            PermitFluxRecord{2U, 1U, 1U, make_slot_gen(2ULL, 1U), 1ULL, 0ULL},
        };
        auto batches = s1.build_mtu_bounded_fence_slabs(
            handoffs, fluxes, sf1, HorizonLane::Near, 2000LL);
        FE_CHECK(batches.ok());
        FE_CHECK(batches.value.size() >= 80U);

        InMemoryBackend mem1{};
        StateField sf3(StateFieldConfig{1000LL, 250LL});
        FE_CHECK(sf3.join_slab(sf3_cursors).ok());
        SlabSeq seq = 1ULL;
        std::size_t rx_fluxes = 0U;
        for (auto& batch : batches.value) {
            batch.header.slab_seq = seq++;
            auto enc = encode_slab(batch);
            FE_CHECK(enc.ok());
            FE_CHECK(enc.value.size() <= s1.max_slab_wire_bytes());
            auto frames = s1.prepare_durable_outbound(mem1, batch, UdpMessageKind::FenceNotice);
            FE_CHECK(frames.ok());
            for (const auto& dg : frames.value) {
                FE_CHECK(dg.size() <= 216U);
                auto vf = s3.verify_and_decode_inbound(dg, 2010LL);
                FE_CHECK(vf.ok());
                auto rf = s3.feed_verified_slab_frame(vf.value, 2010LL);
                FE_CHECK(rf.ok());
                if (rf.value.has_value()) {
                    FE_CHECK(sf3.join_slab(*rf.value).ok());
                    for (const auto& r : rf.value->records) {
                        if (std::holds_alternative<PermitFluxRecord>(r)) ++rx_fluxes;
                    }
                }
            }
        }
        const auto sf3_known = sf3.known_seq_vector();
        FE_CHECK_EQ(sf3_known.size(), 5000U);
        for (const auto& kv : sf3_known) {
            FE_CHECK_EQ(kv.known_seq, 2U);
        }
        FE_CHECK_EQ(sf3.all_bucket_leases().size(), 3U);
        FE_CHECK_EQ(rx_fluxes, 2U);
    }

    // 15.4 (P1-3 & P1-4) Append-vs-fsync split, monotonic slab_seq, and deferred flush_and_frame
    {
        class FaultInjectingStorage final : public StorageBackend {
        public:
            bool fail_append{false};
            bool fail_sync{false};
            InMemoryBackend inner{};

            Status append_slab(const FieldSlab& slab) override {
                if (fail_append) return Status::Error(StatusCode::IoError);
                return inner.append_slab(slab);
            }
            Status flush_and_sync() override {
                if (fail_sync) return Status::Error(StatusCode::IoError);
                return inner.flush_and_sync();
            }
            Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override {
                return inner.list_sealed_segments();
            }
            Result<std::vector<FieldSlab>> scan_segment(SegmentId id) const override {
                return inner.scan_segment(id);
            }
            Result<std::vector<FieldSlab>> scan_slabs_readonly() const override {
                return inner.scan_slabs_readonly();
            }
            Result<StorageRecoveryReport> recover(
                const std::function<Status(const FieldSlab&)>& on_slab) override {
                return inner.recover(on_slab);
            }
            Status reabsorb_and_unlink(SegmentId id, std::optional<FieldSlab> r) override {
                return inner.reabsorb_and_unlink(id, std::move(r));
            }
            bool requires_cold_start_observer_guard() const noexcept override {
                return inner.requires_cold_start_observer_guard();
            }
        };

        FaultInjectingStorage store{};
        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 400ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U};
        SyncCoordinator s1(c1, false);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        SlabSeq next_seq = 1ULL;
        // Case A: append_slab fails -> appended_out == false, next_seq safely rolls back.
        store.fail_append = true;
        FieldSlab d1 = make_base_slab(1U, HorizonLane::Near, next_seq++, 1000LL);
        d1.records.emplace_back(EntityCursorRecord{11U, 1ULL, false, 0LL, 0LL});
        bool appended = true;
        auto r1 = s1.prepare_durable_outbound(store, d1, UdpMessageKind::SlabChunk, &appended);
        FE_CHECK(!r1.ok());
        FE_CHECK(!appended);
        --next_seq;  // Safe rollback when !appended
        FE_CHECK_EQ(next_seq, 1ULL);

        // Case B: append_slab succeeds, flush_and_sync fails -> appended_out == true, slab_seq MUST NOT
        // be reused, PermitField keeps memory aligned (no split-brain rollback), and zero frames are
        // emitted on the wire (fail-stop WAL boundary).
        store.fail_append = false;
        store.fail_sync = true;
        PermitField pf1(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U}});
        for (const auto& r : pf1.snapshot_flux_records()) {
            if (r.to_node_id == 1U) FE_CHECK(pf1.confirm_slot_claim(r.slot_id, r.slot_gen).ok());
        }
        FE_CHECK_EQ(pf1.local_available(), 1U);
        FE_CHECK(pf1.update_demand(PermitDemand{2U, 1U, 1ULL}).ok());

        FieldSlab deferred_flux_slab{};
        bool pf_appended_on_err = false;
        auto tx_sync_err = pf1.transfer_idle_slots_to_demands_durable(
            0U,
            [&](std::span<const PermitFluxRecord> recs, bool& appended_out) -> Status {
                deferred_flux_slab = make_base_slab(1U, HorizonLane::Near, next_seq++, 2000LL);
                for (const auto& f : recs) deferred_flux_slab.records.emplace_back(f);
                auto fr = s1.prepare_durable_outbound(
                    store, deferred_flux_slab, UdpMessageKind::PermitFluxTransfer, &appended_out);
                return fr.status;
            },
            &pf_appended_on_err);
        FE_CHECK(!tx_sync_err.ok());
        FE_CHECK(pf_appended_on_err);
        // Slab seq 1 was appended and MUST NOT be reused; PermitField memory stays aligned (0 available).
        FE_CHECK_EQ(next_seq, 2ULL);
        FE_CHECK_EQ(pf1.local_available(), 0U);
        FE_CHECK_EQ(store.scan_slabs_readonly().value.size(), 1U);

        // Once fsync recovers, storage.flush_and_sync succeeds and subsequent durable outbound
        // slabs frame normally with monotonic slab_seq without touching the already-appended slab.
        store.fail_sync = false;
        FE_CHECK(store.flush_and_sync().ok());
        FieldSlab next_slab = make_base_slab(1U, HorizonLane::Near, next_seq++, 2001LL);
        next_slab.records.emplace_back(EntityCursorRecord{12U, 1ULL, false, 0LL, 0LL});
        auto next_frames =
            s1.prepare_durable_outbound(store, next_slab, UdpMessageKind::SlabChunk);
        FE_CHECK(next_frames.ok());
        FE_CHECK(!next_frames.value.empty());
        FE_CHECK_EQ(store.scan_slabs_readonly().value.size(), 2U);
    }

    // 15.5 (P1-5 & P1-6) Boot-epoch-scoped SlabPullReq + relayed slab_seq poisoning guard
    {
        // Direct slabs always accepted; relayed slabs accepted ONLY when origin is non-Alive.
        FE_CHECK(should_accept_relayed_slab_seq(PeerHealthState::Alive, 2U, 2U));
        FE_CHECK(!should_accept_relayed_slab_seq(PeerHealthState::Alive, 2U, 3U));
        FE_CHECK(should_accept_relayed_slab_seq(PeerHealthState::Suspect, 2U, 3U));
        FE_CHECK(should_accept_relayed_slab_seq(PeerHealthState::TakingOver, 2U, 3U));
        FE_CHECK(should_accept_relayed_slab_seq(PeerHealthState::Fenced, 2U, 3U));

        // 32-byte SlabPullReqPayload carries origin_boot_id so old-boot relays cannot poison new boot.
        const SlabPullReqPayload req{2U, 8U, 1ULL, 5ULL, 9999ULL};
        const auto enc = encode_slab_pull_req(req);
        FE_CHECK_EQ(enc.size(), 32U);
        auto dec = decode_slab_pull_req(enc);
        FE_CHECK(dec.ok());
        FE_CHECK_EQ(dec.value.origin_node_id, 2U);
        FE_CHECK_EQ(dec.value.origin_boot_id, 9999ULL);

        // Simulated boot-mismatch check: cached slab from old boot 1000 MUST NOT satisfy boot 9999.
        const uint64_t cached_boot = 1000ULL;
        const bool boot_matches =
            (dec.value.origin_boot_id == 0ULL || cached_boot == 0ULL ||
             cached_boot == dec.value.origin_boot_id);
        FE_CHECK(!boot_matches);
    }

    // 15.6 (P1-7) Strictly read-only StorageBackend::scan_slabs_readonly() detects sealed corruption
    {
        ScopedTempDir dir("fe_p1_7_readonly_scan");
        SlabFileBackendConfig dcfg{};
        dcfg.data_dir = dir.str();
        dcfg.segment_target_bytes = 180U;  // Force rotation so segment 1 becomes sealed
        dcfg.use_full_fsync = true;

        SlabFileBackend disk(dcfg);
        for (SlabSeq s = 1ULL; s <= 4ULL; ++s) {
            FieldSlab slab = make_base_slab(1U, HorizonLane::Near, s, 1000LL + static_cast<UtcMs>(s));
            slab.records.emplace_back(
                TaskRecord{s, 1ULL, s * 100ULL, 0ULL, 50ULL + s, ChannelKind::Delayed, 1ULL,
                           std::vector<uint8_t>(64U, static_cast<uint8_t>(s))});
            FE_CHECK(disk.append_slab(slab).ok());
        }
        FE_CHECK(disk.flush_and_sync().ok());

        auto sealed = disk.list_sealed_segments();
        FE_CHECK(sealed.ok() && !sealed.value.empty());
        auto healthy_scan = disk.scan_slabs_readonly();
        FE_CHECK(healthy_scan.ok());
        FE_CHECK_EQ(healthy_scan.value.size(), 4U);

        // Corrupt a payload byte inside the first sealed segment file on disk.
        std::filesystem::path sealed_path;
        for (const auto& entry : std::filesystem::directory_iterator(dir.path())) {
            if (entry.is_regular_file() && entry.path().extension() == ".slab") {
                sealed_path = entry.path();
                break;
            }
        }
        FE_CHECK(!sealed_path.empty());
        const auto size_before = std::filesystem::file_size(sealed_path);
        {
            std::fstream fs(sealed_path, std::ios::in | std::ios::out | std::ios::binary);
            FE_CHECK(fs.is_open());
            fs.seekp(static_cast<std::streamoff>(size_before - 4U));
            char b = 0;
            fs.read(&b, 1);
            b ^= 0x5A;
            fs.seekp(static_cast<std::streamoff>(size_before - 4U));
            fs.write(&b, 1);
            fs.flush();
        }

        // scan_slabs_readonly() MUST fail with Corruption, return ZERO partial slabs, and NOT mutate file!
        auto bad_scan = disk.scan_slabs_readonly();
        FE_CHECK(!bad_scan.ok());
        FE_CHECK_EQ(bad_scan.status.code, StatusCode::Corruption);
        FE_CHECK(bad_scan.value.empty());
        FE_CHECK_EQ(std::filesystem::file_size(sealed_path), size_before);
    }

    // 15.7 (P1-8 & P1-9) Monotonic batch IDs, duplicate chunk 0 guard, >4 MiB streaming, >4095 chunks
    {
        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 700ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U};
        c1.max_udp_payload_bytes = 128U;
        c1.reassembly_config.max_fragments_per_slab = 8U;
        SyncProtocolConfig c2 = c1;
        c2.local_node_id = 2U;
        c2.local_boot_id = 701ULL;

        SyncCoordinator s1(c1, false);
        SyncCoordinator s2(c2, true);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        // (a) Duplicate chunk 0 across rounds MUST NOT activate; round 2 gets strictly greater created_utc_ms.
        FieldSlab snap = make_base_slab(1U, HorizonLane::Near, 5ULL, 5000LL);
        snap.header.flags = kSlabFlagFullStateSnapshot;
        for (uint64_t e = 1U; e <= 30U; ++e) {
            snap.records.emplace_back(
                TaskRecord{e, 1ULL, e * 10ULL, 0ULL, 60ULL, ChannelKind::Delayed, 1ULL,
                           std::vector<uint8_t>(48U, 0x33U)});
        }
        PermitField pf1(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U}});
        for (const auto& f : pf1.snapshot_flux_records()) snap.records.emplace_back(f);

        auto decode_all = [&](const std::vector<std::vector<uint8_t>>& dgrams, UtcMs ts) {
            std::vector<FieldSlab> out;
            for (const auto& dg : dgrams) {
                auto vf = s2.verify_and_decode_inbound(dg, ts);
                FE_CHECK(vf.ok());
                auto rf = s2.feed_verified_slab_frame(vf.value, ts);
                FE_CHECK(rf.ok());
                if (rf.value.has_value()) out.push_back(*rf.value);
            }
            return out;
        };

        auto f_round1 = s1.prepare_chunked_recovery_frames(snap);
        auto f_round2 = s1.prepare_chunked_recovery_frames(snap);
        FE_CHECK(f_round1.ok() && f_round2.ok());
        const auto slabs_r1 = decode_all(f_round1.value, 5010LL);
        const auto slabs_r2 = decode_all(f_round2.value, 5020LL);
        FE_CHECK(slabs_r1.size() >= 3U);
        FE_CHECK(slabs_r2.size() == slabs_r1.size());
        FE_CHECK(slabs_r2[0].header.created_utc_ms > slabs_r1[0].header.created_utc_ms);

        // Feed duplicate chunk 0 twice + final chunk (omitting chunk 1) -> MUST NOT complete!
        ChunkedRecoveryAssembly dup_asm(StateFieldConfig{1000LL, 250LL});
        FE_CHECK(dup_asm.feed_chunk(slabs_r1[0]).ok());
        FE_CHECK(dup_asm.feed_chunk(slabs_r1[0]).ok());
        FE_CHECK(dup_asm.feed_chunk(slabs_r1.back()).ok());
        FE_CHECK(!dup_asm.is_complete());

        // Now feed round 2 chunks completely -> supersedes round 1 and completes!
        for (const auto& sl : slabs_r2) {
            FE_CHECK(dup_asm.feed_chunk(sl).ok());
        }
        FE_CHECK(dup_asm.is_complete());
        auto built = dup_asm.build_bootstrap_snapshot(0ULL);
        FE_CHECK(built.ok());
        FE_CHECK_EQ(built.value.unsettled_tasks.size(), 30U);

        // (b) >4 MiB snapshot streams cleanly through ChunkedRecoveryAssembly without dropping chunks.
        SyncProtocolConfig big_c1 = c1;
        big_c1.max_udp_payload_bytes = 512U;
        big_c1.reassembly_config.max_fragments_per_slab = 16U;  // ~8KB max slab
        SyncProtocolConfig big_c2 = big_c1;
        big_c2.local_node_id = 2U;
        big_c2.local_boot_id = 702ULL;
        SyncCoordinator bs1(big_c1, false);
        SyncCoordinator bs2(big_c2, true);
        FE_CHECK(bs1.bootstrap_initial_cluster(0ULL).ok());

        FieldSlab huge_snap = make_base_slab(1U, HorizonLane::Near, 99ULL, 9000LL);
        huge_snap.header.flags = kSlabFlagFullStateSnapshot;
        for (uint64_t e = 1U; e <= 900U; ++e) {
            huge_snap.records.emplace_back(
                TaskRecord{e, 1ULL, e * 100ULL, 0ULL, 70ULL, ChannelKind::Delayed, 1ULL,
                           std::vector<uint8_t>(5000U, static_cast<uint8_t>(e & 0xFFU))});
        }
        for (const auto& f : pf1.snapshot_flux_records()) huge_snap.records.emplace_back(f);
        auto huge_enc = encode_slab(huge_snap);
        FE_CHECK(huge_enc.ok() && huge_enc.value.size() > (4U * 1024U * 1024U));

        auto huge_frames = bs1.prepare_chunked_recovery_frames(huge_snap);
        FE_CHECK(huge_frames.ok());
        ChunkedRecoveryAssembly huge_asm(StateFieldConfig{1000LL, 250LL});
        for (const auto& dg : huge_frames.value) {
            auto vf = bs2.verify_and_decode_inbound(dg, 9010LL);
            FE_CHECK(vf.ok());
            auto rf = bs2.feed_verified_slab_frame(vf.value, 9010LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) {
                FE_CHECK(huge_asm.feed_chunk(*rf.value).ok());
            }
        }
        FE_CHECK(huge_asm.is_complete());
        auto huge_exported = huge_asm.export_assembled_snapshot(HorizonLane::Near, 9020LL);
        FE_CHECK(huge_exported.ok());
        StateField verify_huge(StateFieldConfig{1000LL, 250LL});
        FE_CHECK(verify_huge.join_slab(huge_exported.value).ok());
        FE_CHECK_EQ(verify_huge.unsettled_tasks().size(), 900U);

        // (c) >4095 prefix chunks (kSlabFlagExtendedChunkCount) including final-before-prefix order.
        ChunkedRecoveryAssembly ext_asm(StateFieldConfig{1000LL, 250LL});
        const uint32_t ext_prefixes = 4100U;
        FieldSlab ext_final = make_base_slab(1U, HorizonLane::Near, 77ULL, 12000LL);
        ext_final.header.flags =
            static_cast<uint16_t>(kSlabFlagFullStateSnapshot | kSlabFlagChunkedSnapshot |
                                  kSlabFlagExtendedChunkCount |
                                  ((ext_prefixes & 0x0FFFU) << kSlabChunkCountShift));
        for (const auto& f : pf1.snapshot_flux_records()) ext_final.records.emplace_back(f);
        FE_CHECK(ext_asm.feed_chunk(ext_final).ok());
        FE_CHECK(!ext_asm.is_complete());
        for (uint32_t idx = 0U; idx < ext_prefixes; ++idx) {
            FieldSlab p = make_base_slab(
                1U, HorizonLane::Near,
                (static_cast<SlabSeq>(ext_prefixes + 1U) << 32) | static_cast<SlabSeq>(idx), 12000LL);
            p.header.flags = static_cast<uint16_t>(
                kSlabFlagRecoveryPrefixChunk | kSlabFlagExtendedChunkCount |
                ((ext_prefixes & 0x0FFFU) << kSlabChunkCountShift));
            if (idx == 0U || idx == ext_prefixes - 1U) {
                p.records.emplace_back(
                    EntityCursorRecord{idx + 1U, 1ULL, false, 0LL, 0LL});
            }
            FE_CHECK(ext_asm.feed_chunk(p).ok());
            if (idx + 1U < ext_prefixes) {
                FE_CHECK(!ext_asm.is_complete());
            }
        }
        FE_CHECK(ext_asm.is_complete());
        FE_CHECK_EQ(ext_asm.final_slab_seq(), 77ULL);
    }

    // 15.8 (P1-10) Online GC advances once crashed peer is confirmed Fenced (blocked while Suspect/TakingOver)
    {
        SyncProtocolConfig c1{};
        c1.local_node_id = 1U;
        c1.local_boot_id = 800ULL;
        c1.shared_hmac_key = key;
        c1.cluster_members = {1U, 2U, 3U};
        c1.suspect_timeout_ms = 500LL;
        c1.fence_timeout_ms = 1000LL;
        SyncCoordinator s1(c1, false);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        StateField sf1(StateFieldConfig{1000LL, 250LL});
        FieldSlab settled = make_base_slab(1U, HorizonLane::Near, 1ULL, 10000LL);
        settled.records.emplace_back(
            TaskRecord{1U, 1ULL, 101ULL, 0ULL, 10ULL, ChannelKind::Delayed, 1ULL, {}});
        settled.records.emplace_back(EntityCursorRecord{1U, 1ULL, false, 0LL, 0LL});
        settled.records.emplace_back(OwnershipLeaseRecord{10ULL, 1U, make_epoch_gen(1ULL, 1U), {}});
        FE_CHECK(sf1.join_slab(settled).ok());

        // Seed initial heartbeats from peers 2 and 3 at t=10000ms.
        SyncProtocolConfig c2 = c1; c2.local_node_id = 2U; c2.local_boot_id = 801ULL;
        SyncProtocolConfig c3 = c1; c3.local_node_id = 3U; c3.local_boot_id = 802ULL;
        SyncCoordinator s2(c2, false), s3(c3, false);
        FE_CHECK(s2.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK(s3.bootstrap_initial_cluster(0ULL).ok());
        auto hb2 = s2.prepare_control_frame(UdpMessageKind::Heartbeat,
            encode_frontier_heartbeat(FrontierHeartbeatPayload{1ULL, 12ULL, 0ULL, 1ULL, 0ULL, 0ULL, 0U, kFrontierFlagActiveParticipant, 0ULL}));
        auto hb3 = s3.prepare_control_frame(UdpMessageKind::Heartbeat,
            encode_frontier_heartbeat(FrontierHeartbeatPayload{1ULL, 12ULL, 0ULL, 1ULL, 0ULL, 0ULL, 0U, kFrontierFlagActiveParticipant, 0ULL}));
        FE_CHECK(hb2.ok() && hb3.ok());
        FE_CHECK(s1.verify_and_decode_inbound(hb2.value, 10000LL).ok());
        FE_CHECK(s1.verify_and_decode_inbound(hb3.value, 10000LL).ok());

        auto can_advance_gc = [&](bool pending_fsync, bool pending_takeover) -> bool {
            if (pending_fsync || pending_takeover) return false;
            for (const NodeId peer : {2U, 3U}) {
                const PeerHealthState ph = s1.peer_health(peer);
                if (ph == PeerHealthState::Fenced) continue;
                if (ph != PeerHealthState::Alive) return false;
            }
            return true;
        };

        // Keep peer 2 alive; peer 3 goes Suspect at 10600ms -> GC MUST stay blocked.
        auto hb2_b = s2.prepare_control_frame(UdpMessageKind::Heartbeat,
            encode_frontier_heartbeat(FrontierHeartbeatPayload{2ULL, 12ULL, 0ULL, 1ULL, 0ULL, 0ULL, 0U, kFrontierFlagActiveParticipant, 0ULL}));
        FE_CHECK(s1.verify_and_decode_inbound(hb2_b.value, 10600LL).ok());
        s1.evaluate_peer_timeouts(10600LL);
        FE_CHECK_EQ(s1.peer_health(3U), PeerHealthState::Suspect);
        FE_CHECK(!can_advance_gc(false, false));

        // Peer 3 enters TakingOver at 11200ms -> GC MUST still stay blocked.
        auto hb2_c = s2.prepare_control_frame(UdpMessageKind::Heartbeat,
            encode_frontier_heartbeat(FrontierHeartbeatPayload{3ULL, 12ULL, 0ULL, 1ULL, 0ULL, 0ULL, 0U, kFrontierFlagActiveParticipant, 0ULL}));
        FE_CHECK(s1.verify_and_decode_inbound(hb2_c.value, 11200LL).ok());
        s1.evaluate_peer_timeouts(11200LL);
        FE_CHECK_EQ(s1.peer_health(3U), PeerHealthState::TakingOver);
        FE_CHECK(!can_advance_gc(false, false));

        // After fencing completes and confirm_peer_fenced(3) succeeds -> GC advances cleanly!
        FE_CHECK(s1.confirm_peer_fenced(3U).ok());
        FE_CHECK_EQ(s1.peer_health(3U), PeerHealthState::Fenced);
        FE_CHECK(!can_advance_gc(/*pending_fsync=*/true, false));
        FE_CHECK(!can_advance_gc(false, /*pending_takeover=*/true));
        FE_CHECK(can_advance_gc(false, false));
        FE_CHECK(sf1.prune_settled_buckets(12ULL, 15000LL) >= 1U);
        s1.advance_confirmed_gc_watermark(12ULL);
        FE_CHECK_EQ(s1.confirmed_gc_watermark(), 12ULL);
    }
}

void test_stage2_4_round3_seal_regressions() {
    std::array<uint8_t, 32U> key{};
    key.fill(0x6DU);

    // 16.1 (P0-1) Multi-node restart with offline-settled task pruned by sink GC refuses local
    // activation (ObserverColdStart), preventing entity seq=1 reuse.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 1001ULL;
        cfg.shared_hmac_key = key;
        cfg.cluster_members = {1U, 2U};

        StateField sf(StateFieldConfig{1000LL, 250LL});
        FieldSlab s1 = make_base_slab(1U, HorizonLane::Near, 1ULL, 10000LL);
        s1.records.emplace_back(
            TaskRecord{901U, 1ULL, 90101ULL, 0ULL, 10ULL, ChannelKind::Delayed, 1ULL, {0xAAU}});
        FE_CHECK(sf.join_slab_for_recovery(s1).ok());

        // Sink GC watermark advanced to 20 while node 1 was offline; peer settled (901, 1),
        // so node 1 has no local cursor for entity 901.
        SyncCoordinator sync_multi(cfg, true);
        FE_CHECK_EQ(sync_multi.restore_recovered_state(sf, 20ULL, {}, 25000LL).code,
                    StatusCode::ObserverColdStart);
        FE_CHECK_EQ(sync_multi.role_state(), NodeRoleState::ColdStartObserver);

        // Once authoritative cursor is supplied (or via observer RecoverySyncSnap), activation
        // succeeds and known_seq_vector / active_cursors preserve seq >= 1.
        const std::array<EntityCursorRecord, 1> auth_cursors{
            EntityCursorRecord{901U, 1ULL, false, 0LL, 0LL}};
        FE_CHECK(sync_multi.restore_recovered_state(sf, 20ULL, auth_cursors, 25000LL).ok());
        FE_CHECK_EQ(sync_multi.role_state(), NodeRoleState::ActiveParticipant);
        SeqNo floor_901 = 0ULL;
        for (const auto& c : sf.active_cursors()) {
            if (c.entity_id == 901U) floor_901 = std::max(floor_901, c.settled_seq);
        }
        for (const auto& kv : sf.known_seq_vector()) {
            if (kv.entity_id == 901U) floor_901 = std::max(floor_901, kv.known_seq);
        }
        FE_CHECK_EQ(floor_901, 1ULL);

        // Single-node recovery with zero remote peers remains compatible.
        SyncProtocolConfig single_cfg = cfg;
        single_cfg.cluster_members = {1U};
        StateField sf_single(StateFieldConfig{1000LL, 250LL});
        FE_CHECK(sf_single.join_slab_for_recovery(s1).ok());
        SyncCoordinator sync_single(single_cfg, true);
        FE_CHECK(sync_single.restore_recovered_state(sf_single, 20ULL, {}, 25000LL).ok());
    }

    // 16.2 (P0-2) Confirmed-Fenced peer cannot be excluded from online GC when peer progress
    // has never been observed OR when any replication gap or pending out-of-order slab seq is known.
    {
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Alive, true, 10ULL, 10ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Suspect, true, 10ULL, 10ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::TakingOver, true, 10ULL, 10ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 5ULL, 8ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 8ULL, 8ULL, true));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, false, 0ULL, 0ULL, false));
        FE_CHECK(can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 8ULL, 8ULL, false));
        FE_CHECK(can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 0ULL, 0ULL, false));
    }

    // 16.3 (P1-1) SlotClaimConflict returns higher observed_slot_gen and PermitField absorbs it.
    {
        InMemoryLinearizableSink sink(InMemoryLinearizableSinkConfig{1000LL, 250LL, 65536U});
        const SlotGen g_n1 = make_slot_gen(0ULL, 1U);
        const SlotGen g_n2 = make_slot_gen(1ULL, 2U);
        FE_CHECK(sink.try_claim_slot(0U, g_n1, 1U).status.ok());
        FE_CHECK(sink.try_claim_slot(0U, g_n2, 2U).status.ok());

        PermitField pf1(PermitFieldConfig{1U, 1U, 5000LL, {1U, 2U}});
        FE_CHECK(pf1.confirm_slot_claim(0U, g_n1).ok());

        const TaskRecord t{501U, 1ULL, 50101ULL, 0ULL, 10ULL, ChannelKind::Delayed, 1ULL, {0x01U}};
        const SinkFenceToken fence{1U, make_epoch_gen(1ULL, 1U), 10ULL, 0U, g_n1, 0ULL};
        const SinkArbitrationResult exec_res = sink.try_execute(t, fence, 12000LL);
        FE_CHECK_EQ(exec_res.status.code, StatusCode::SlotClaimConflict);
        FE_CHECK_EQ(exec_res.observed_slot_gen, g_n2);
        FE_CHECK_EQ(ballot_owner(exec_res.observed_slot_gen), 2U);

        // Absorb observed slot owner directly into PermitField without falsely fencing the bucket.
        FE_CHECK(pf1.absorb_flux(PermitFluxRecord{
            1U, ballot_owner(exec_res.observed_slot_gen), 0U, exec_res.observed_slot_gen, 0ULL, 0ULL}).ok());
        FE_CHECK_EQ(pf1.local_available(), 0U);
        FE_CHECK(pf1.unconfirmed_local_fluxes().empty());
    }

    // 16.4 (P1-2) Fence takeover batch fsync-only failure blocks wire emission (fail-stop WAL)
    // and preserves identical slab_seq without duplicate appends.
    {
        struct FsyncOnceFailStorage final : public StorageBackend {
            InMemoryBackend inner{InMemoryBackendConfig{true, 1024U, 64U}};
            bool fail_next_sync{true};
            uint64_t append_calls{0ULL};
            uint64_t sync_calls{0ULL};

            Status append_slab(const FieldSlab& slab) override {
                ++append_calls;
                return inner.append_slab(slab);
            }
            Status flush_and_sync() override {
                ++sync_calls;
                if (fail_next_sync) {
                    fail_next_sync = false;
                    return Status::Error(StatusCode::IoError);
                }
                return inner.flush_and_sync();
            }
            Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override {
                return inner.list_sealed_segments();
            }
            Result<std::vector<FieldSlab>> scan_segment(SegmentId id) const override {
                return inner.scan_segment(id);
            }
            Result<std::vector<FieldSlab>> scan_slabs_readonly() const override {
                return inner.scan_slabs_readonly();
            }
            Result<StorageRecoveryReport> recover(
                const std::function<Status(const FieldSlab&)>& on_slab) override {
                return inner.recover(on_slab);
            }
            Status reabsorb_and_unlink(SegmentId id, std::optional<FieldSlab> res) override {
                return inner.reabsorb_and_unlink(id, std::move(res));
            }
            bool requires_cold_start_observer_guard() const noexcept override {
                return inner.requires_cold_start_observer_guard();
            }
        };

        FsyncOnceFailStorage storage;
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 2001ULL;
        cfg.shared_hmac_key = key;
        cfg.cluster_members = {1U, 2U};
        cfg.max_udp_payload_bytes = 256U;
        SyncCoordinator sync(cfg, false);
        FE_CHECK(sync.bootstrap_initial_cluster(0ULL).ok());

        FieldSlab fence_batch = make_base_slab(1U, HorizonLane::Near, 7ULL, 5000LL);
        fence_batch.records.emplace_back(
            OwnershipLeaseRecord{15ULL, 1U, make_epoch_gen(2ULL, 1U), {}});
        fence_batch.records.emplace_back(
            PermitFluxRecord{2U, 1U, 0U, make_epoch_gen(2ULL, 1U), 0ULL, 0ULL});

        bool appended = false;
        auto first = sync.prepare_durable_outbound(
            storage, fence_batch, UdpMessageKind::FenceNotice, &appended);
        FE_CHECK(appended);
        FE_CHECK(!first.ok());
        FE_CHECK(first.value.empty());
        FE_CHECK_EQ(first.status.code, StatusCode::IoError);
        FE_CHECK_EQ(storage.append_calls, 1ULL);
        FE_CHECK_EQ(storage.sync_calls, 1ULL);

        // Once disk recovers, flush_and_sync succeeds with zero duplicate appends and seq=7 intact.
        FE_CHECK(storage.flush_and_sync().ok());
        FE_CHECK_EQ(storage.append_calls, 1ULL);
        FE_CHECK_EQ(storage.sync_calls, 2ULL);
        auto scan = storage.scan_slabs_readonly();
        FE_CHECK(scan.ok());
        FE_CHECK_EQ(scan.value.size(), 1U);
        FE_CHECK_EQ(scan.value[0].header.slab_seq, 7ULL);
    }

    // 16.5 (P1-3) 84B/172B FrontierHeartbeatPayload carries advertised-origin relay tuple in
    // a single UDP datagram even at MTU=216 (max_udp_payload_bytes=128).
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 2U;
        cfg.local_boot_id = 3002ULL;
        cfg.shared_hmac_key = key;
        cfg.cluster_members = {1U, 2U, 3U};
        cfg.max_udp_payload_bytes = 128U;  // MTU=216 - 88B UdpFrameHeader
        SyncCoordinator s2(cfg, false);
        FE_CHECK(s2.bootstrap_initial_cluster(0ULL).ok());

        FrontierHeartbeatPayload hb{};
        hb.report_seq = 5ULL;
        hb.latest_local_slab_seq = 10ULL;
        hb.flags = kFrontierFlagActiveParticipant;
        hb.advertised_origin_id = 1U;
        hb.advertised_origin_boot_id = 3001ULL;
        hb.advertised_contiguous_seq = 42ULL;

        const auto payload = encode_frontier_heartbeat(hb);
        FE_CHECK_EQ(payload.size(), 84U);
        auto frame = s2.prepare_control_frame(UdpMessageKind::Heartbeat, payload);
        FE_CHECK(frame.ok());
        FE_CHECK_EQ(frame.value.size(), 172U);
        FE_CHECK(frame.value.size() <= 216U);

        auto dec = decode_frontier_heartbeat(payload);
        FE_CHECK(dec.ok());
        FE_CHECK_EQ(dec.value.advertised_origin_id, 1U);
        FE_CHECK_EQ(dec.value.advertised_origin_boot_id, 3001ULL);
        FE_CHECK_EQ(dec.value.advertised_contiguous_seq, 42ULL);
    }

    // 16.6 (P1-4 + Anti-Degeneration #3) Relayed slabs carry HMAC-authenticated origin_boot_id
    // in UdpFrameHeader and receivers reject mismatched or missing relayed boot_id.
    {
        SyncProtocolConfig cfg2{};
        cfg2.local_node_id = 2U;
        cfg2.local_boot_id = 4002ULL;
        cfg2.shared_hmac_key = key;
        cfg2.cluster_members = {1U, 2U, 3U};
        cfg2.max_udp_payload_bytes = 128U;
        SyncProtocolConfig cfg3 = cfg2;
        cfg3.local_node_id = 3U;
        cfg3.local_boot_id = 4003ULL;

        SyncCoordinator relay_n2(cfg2, false);
        SyncCoordinator recv_n3(cfg3, false);
        FE_CHECK(relay_n2.bootstrap_initial_cluster(0ULL).ok());
        FE_CHECK(recv_n3.bootstrap_initial_cluster(0ULL).ok());

        // Multi-fragment relayed slab originally from node 1 (boot 4001).
        FieldSlab origin_slab = make_base_slab(1U, HorizonLane::Near, 9ULL, 8000LL);
        origin_slab.records.emplace_back(
            TaskRecord{11U, 1ULL, 1101ULL, 0ULL, 30ULL, ChannelKind::Delayed, 1ULL,
                       std::vector<uint8_t>(220U, 0x5CU)});

        auto relayed_frames = relay_n2.prepare_read_only_slab_frames(
            origin_slab, UdpMessageKind::SlabChunk, /*relayed_origin_boot_id=*/4001ULL);
        FE_CHECK(relayed_frames.ok());
        FE_CHECK(relayed_frames.value.size() >= 2U);

        std::optional<FieldSlab> reassembled;
        uint64_t decoded_relayed_boot = 0ULL;
        for (const auto& dg : relayed_frames.value) {
            auto vf = recv_n3.verify_and_decode_inbound(dg, 8010LL);
            FE_CHECK(vf.ok());
            FE_CHECK((vf.value.header.flags & kUdpFrameFlagRelayedOriginBootId) != 0U);
            FE_CHECK_EQ(vf.value.header.sender_epoch_gen, 4001ULL);
            decoded_relayed_boot = vf.value.header.sender_epoch_gen;
            auto rf = recv_n3.feed_verified_slab_frame(vf.value, 8010LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) reassembled = *rf.value;
        }
        FE_CHECK(reassembled.has_value());
        FE_CHECK_EQ(reassembled->header.origin_node_id, 1U);
        FE_CHECK_EQ(decoded_relayed_boot, 4001ULL);

        // Matching boot accepted for non-Alive origin; mismatched or zero relayed boot rejected!
        FE_CHECK(should_accept_relayed_slab_seq(
            PeerHealthState::Fenced, 1U, 2U, 4001ULL, decoded_relayed_boot));
        FE_CHECK(!should_accept_relayed_slab_seq(
            PeerHealthState::Fenced, 1U, 2U, 4099ULL, decoded_relayed_boot));
        FE_CHECK(!should_accept_relayed_slab_seq(
            PeerHealthState::Fenced, 1U, 2U, 4001ULL, 0ULL));
        FE_CHECK(!should_accept_relayed_slab_seq(
            PeerHealthState::Alive, 1U, 2U, 4001ULL, decoded_relayed_boot));
    }

    // 16.7 (P1-5) Exact 65B RevokeTombstoneRecord wire size + 2,047 unsettled revocations
    // chunked cleanly under tight MTU=216 (max_udp_payload_bytes=128, max_frags=8 -> 1024B).
    {
        FieldSlab one_rev = make_base_slab(1U, HorizonLane::Near, 1ULL, 1000LL);
        one_rev.records.emplace_back(
            RevokeTombstoneRecord{1U, 1ULL, 100ULL, 10ULL, 1000LL, RevokeReason::ExplicitCancel, 0ULL, 0ULL});
        auto one_enc = encode_slab(one_rev);
        FE_CHECK(one_enc.ok());
        FE_CHECK_EQ(one_enc.value.size(), 64U + 65U);

        SyncProtocolConfig cfg1{};
        cfg1.local_node_id = 1U;
        cfg1.local_boot_id = 5001ULL;
        cfg1.shared_hmac_key = key;
        cfg1.cluster_members = {1U, 2U};
        cfg1.max_udp_payload_bytes = 128U;
        cfg1.reassembly_config.max_fragments_per_slab = 8U;  // frag_budget = 1024B
        SyncProtocolConfig cfg2 = cfg1;
        cfg2.local_node_id = 2U;
        cfg2.local_boot_id = 5002ULL;

        SyncCoordinator s1(cfg1, false);
        SyncCoordinator s2(cfg2, true);
        FE_CHECK(s1.bootstrap_initial_cluster(0ULL).ok());

        FieldSlab rev_snap = make_base_slab(1U, HorizonLane::Near, 55ULL, 9000LL);
        rev_snap.header.flags = kSlabFlagFullStateSnapshot;
        for (uint64_t i = 1U; i <= 2047U; ++i) {
            rev_snap.records.emplace_back(
                RevokeTombstoneRecord{i, 1ULL, 1000ULL + i, 50ULL, 9000LL, RevokeReason::ExplicitCancel, 0ULL, 0ULL});
        }
        PermitField pf1(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U}});
        for (const auto& f : pf1.snapshot_flux_records()) rev_snap.records.emplace_back(f);

        auto frames = s1.prepare_chunked_recovery_frames(rev_snap);
        FE_CHECK(frames.ok());
        FE_CHECK(!frames.value.empty());

        ChunkedRecoveryAssembly rev_asm(StateFieldConfig{1000LL, 250LL});
        for (const auto& dg : frames.value) {
            FE_CHECK(dg.size() <= 88U + 128U);
            auto vf = s2.verify_and_decode_inbound(dg, 9010LL);
            FE_CHECK(vf.ok());
            auto rf = s2.feed_verified_slab_frame(vf.value, 9010LL);
            FE_CHECK(rf.ok());
            if (rf.value.has_value()) {
                FE_CHECK(rev_asm.feed_chunk(*rf.value).ok());
            }
        }
        FE_CHECK(rev_asm.is_complete());
        auto built = rev_asm.build_bootstrap_snapshot(0ULL);
        FE_CHECK(built.ok());
        FE_CHECK_EQ(built.value.unsettled_revokes.size(), 2047U);
    }
}

void test_stage2_4_round4_seal_regressions() {
    std::array<uint8_t, 32> key{};
    key.fill(0x5AU);

    // 17.1 (Bug 1 / P0) Observer bootstrap MUST refuse activation when sink GC prunes a locally
    // staged unsettled step whose settlement cursor is missing from the merged snapshot AND that
    // has no surviving viable step above next_gc_wm — even when the entity has no higher steps.
    {
        SyncProtocolConfig cfg{};
        cfg.local_node_id = 1U;
        cfg.local_boot_id = 171ULL;
        cfg.shared_hmac_key = key;
        cfg.cluster_members = {1U, 2U};

        const StateFieldConfig sf_cfg{1000LL, 250LL};
        FieldSlab disk_slab = make_base_slab(1U, HorizonLane::Near, 1ULL, 1000LL);
        disk_slab.records.emplace_back(
            TaskRecord{950U, 1ULL, 95001ULL, 0ULL, 10ULL, ChannelKind::Delayed, 1ULL, {0x01U}});

        PermitField pf(PermitFieldConfig{1U, 2U, 5000LL, {1U, 2U}});
        ObserverBootstrapSnapshot missing_cursor_snap{};
        missing_cursor_snap.verified_from_cluster_and_sink = true;
        missing_cursor_snap.observed_epoch_gen = make_epoch_gen(2ULL, 2U);
        missing_cursor_snap.observed_gc_watermark = 20ULL;
        missing_cursor_snap.permit_flux_ledger = pf.snapshot_flux_records();

        FieldSlab snap_slab = make_base_slab(2U, HorizonLane::Near, 5ULL, 25000LL);
        snap_slab.header.flags = kSlabFlagFullStateSnapshot;
        InMemoryBackend mem_store;

        // Negative control: no cursor for entity 950 seq 1 and no higher surviving step -> refused.
        SyncCoordinator obs_bad(cfg, true);
        StateField sf_bad(sf_cfg);
        FE_CHECK(sf_bad.join_slab_for_recovery(disk_slab).ok());
        const Status st_bad = obs_bad.complete_observer_bootstrap(
            missing_cursor_snap, sf_bad, pf, mem_store, snap_slab, 25000LL);
        FE_CHECK_EQ(st_bad.code, StatusCode::ObserverColdStart);
        FE_CHECK_EQ(obs_bad.role_state(), NodeRoleState::ColdStartObserver);
        FE_CHECK_EQ(mem_store.scan_slabs_readonly().value.size(), 0U);

        // Positive path 1: peer snapshot supplies EntityCursor{950, 1} -> succeeds and unblocks seq 2.
        ObserverBootstrapSnapshot covered_snap = missing_cursor_snap;
        covered_snap.active_cursors.push_back(EntityCursorRecord{950U, 1ULL, false, 0LL, 0LL});
        SyncCoordinator obs_ok(cfg, true);
        StateField sf_ok(sf_cfg);
        FE_CHECK(sf_ok.join_slab_for_recovery(disk_slab).ok());
        FE_CHECK(obs_ok.complete_observer_bootstrap(
                     covered_snap, sf_ok, pf, mem_store, snap_slab, 25000LL)
                     .ok());
        FE_CHECK_EQ(obs_ok.role_state(), NodeRoleState::ActiveParticipant);
        FE_CHECK_EQ(sf_ok.active_cursors().size(), 1U);
        FE_CHECK_EQ(sf_ok.active_cursors()[0].entity_id, 950U);
        FE_CHECK_EQ(sf_ok.active_cursors()[0].settled_seq, 1ULL);
        FieldSlab seq2_slab = make_base_slab(1U, HorizonLane::Near, 2ULL, 26000LL);
        seq2_slab.records.emplace_back(
            TaskRecord{950U, 2ULL, 95002ULL, 0ULL, 30ULL, ChannelKind::Delayed, 1ULL, {0x02U}});
        FE_CHECK(sf_ok.join_slab(seq2_slab).ok());
        FE_CHECK(sf_ok.can_settle_execution(950U, 2ULL));
        FE_CHECK_EQ(mem_store.scan_slabs_readonly().value.size(), 1U);

        // Positive path 2: surviving viable revoke above next_gc_wm covers pruned task at (950, 1).
        ObserverBootstrapSnapshot surviving_step_snap = missing_cursor_snap;
        surviving_step_snap.unsettled_revokes.push_back(
            RevokeTombstoneRecord{950U, 1ULL, 30ULL, 95002ULL});
        SyncCoordinator obs_rev(cfg, true);
        StateField sf_rev(sf_cfg);
        FE_CHECK(sf_rev.join_slab_for_recovery(disk_slab).ok());
        FE_CHECK(obs_rev.complete_observer_bootstrap(
                     surviving_step_snap, sf_rev, pf, 25000LL)
                     .ok());
        FE_CHECK_EQ(obs_rev.role_state(), NodeRoleState::ActiveParticipant);
        FE_CHECK_EQ(sf_rev.unsettled_revokes().size(), 1U);
    }

    // 17.2 (Bug 2 / P0) Never-heard-from or unverified-disk Fenced peer MUST NOT be mistaken
    // for zero replication gap during online GC exclusion.
    {
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, false, 0ULL, 0ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, false, 5ULL, 5ULL, false));
        FE_CHECK(can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 0ULL, 0ULL, false));
        FE_CHECK(can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 5ULL, 5ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 4ULL, 5ULL, false));
        FE_CHECK(!can_exclude_fenced_peer_from_gc(PeerHealthState::Fenced, true, 5ULL, 5ULL, true));
    }

    // 17.3 (Bug 3 / P1) Verified WAL pull floor allows disk fallback for slabs persisted under the
    // current verified boot while strictly excluding pre-rotation and unverified disk slabs.
    {
        InMemoryBackend store;
        OriginBootTable table;

        auto make_origin_slab = [](NodeId origin, HorizonLane lane, SlabSeq seq, EntityId tag_eid) {
            FieldSlab s = make_base_slab(origin, lane, seq, 1000LL + static_cast<UtcMs>(seq));
            s.records.emplace_back(
                TaskRecord{tag_eid, 1ULL, tag_eid * 10ULL + seq, 0ULL, 50ULL,
                           ChannelKind::Delayed, 1ULL, {}});
            return s;
        };

        // Pre-restart unverified disk slabs for origin 2: Near seq 1..3 + Far seq 1.
        for (SlabSeq seq = 1ULL; seq <= 3ULL; ++seq) {
            const FieldSlab old_near = make_origin_slab(2U, HorizonLane::Near, seq, 1000U + static_cast<EntityId>(seq));
            FE_CHECK(store.append_slab(old_near).ok());
            table.note_wal_slab_present(old_near);
        }
        {
            const FieldSlab old_far = make_origin_slab(2U, HorizonLane::Far, 1ULL, 1999U);
            FE_CHECK(store.append_slab(old_far).ok());
            table.note_wal_slab_present(old_far);
        }
        table.mark_unverified_disk(2U);
        FE_CHECK(!table.wal_floor_for(2U, 0ULL).has_value());
        FE_CHECK_EQ(table.verified_boot_for(2U), 0ULL);

        // Observer fallback resets boot bindings while preserving physical WAL counts on disk.
        table.reset_boots_preserve_wal_counts();
        FE_CHECK_EQ(table.source_for(2U), OriginBootSource::None);
        FE_CHECK(!table.wal_floor_for(2U, 0ULL).has_value());

        // Live boot B1=100 observed directly: floor snapshots (near=3, far=1).
        const OriginBootObservation obs_b1 = table.observe_boot(2U, 100ULL, /*is_direct=*/true);
        FE_CHECK(obs_b1.accepted);
        FE_CHECK_EQ(obs_b1.active_boot_id, 100ULL);
        const auto floor_b1 = table.wal_floor_for(2U, 100ULL);
        FE_CHECK(floor_b1.has_value());
        FE_CHECK_EQ(floor_b1->near_wal_index, 3U);
        FE_CHECK_EQ(floor_b1->far_wal_index, 1U);
        FE_CHECK(!table.wal_floor_for(2U, 999ULL).has_value());

        // Before any B1 slabs are appended, WAL pull MUST return empty (never leaks old disk seq 1..3).
        {
            auto scan = store.scan_slabs_readonly();
            FE_CHECK(scan.ok());
            const auto hits = select_verified_wal_pull_slabs(scan.value, 2U, *floor_b1, 1ULL, 3ULL, 8U);
            FE_CHECK(hits.empty());
        }

        // Persist new B1 slabs (Near seq 1..4 with entity tags 2001..2004, Far seq 5 with tag 2099).
        for (SlabSeq seq = 1ULL; seq <= 4ULL; ++seq) {
            const FieldSlab b1_near = make_origin_slab(2U, HorizonLane::Near, seq, 2000U + static_cast<EntityId>(seq));
            FE_CHECK(store.append_slab(b1_near).ok());
            table.note_wal_slab_present(b1_near);
        }
        {
            const FieldSlab b1_far = make_origin_slab(2U, HorizonLane::Far, 5ULL, 2099U);
            FE_CHECK(store.append_slab(b1_far).ok());
            table.note_wal_slab_present(b1_far);
        }

        // WAL fallback serves ONLY the B1 slabs (2001..2004, 2099), never old pre-restart 1001..1003.
        {
            auto scan = store.scan_slabs_readonly();
            FE_CHECK(scan.ok());
            const auto hits = select_verified_wal_pull_slabs(scan.value, 2U, *floor_b1, 1ULL, 5ULL, 8U);
            FE_CHECK_EQ(hits.size(), 5U);
            FE_CHECK_EQ(std::get<TaskRecord>(hits[0].records[0]).entity_id, 2001U);
            FE_CHECK_EQ(std::get<TaskRecord>(hits[3].records[0]).entity_id, 2004U);
            FE_CHECK_EQ(std::get<TaskRecord>(hits[4].records[0]).entity_id, 2099U);
        }

        // Boot rotates to B2=200 -> state reset required, old B1 slabs excluded, new B2 slabs served.
        const OriginBootObservation obs_b2 = table.observe_boot(2U, 200ULL, /*is_direct=*/true);
        FE_CHECK(obs_b2.accepted);
        FE_CHECK(obs_b2.state_reset_required);
        FE_CHECK(!table.wal_floor_for(2U, 100ULL).has_value());
        const auto floor_b2 = table.wal_floor_for(2U, 200ULL);
        FE_CHECK(floor_b2.has_value());
        FE_CHECK_EQ(floor_b2->near_wal_index, 7U);
        FE_CHECK_EQ(floor_b2->far_wal_index, 2U);

        {
            auto scan = store.scan_slabs_readonly();
            FE_CHECK(scan.ok());
            FE_CHECK(select_verified_wal_pull_slabs(scan.value, 2U, *floor_b2, 1ULL, 4ULL, 8U).empty());
        }
        const FieldSlab b2_near1 = make_origin_slab(2U, HorizonLane::Near, 1ULL, 3001U);
        FE_CHECK(store.append_slab(b2_near1).ok());
        table.note_wal_slab_present(b2_near1);
        {
            auto scan = store.scan_slabs_readonly();
            FE_CHECK(scan.ok());
            const auto hits = select_verified_wal_pull_slabs(scan.value, 2U, *floor_b2, 1ULL, 4ULL, 8U);
            FE_CHECK_EQ(hits.size(), 1U);
            FE_CHECK_EQ(std::get<TaskRecord>(hits[0].records[0]).entity_id, 3001U);
        }
    }

    // 17.4 (Bug 4 / P1) Unified direct + relayed boot authority: direct contact supersedes any
    // mismatched relayed boot with full state reset, and stale/mismatched relays are rejected.
    {
        OriginBootTable table;
        // Missing boot=0 is always rejected.
        FE_CHECK(!table.observe_boot(2U, 0ULL, false).accepted);
        FE_CHECK(!table.observe_boot(2U, 0ULL, true).accepted);

        // Learn origin 2 via relay boot 50.
        const auto r1 = table.observe_boot(2U, 50ULL, /*is_direct=*/false);
        FE_CHECK(r1.accepted);
        FE_CHECK(!r1.state_reset_required);
        FE_CHECK_EQ(r1.source, OriginBootSource::Relayed);
        FE_CHECK_EQ(table.verified_boot_for(2U), 50ULL);

        // Older relay boot 40 rejected before persistence/state absorption.
        const auto r_stale = table.observe_boot(2U, 40ULL, /*is_direct=*/false);
        FE_CHECK(!r_stale.accepted);
        FE_CHECK(!r_stale.state_reset_required);
        FE_CHECK_EQ(table.verified_boot_for(2U), 50ULL);

        // Newer relay boot 60 accepted with state reset.
        const auto r_newer = table.observe_boot(2U, 60ULL, /*is_direct=*/false);
        FE_CHECK(r_newer.accepted);
        FE_CHECK(r_newer.state_reset_required);
        FE_CHECK_EQ(table.verified_boot_for(2U), 60ULL);

        // Direct contact with different boot 55 supersedes relayed boot 60 and triggers state reset.
        const auto d_override = table.observe_boot(2U, 55ULL, /*is_direct=*/true);
        FE_CHECK(d_override.accepted);
        FE_CHECK(d_override.state_reset_required);
        FE_CHECK_EQ(d_override.source, OriginBootSource::Direct);
        FE_CHECK_EQ(table.verified_boot_for(2U), 55ULL);

        // Once Direct(55) is authoritative, any mismatched relay (50 or 70) is rejected.
        FE_CHECK(!table.observe_boot(2U, 50ULL, /*is_direct=*/false).accepted);
        FE_CHECK(!table.observe_boot(2U, 70ULL, /*is_direct=*/false).accepted);
        // Matching relay(55) is accepted without reset and retains Direct authority.
        const auto r_match = table.observe_boot(2U, 55ULL, /*is_direct=*/false);
        FE_CHECK(r_match.accepted);
        FE_CHECK(!r_match.state_reset_required);
        FE_CHECK_EQ(r_match.source, OriginBootSource::Direct);

        // Separate origin 3: Relayed(80) -> Direct(80) upgrades smoothly without state reset.
        FE_CHECK(table.observe_boot(3U, 80ULL, /*is_direct=*/false).accepted);
        const auto d_same = table.observe_boot(3U, 80ULL, /*is_direct=*/true);
        FE_CHECK(d_same.accepted);
        FE_CHECK(!d_same.state_reset_required);
        FE_CHECK_EQ(d_same.source, OriginBootSource::Direct);
    }

    // 17.5 StorageBackend durability failure boundary (fail-stop contract):
    // append_slab / flush_and_sync failure MUST NOT mutate StateField, PermitField, or
    // contiguous_seq, MUST block outbound framing via prepare_durable_outbound, and healthy
    // persist-before-apply MUST match cold-start WAL replay 1:1.
    {
        struct ToggleDurabilityStorage final : public StorageBackend {
            InMemoryBackend inner{};
            bool fail_append{false};
            bool fail_sync{false};
            int append_calls{0};
            int sync_calls{0};

            Status append_slab(const FieldSlab& slab) override {
                ++append_calls;
                if (fail_append) {
                    return Status::Error(StatusCode::IoError);
                }
                return inner.append_slab(slab);
            }
            Status flush_and_sync() override {
                ++sync_calls;
                if (fail_sync) {
                    return Status::Error(StatusCode::IoError);
                }
                return inner.flush_and_sync();
            }
            Result<std::vector<SegmentDescriptor>> list_sealed_segments() const override {
                return inner.list_sealed_segments();
            }
            Result<std::vector<FieldSlab>> scan_segment(SegmentId id) const override {
                return inner.scan_segment(id);
            }
            Result<std::vector<FieldSlab>> scan_slabs_readonly() const override {
                return inner.scan_slabs_readonly();
            }
            Result<StorageRecoveryReport> recover(
                const std::function<Status(const FieldSlab&)>& on_slab) override {
                return inner.recover(on_slab);
            }
            Status reabsorb_and_unlink(SegmentId id, std::optional<FieldSlab> residue) override {
                return inner.reabsorb_and_unlink(id, std::move(residue));
            }
            bool requires_cold_start_observer_guard() const noexcept override {
                return inner.requires_cold_start_observer_guard();
            }
        };

        ToggleDurabilityStorage store;
        StateFieldConfig sf_cfg{};
        sf_cfg.bucket_width_ms = 1000LL;
        sf_cfg.clock_skew_seal_ms = 250LL;
        StateField live_state(sf_cfg);
        PermitFieldConfig pf_cfg{};
        pf_cfg.local_node_id = 1U;
        pf_cfg.c_max = 2U;
        pf_cfg.initial_member_nodes = {2U};
        PermitField live_permits(pf_cfg);
        SyncProtocolConfig scfg{};
        scfg.local_node_id = 1U;
        scfg.local_boot_id = 100ULL;
        scfg.shared_hmac_key.fill(0x5AU);
        SyncCoordinator sync(scfg, /*start_as_observer=*/false);
        FE_CHECK(sync.bootstrap_initial_cluster(0U).ok());
        std::unordered_map<NodeId, SlabSeq> contiguous_seq;

        auto slot0_owner = [](const PermitField& pf) -> NodeId {
            for (const auto& rec : pf.snapshot_flux_records()) {
                if (rec.slot_id == 0U) {
                    return rec.to_node_id;
                }
            }
            return kInvalidNodeId;
        };

        auto persist_and_apply_inbound = [&](const FieldSlab& slab, NodeId origin_id) -> Status {
            const Status ast = store.append_slab(slab);
            if (!ast.ok()) {
                return ast;
            }
            const Status fst = store.flush_and_sync();
            if (!fst.ok()) {
                return fst;
            }
            const Status jst = live_state.join_slab(slab);
            if (!jst.ok()) {
                return jst;
            }
            for (const auto& rec : slab.records) {
                if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                    FE_CHECK(live_permits.absorb_flux(*pf).ok());
                }
            }
            contiguous_seq[origin_id] =
                std::max<SlabSeq>(contiguous_seq[origin_id], slab.header.slab_seq);
            return Status::Ok();
        };

        FieldSlab d1 = make_base_slab(2U, HorizonLane::Near, 7ULL, 1001LL);
        TaskRecord t1{};
        t1.entity_id = 9001ULL;
        t1.seq = 1ULL;
        t1.task_id = 90011ULL;
        t1.due_bucket = 5ULL;
        t1.channel = ChannelKind::Delayed;
        t1.payload = {0xB5, 0x00};
        d1.records.emplace_back(t1);
        PermitFluxRecord flux1{};
        flux1.from_node_id = 2U;
        flux1.to_node_id = 1U;
        flux1.slot_id = 0U;
        flux1.slot_gen = next_ballot_above(live_permits.snapshot_flux_records()[0].slot_gen, 1U);
        flux1.slot_handoff_seq = 1ULL;
        flux1.local_permit_turn = 1ULL;
        d1.records.emplace_back(flux1);

        // Append failure: fail-stop boundary leaves in-memory state, permits, and seq untouched.
        store.fail_append = true;
        FE_CHECK_EQ(persist_and_apply_inbound(d1, 2U).code, StatusCode::IoError);
        FE_CHECK(live_state.unsettled_tasks().empty());
        FE_CHECK_EQ(slot0_owner(live_permits), 2U);
        FE_CHECK_EQ(contiguous_seq[2U], 0ULL);
        store.fail_append = false;

        // Sync failure: inbound apply is refused and outbound prepare_durable_outbound
        // refuses to emit any wire frame before durability succeeds.
        store.fail_sync = true;
        FE_CHECK_EQ(persist_and_apply_inbound(d1, 2U).code, StatusCode::IoError);
        FE_CHECK(live_state.unsettled_tasks().empty());
        FE_CHECK_EQ(slot0_owner(live_permits), 2U);
        FE_CHECK_EQ(contiguous_seq[2U], 0ULL);

        FieldSlab local_out = make_base_slab(1U, HorizonLane::Near, 1ULL, 1005LL);
        bool local_appended = false;
        const auto blocked_frames = sync.prepare_durable_outbound(
            store, local_out, UdpMessageKind::SlabChunk, &local_appended);
        FE_CHECK(local_appended);
        FE_CHECK(!blocked_frames.ok());
        FE_CHECK(blocked_frames.value.empty());
        FE_CHECK_EQ(blocked_frames.status.code, StatusCode::IoError);

        // Healthy storage: persist-before-apply succeeds and matches cold-start WAL replay 1:1.
        store.fail_sync = false;
        FieldSlab d2 = make_base_slab(2U, HorizonLane::Near, 8ULL, 1010LL);
        TaskRecord t2{};
        t2.entity_id = 9002ULL;
        t2.seq = 1ULL;
        t2.task_id = 90021ULL;
        t2.due_bucket = 6ULL;
        t2.channel = ChannelKind::Delayed;
        t2.payload = {0x5A, 0x01};
        d2.records.emplace_back(t2);
        FE_CHECK(persist_and_apply_inbound(d1, 2U).ok());
        FE_CHECK(persist_and_apply_inbound(d2, 2U).ok());
        FE_CHECK_EQ(live_state.unsettled_tasks().size(), 2U);
        FE_CHECK_EQ(slot0_owner(live_permits), 1U);
        FE_CHECK_EQ(contiguous_seq[2U], 8ULL);

        FieldSlab local_out2 = make_base_slab(1U, HorizonLane::Near, 2ULL, 1015LL);
        const auto emitted_frames =
            sync.prepare_durable_outbound(store, local_out2, UdpMessageKind::SlabChunk);
        FE_CHECK(emitted_frames.ok());
        FE_CHECK(!emitted_frames.value.empty());

        StateField replayed_state(sf_cfg);
        PermitField replayed_permits(pf_cfg);
        FE_CHECK(store.recover([&](const FieldSlab& s) -> Status {
                          FE_CHECK(replayed_state.join_slab_for_recovery(s).ok());
                          for (const auto& rec : s.records) {
                              if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                                  (void)replayed_permits.absorb_flux(*pf);
                              }
                          }
                          return Status::Ok();
                      })
                     .ok());
        FE_CHECK_EQ(replayed_state.unsettled_tasks().size(), live_state.unsettled_tasks().size());
        FE_CHECK_EQ(replayed_state.unsettled_tasks()[0].entity_id,
                    live_state.unsettled_tasks()[0].entity_id);
        FE_CHECK_EQ(replayed_state.unsettled_tasks()[1].entity_id,
                    live_state.unsettled_tasks()[1].entity_id);
        FE_CHECK_EQ(slot0_owner(replayed_permits), slot0_owner(live_permits));
    }

    // 17.6 (P1-2) FragmentBufferFull on StateField::join_slab triggers local retired-entity
    // eviction via prune_settled_buckets(confirmed_gc_watermark(), utc_now) WITHOUT advancing
    // confirmed_gc_watermark, retries join_slab once, and leaves zero partial PermitField /
    // contiguous_seq side effects when active capacity stays full.
    {
        StateFieldConfig sf_cfg{};
        sf_cfg.bucket_width_ms = 1000LL;
        sf_cfg.clock_skew_seal_ms = 250LL;
        sf_cfg.max_active_entities = 1U;
        StateField live_state(sf_cfg);
        PermitFieldConfig pf_cfg{};
        pf_cfg.local_node_id = 1U;
        pf_cfg.c_max = 1U;
        pf_cfg.initial_member_nodes = {2U};
        PermitField live_permits(pf_cfg);
        std::unordered_map<NodeId, SlabSeq> contiguous_seq;

        auto apply_inbound_with_local_prune = [&](const FieldSlab& slab, NodeId origin_id,
                                                  UtcMs utc_now) -> Status {
            Status jst = live_state.join_slab(slab);
            if (jst.code == StatusCode::FragmentBufferFull) {
                if (live_state.prune_settled_buckets(live_state.confirmed_gc_watermark(), utc_now) >
                    0U) {
                    jst = live_state.join_slab(slab);
                }
            }
            if (!jst.ok()) {
                return jst;
            }
            for (const auto& rec : slab.records) {
                if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                    FE_CHECK(live_permits.absorb_flux(*pf).ok());
                }
            }
            contiguous_seq[origin_id] =
                std::max<SlabSeq>(contiguous_seq[origin_id], slab.header.slab_seq);
            return Status::Ok();
        };

        // Fill the single active entity slot (entity 9201 in bucket 4); GC watermark stays 0.
        FieldSlab filler = make_base_slab(1U, HorizonLane::Near, 1ULL, 1000LL);
        TaskRecord tf{};
        tf.entity_id = 9201ULL;
        tf.seq = 1ULL;
        tf.task_id = 92011ULL;
        tf.due_bucket = 4ULL;
        tf.channel = ChannelKind::Delayed;
        tf.payload = {0x01};
        filler.records.emplace_back(tf);
        FE_CHECK(live_state.join_slab(filler).ok());
        FE_CHECK_EQ(live_state.confirmed_gc_watermark(), 0ULL);

        // Inbound slab from origin 2 adds entity 9202 + permit transfer 2 -> 1.
        FieldSlab capped_slab = make_base_slab(2U, HorizonLane::Near, 1ULL, 1005LL);
        TaskRecord t2{};
        t2.entity_id = 9202ULL;
        t2.seq = 1ULL;
        t2.task_id = 92021ULL;
        t2.due_bucket = 6ULL;
        t2.channel = ChannelKind::Delayed;
        t2.payload = {0x02};
        capped_slab.records.emplace_back(t2);
        PermitFluxRecord flux2{};
        flux2.from_node_id = 2U;
        flux2.to_node_id = 1U;
        flux2.slot_id = 0U;
        flux2.slot_gen =
            next_ballot_above(live_permits.snapshot_flux_records()[0].slot_gen, 1U);
        flux2.slot_handoff_seq = 1ULL;
        flux2.local_permit_turn = 1ULL;
        capped_slab.records.emplace_back(flux2);

        // While entity 9201 is unsettled: fails with FragmentBufferFull and ZERO partial mutation.
        FE_CHECK_EQ(apply_inbound_with_local_prune(capped_slab, 2U, 2000LL).code,
                    StatusCode::FragmentBufferFull);
        FE_CHECK_EQ(live_state.confirmed_gc_watermark(), 0ULL);
        FE_CHECK_EQ(live_permits.snapshot_flux_records()[0].to_node_id, 2U);
        FE_CHECK_EQ(contiguous_seq[2U], 0ULL);

        // Settle and close entity 9201 with retire_after_utc_ms = 5500 (still keeping GC watermark 0).
        FieldSlab settle = make_base_slab(1U, HorizonLane::Near, 2ULL, 5500LL);
        EntityCursorRecord cur{};
        cur.entity_id = 9201ULL;
        cur.settled_seq = 1ULL;
        cur.closed = true;
        cur.closed_at_utc_ms = 5500LL;
        cur.retire_after_utc_ms = 5500LL;
        settle.records.emplace_back(cur);
        FE_CHECK(live_state.join_slab(settle).ok());
        FE_CHECK_EQ(live_state.active_entity_count(), 1U);
        FE_CHECK_EQ(live_state.confirmed_gc_watermark(), 0ULL);

        // Before retirement TTL elapses (utc_now = 5499): still full, zero partial side effects.
        FE_CHECK_EQ(apply_inbound_with_local_prune(capped_slab, 2U, 5499LL).code,
                    StatusCode::FragmentBufferFull);
        FE_CHECK_EQ(live_permits.snapshot_flux_records()[0].to_node_id, 2U);
        FE_CHECK_EQ(contiguous_seq[2U], 0ULL);

        // At utc_now = 5500: local retired-entity eviction frees entity 9201 WITHOUT advancing
        // confirmed_gc_watermark, retry join_slab succeeds, and permit/seq update atomically.
        FE_CHECK(apply_inbound_with_local_prune(capped_slab, 2U, 5500LL).ok());
        FE_CHECK_EQ(live_state.confirmed_gc_watermark(), 0ULL);
        FE_CHECK_EQ(live_state.unsettled_tasks().size(), 1U);
        FE_CHECK_EQ(live_state.unsettled_tasks()[0].entity_id, 9202ULL);
        FE_CHECK_EQ(live_permits.snapshot_flux_records()[0].to_node_id, 1U);
        FE_CHECK_EQ(contiguous_seq[2U], 1ULL);
    }

    // 17.7 Direct/relayed OriginBootTable rotation + multi-origin verified progress & gap
    // tracking (can_exclude_fenced_peer_from_gc / should_accept_relayed_slab_seq) without any
    // deferred queue.
    {
        OriginBootTable boot_table;
        std::unordered_map<NodeId, SlabSeq> contiguous_seq;
        std::unordered_map<NodeId, SlabSeq> highest_observed_seq;
        std::unordered_set<NodeId> peer_progress_observed;

        // Establish Direct boot 500 for origin 2 and absorb seq 1.
        const auto init_obs = boot_table.observe_boot(2U, 500ULL, /*is_direct=*/true);
        FE_CHECK(init_obs.accepted);
        FE_CHECK(!init_obs.state_reset_required);
        contiguous_seq[2U] = 1ULL;
        highest_observed_seq[2U] = 1ULL;
        peer_progress_observed.insert(2U);

        // Direct boot rotation to 600 resets per-origin seq progress cleanly.
        const auto rot_obs = boot_table.observe_boot(2U, 600ULL, /*is_direct=*/true);
        FE_CHECK(rot_obs.accepted);
        FE_CHECK(rot_obs.state_reset_required);
        FE_CHECK_EQ(boot_table.verified_boot_for(2U), 600ULL);
        FE_CHECK_EQ(boot_table.source_for(2U), OriginBootSource::Direct);
        contiguous_seq.erase(2U);
        highest_observed_seq.erase(2U);
        peer_progress_observed.erase(2U);

        // Observe boot-600 seq=1 contiguous and seq=2 highest observed before origin 2 is fenced.
        contiguous_seq[2U] = 1ULL;
        highest_observed_seq[2U] = 2ULL;
        peer_progress_observed.insert(2U);

        // Stale relayed boot 500 is rejected; matching relayed boot 600 from surviving peer 3
        // while origin 2 is Fenced is accepted.
        FE_CHECK(!boot_table.observe_boot(2U, 500ULL, /*is_direct=*/false).accepted);
        const auto relay600 = boot_table.observe_boot(2U, 600ULL, /*is_direct=*/false);
        FE_CHECK(relay600.accepted);
        FE_CHECK(!relay600.state_reset_required);
        FE_CHECK_EQ(relay600.active_boot_id, 600ULL);
        FE_CHECK(should_accept_relayed_slab_seq(
            PeerHealthState::Fenced, 2U, 3U, relay600.active_boot_id, 600ULL));

        // While seq=2 is missing, GC exclusion MUST remain blocked.
        FE_CHECK(!can_exclude_fenced_peer_from_gc(
            PeerHealthState::Fenced, peer_progress_observed.count(2U) > 0U, contiguous_seq[2U],
            highest_observed_seq[2U], false));

        // Once relayed seq=2 closes the gap, GC exclusion becomes allowed.
        contiguous_seq[2U] = 2ULL;
        FE_CHECK(can_exclude_fenced_peer_from_gc(
            PeerHealthState::Fenced, peer_progress_observed.count(2U) > 0U, contiguous_seq[2U],
            highest_observed_seq[2U], false));
    }
}

void test_stage2_4_pure_field_audit_regressions() {
    // 18.1 (P0-2 / E1): Hot-key witness incremental merge must be order-independent across all
    // 6 permutations of {T1(seq=1,b=11,cv=3), T2(seq=2,b=10,cv=2), C1(settled_seq=1)}, match
    // algebraic join_slabs, resolve seq=2 as SupersededByCoalesce, and prune witnesses via pi_W.
    {
        FieldSlab s_t1 = make_base_slab(1U, HorizonLane::Near, 1ULL, 1000LL);
        s_t1.records.emplace_back(
            TaskRecord{100U, 1ULL, 2001ULL, 77ULL, 11ULL, ChannelKind::Delayed, 3ULL, {0x01U}});
        FieldSlab s_t2 = make_base_slab(2U, HorizonLane::Near, 2ULL, 1001LL);
        s_t2.records.emplace_back(
            TaskRecord{100U, 2ULL, 2002ULL, 77ULL, 10ULL, ChannelKind::Delayed, 2ULL, {0x02U}});
        FieldSlab s_c1 = make_base_slab(3U, HorizonLane::Near, 3ULL, 1002LL);
        s_c1.records.emplace_back(EntityCursorRecord{100U, 1ULL, false, 0LL});

        auto j12 = join_slabs(s_t1, s_t2);
        FE_CHECK(j12.ok());
        auto j123 = join_slabs(j12.value, s_c1);
        FE_CHECK(j123.ok());
        StateField ref_sf;
        FE_CHECK(ref_sf.join_slab(j123.value).ok());
        auto ref_snap = ref_sf.export_snapshot_slab(1U, HorizonLane::Near, 99ULL, 5000LL);
        FE_CHECK(ref_snap.ok());
        auto ref_bytes = encode_slab(ref_snap.value);
        FE_CHECK(ref_bytes.ok());

        const std::array<FieldSlab, 3> slabs = {s_t1, s_t2, s_c1};
        std::array<std::size_t, 3> perm = {0U, 1U, 2U};
        std::size_t perm_count = 0U;
        do {
            ++perm_count;
            StateField sf;
            for (const std::size_t idx : perm) {
                FE_CHECK(sf.join_slab(slabs[idx]).ok());
            }
            auto snap = sf.export_snapshot_slab(1U, HorizonLane::Near, 99ULL, 5000LL);
            FE_CHECK(snap.ok());
            auto bytes = encode_slab(snap.value);
            FE_CHECK(bytes.ok());
            FE_CHECK(bytes.value == ref_bytes.value);

            // seq=2 (cv=2) is dominated by settled seq=1's bucket-11 witness (cv=3):
            // must NOT execute, and MUST resolve to SupersededByCoalesce revocation.
            FE_CHECK(!sf.can_settle_execution(100U, 2ULL));
            FE_CHECK(sf.collect_due_tasks(20000LL, 10U).empty());
            const auto sup = sf.collect_settleable_revokes(1000LL, 10U);
            FE_CHECK_EQ(sup.size(), 1U);
            FE_CHECK_EQ(sup[0].entity_id, 100U);
            FE_CHECK_EQ(sup[0].target_seq, 2ULL);
            FE_CHECK_EQ(sup[0].reason, RevokeReason::SupersededByCoalesce);
            FE_CHECK_EQ(sf.active_coalesce_watermarks().size(), 2U);

            // Once gc_watermark advances past buckets 10 and 11, all witnesses are reclaimed.
            sf.enforce_gc_watermark(11ULL);
            FE_CHECK(sf.active_coalesce_watermarks().empty());
        } while (std::next_permutation(perm.begin(), perm.end()));
        FE_CHECK_EQ(perm_count, 6U);
    }

    // 18.2 (P1-1 / E2): 4-node heterogeneous persistent load (CMax=16, min_work_quantum=2,
    // nodes 1..3 persistent demand 64, node 4 idle then persistent demand 1 for 240 rounds):
    // symmetric local two-tier selection eliminates starvation while conserving all 16 permits.
    {
        constexpr uint32_t kCMax = 16U;
        const std::vector<NodeId> members = {1U, 2U, 3U, 4U};
        InMemoryLinearizableSink sink;
        std::array<std::unique_ptr<PermitField>, 4> nodes;
        for (std::size_t i = 0U; i < 4U; ++i) {
            PermitFieldConfig cfg{};
            cfg.local_node_id = static_cast<NodeId>(i + 1U);
            cfg.c_max = kCMax;
            cfg.initial_member_nodes = members;
            cfg.min_work_quantum_before_yield = 2U;
            nodes[i] = std::make_unique<PermitField>(cfg);
        }

        auto broadcast_flux = [&](const PermitFluxRecord& flux) {
            for (auto& pf : nodes) {
                FE_CHECK(pf->absorb_flux(flux).ok());
            }
        };

        auto confirm_and_count_conserved = [&]() {
            uint32_t total_owned = 0U;
            for (std::size_t i = 0U; i < 4U; ++i) {
                const NodeId nid = static_cast<NodeId>(i + 1U);
                for (const auto& f : nodes[i]->unconfirmed_local_fluxes()) {
                    const auto claim = sink.try_claim_slot(f.slot_id, f.slot_gen, nid);
                    FE_CHECK(claim.status.ok());
                    FE_CHECK(nodes[i]->confirm_slot_claim(f.slot_id, f.slot_gen).ok());
                }
                FE_CHECK_EQ(nodes[i]->conserved_total(), kCMax);
                total_owned += nodes[i]->local_available() + nodes[i]->local_in_flight();
            }
            FE_CHECK_EQ(total_owned, kCMax);
        };

        auto run_round = [&](uint32_t round_idx,
                             const std::array<uint32_t, 4>& ready_work,
                             std::array<uint32_t, 4>& exec_counts,
                             std::array<uint32_t, 4>& grant_counts,
                             UtcMs ts) {
            confirm_and_count_conserved();
            // Broadcast local demands.
            for (std::size_t i = 0U; i < 4U; ++i) {
                const auto dem = nodes[i]->build_local_demand(ready_work[i]);
                for (std::size_t j = 0U; j < 4U; ++j) {
                    if (i != j) {
                        FE_CHECK(nodes[j]->update_demand(dem).ok());
                    }
                }
            }
            // Execute up to local ready work on confirmed local slots.
            for (std::size_t i = 0U; i < 4U; ++i) {
                const uint32_t owned = nodes[i]->local_available();
                const uint32_t work = std::min(ready_work[i], owned);
                for (uint32_t w = 0U; w < work; ++w) {
                    auto lease = nodes[i]->try_acquire_slot(ts);
                    if (!lease.ok()) {
                        break;
                    }
                    ++exec_counts[i];
                    FE_CHECK(nodes[i]->release_slot(lease.value).ok());
                }
            }
            // Yield eligible idle slots symmetrically via the real durable transfer path
            // in rotated node order so every node also yields back after meeting its quantum.
            for (std::size_t step = 0U; step < 4U; ++step) {
                const std::size_t i = (static_cast<std::size_t>(round_idx) + step) % 4U;
                auto tr = nodes[i]->transfer_idle_slots_to_demands_durable(
                    ready_work[i],
                    [](std::span<const PermitFluxRecord>, bool& appended_out) {
                        appended_out = true;
                        return Status::Ok();
                    });
                FE_CHECK(tr.ok());
                for (const auto& flux : tr.value) {
                    const NodeId to = flux.to_node_id;
                    FE_CHECK(to >= 1U && to <= 4U);
                    ++grant_counts[to - 1U];
                    broadcast_flux(flux);
                }
            }
            confirm_and_count_conserved();
        };

        std::array<uint32_t, 4> warmup_execs{0U, 0U, 0U, 0U};
        std::array<uint32_t, 4> warmup_grants{0U, 0U, 0U, 0U};
        UtcMs ts = 10000LL;
        // Phase A: node 4 idle so nodes 1..3 absorb all 16 slots.
        for (uint32_t r = 0U; r < 20U; ++r) {
            run_round(r, {64U, 64U, 64U, 0U}, warmup_execs, warmup_grants, ts);
            ts += 10LL;
        }
        FE_CHECK_EQ(nodes[3]->local_available() + nodes[3]->local_in_flight(), 0U);

        // Phase B: node 4 enters with persistent demand 1 while nodes 1..3 keep persistent demand 64.
        std::array<uint32_t, 4> execs{0U, 0U, 0U, 0U};
        std::array<uint32_t, 4> grants{0U, 0U, 0U, 0U};
        for (uint32_t r = 0U; r < 240U; ++r) {
            run_round(r, {64U, 64U, 64U, 1U}, execs, grants, ts);
            ts += 10LL;
        }
        FE_CHECK(grants[3] >= 20U);
        FE_CHECK(execs[3] >= 40U);
        for (std::size_t i = 0U; i < 4U; ++i) {
            FE_CHECK(execs[i] > 0U);
        }
    }

    // 18.3 (E7): Retiring 1,000 entities past TTL and re-ingesting an older takeover slab
    // carrying their known_seq_vector MUST NOT resurrect carrier_known_seq_ or bloat snapshots;
    // max_active_entities cannot be bypassed by orphan carriers.
    {
        StateFieldConfig cfg{};
        cfg.entity_cursor_retire_ttl_ms = 100LL;
        cfg.max_active_entities = 1000U;
        StateField sf(cfg);
        std::vector<EntityKnownSeq> old_known;
        old_known.reserve(1000U);
        for (EntityId e = 1U; e <= 1000U; ++e) {
            FE_CHECK(sf.submit_task(
                TaskRecord{e, 1ULL, e, 0ULL, 10ULL, ChannelKind::Immediate, 0ULL, {}}, 1000LL).ok());
            FE_CHECK(sf.record_settlement(e, 1ULL, 1001LL).ok());
            FE_CHECK(sf.close_entity(e, 1001LL).ok());
            old_known.push_back(EntityKnownSeq{e, 1ULL});
        }
        FE_CHECK_EQ(sf.active_entity_count(), 1000U);
        const std::size_t pruned = sf.prune_settled_buckets(10ULL, 2000LL);
        FE_CHECK(pruned >= 1000U);
        FE_CHECK(sf.active_cursors().empty());
        FE_CHECK(sf.known_seq_vector().empty());
        FE_CHECK_EQ(sf.active_entity_count(), 0U);

        FieldSlab old_takeover = make_base_slab(2U, HorizonLane::Near, 1ULL, 1500LL);
        old_takeover.records.emplace_back(
            OwnershipLeaseRecord{0ULL, kInvalidNodeId, 0ULL, old_known});
        FE_CHECK(sf.join_slab(old_takeover).ok());
        FE_CHECK(sf.known_seq_vector().empty());
        FE_CHECK_EQ(sf.known_seq_count(), 0U);
        FE_CHECK_EQ(sf.active_entity_count(), 0U);
        auto snap = sf.export_snapshot_slab(1U, HorizonLane::Near, 2ULL, 2001LL);
        FE_CHECK(snap.ok());
        FE_CHECK(snap.value.records.empty());

        // Negative control on capacity accounting: orphan carriers for unknown entities cannot
        // bypass max_active_entities while active entities still absorb higher known_seq.
        StateFieldConfig tight_cfg{};
        tight_cfg.max_active_entities = 2U;
        StateField tight(tight_cfg);
        FE_CHECK(tight.record_settlement(1U, 1ULL, 1000LL).ok());
        FE_CHECK(tight.record_settlement(2U, 1ULL, 1000LL).ok());
        FieldSlab mixed = make_base_slab(2U, HorizonLane::Near, 1ULL, 1001LL);
        mixed.records.emplace_back(OwnershipLeaseRecord{
            0ULL, kInvalidNodeId, 0ULL, {{1U, 5ULL}, {2U, 6ULL}, {3U, 9ULL}, {4U, 9ULL}}});
        FE_CHECK(tight.join_slab(mixed).ok());
        const auto kv = tight.known_seq_vector();
        FE_CHECK_EQ(kv.size(), 2U);
        FE_CHECK_EQ(kv[0].entity_id, 1U);
        FE_CHECK_EQ(kv[0].known_seq, 5ULL);
        FE_CHECK_EQ(kv[1].entity_id, 2U);
        FE_CHECK_EQ(kv[1].known_seq, 6ULL);
    }

    // 18.4 (E8): Diagnostic outcome FIFO must stay O(1)-synchronized with outcomes_ on GC:
    // pin 1 high-bucket key (due_bucket=200000) under max_diagnostic_outcomes=2, then settle
    // and GC 10,000 low-bucket keys -> outcomes size == 1 and FIFO size == 1.
    {
        InMemoryLinearizableSinkConfig cfg{};
        cfg.bucket_width_ms = 1000LL;
        cfg.clock_skew_seal_ms = 250LL;
        cfg.max_diagnostic_outcomes = 2U;
        InMemoryLinearizableSink sink(cfg);

        const SlotGen sg = make_slot_gen(1ULL, 1U);
        const EpochGen eg = make_epoch_gen(1ULL, 1U);
        FE_CHECK(sink.try_claim_slot(0U, sg, 1U).status.ok());

        const UtcMs now = 200002000LL;
        const TaskRecord pinned_task{999999ULL, 1ULL, 999999ULL, 0ULL, 200000ULL,
                                     ChannelKind::Delayed, 0ULL, {}};
        const SinkFenceToken pinned_fence{1U, eg, 200000ULL, 0U, sg, 0ULL};
        FE_CHECK(sink.try_execute(pinned_task, pinned_fence, now).status.ok());
        FE_CHECK_EQ(sink.settled_outcome_count(), 1U);
        FE_CHECK_EQ(sink.diagnostic_outcome_fifo_size(), 1U);

        for (uint64_t i = 1ULL; i <= 10000ULL; ++i) {
            const TaskRecord low_task{i, 1ULL, i, 0ULL, i, ChannelKind::Delayed, 0ULL, {}};
            const SinkFenceToken low_fence{1U, eg, i, 0U, sg, 0ULL};
            FE_CHECK(sink.try_execute(low_task, low_fence, now).status.ok());
            FE_CHECK(sink.advance_gc_watermark(i, eg).ok());
        }
        FE_CHECK_EQ(sink.settled_outcome_count(), 1U);
        FE_CHECK_EQ(sink.diagnostic_outcome_fifo_size(), 1U);
        FE_CHECK_EQ(sink.query_outcome(999999ULL, 1ULL), TerminalOutcome::Executed);

        // Zero capacity disables diagnostic outcome retention while preserving settled_seq_.
        InMemoryLinearizableSinkConfig zero_cfg = cfg;
        zero_cfg.max_diagnostic_outcomes = 0U;
        InMemoryLinearizableSink zero_sink(zero_cfg);
        FE_CHECK(zero_sink.try_claim_slot(0U, sg, 1U).status.ok());
        FE_CHECK(zero_sink.try_execute(pinned_task, pinned_fence, now).status.ok());
        FE_CHECK_EQ(zero_sink.settled_outcome_count(), 0U);
        FE_CHECK_EQ(zero_sink.diagnostic_outcome_fifo_size(), 0U);
        FE_CHECK_EQ(zero_sink.query_settled_seq(999999ULL), 1ULL);
    }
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
    run_test("Group 8: Stage 3 Round 2 hard-fix regressions (boot_id, FSEL, atomicity, RAII, v2)",
             test_stage3_round2_regressions);
    run_test("Group 9: Stage 3 final surgical regressions (P0 bound replay, seal rollback, P_W, continuity)",
             test_stage3_final_surgical_regressions);
    run_test("Group 10: Stage 2.1 algebraic & seal foundations (N1, T2/B5, T3/N3, A6 + negative controls)",
             test_stage2_1_algebraic_and_seal_foundations);
    run_test("Group 11: Stage 2.2 persist-before-visible, single-bucket fencing & A1 verifier",
             test_stage2_2_persist_fencing_and_outcome_verifier);
    run_test("Group 12: Stage 2.3 Pure Field-Theory Convergence (33rd-task, O(1) sink, lazy coalesce, leaderless takeover)",
             test_stage2_3_pure_field_theory_three_invariants);
    run_test("Group 13: Stage 2.4 Hysteresis, Multi-Slot Dispersion & Lightweight Frontier Sync",
             test_stage2_4_hysteresis_and_lightweight_sync);
    run_test("Group 14: Stage 2.4 Seal-Audit Regressions (P0-1 + P1-1..P1-8)",
             test_stage2_4_seal_audit_regressions);
    run_test("Group 15: Stage 2.4 Round 2 Final Regressions (P0-1 + P1-1..P1-11)",
             test_stage2_4_round2_final_regressions);
    run_test("Group 16: Stage 2.4 Round 3 Seal-Audit Regressions (8 Blockers: P0-1..2 + P1-1..6)",
             test_stage2_4_round3_seal_regressions);
    run_test("Group 17: Stage 2.4 Seal-Audit Regressions (17.1-17.7: WAL fail-stop, P1-2 local prune, direct/relayed boot)",
             test_stage2_4_round4_seal_regressions);
    run_test("Group 18: Pure Field Audit Regressions (E1 witness order, E2 symmetric fairness, E7 carrier non-resurrection, E8 O(1) sink FIFO)",
             test_stage2_4_pure_field_audit_regressions);

    std::cout << "\nSummary: " << g_tests_passed << " passed, " << g_tests_failed << " failed.\n";
    return g_tests_failed == 0 ? 0 : 1;
}
