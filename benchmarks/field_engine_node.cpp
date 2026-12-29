#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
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

volatile std::sig_atomic_t g_stop_requested = 0;

void handle_signal(int /*signum*/) noexcept {
    g_stop_requested = 1;
}

UtcMs now_utc_ms() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

int64_t now_mono_ms() noexcept {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

struct Endpoint {
    std::string ip{};
    uint16_t port{0};
    sockaddr_in addr{};
};

struct PeerEndpoint {
    NodeId node_id{kInvalidNodeId};
    Endpoint ep{};
};

bool parse_host_port(const std::string& input, Endpoint& out) {
    const std::size_t colon = input.rfind(':');
    if (colon == std::string::npos || colon == 0U || colon + 1U >= input.size()) {
        return false;
    }
    const std::string ip = input.substr(0U, colon);
    const std::string port_str = input.substr(colon + 1U);
    char* end_ptr = nullptr;
    errno = 0;
    const unsigned long parsed_port = std::strtoul(port_str.c_str(), &end_ptr, 10);
    if (errno != 0 || end_ptr == nullptr || *end_ptr != '\0' || parsed_port > 65535UL) {
        return false;
    }

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(static_cast<uint16_t>(parsed_port));
    if (::inet_pton(AF_INET, ip.c_str(), &sa.sin_addr) != 1) {
        return false;
    }

    out.ip = ip;
    out.port = static_cast<uint16_t>(parsed_port);
    out.addr = sa;
    return true;
}

bool parse_peer_spec(const std::string& input, PeerEndpoint& out) {
    const std::size_t first_colon = input.find(':');
    if (first_colon == std::string::npos || first_colon == 0U || first_colon + 1U >= input.size()) {
        return false;
    }
    const std::string id_str = input.substr(0U, first_colon);
    char* end_ptr = nullptr;
    errno = 0;
    const unsigned long parsed_id = std::strtoul(id_str.c_str(), &end_ptr, 10);
    if (errno != 0 || end_ptr == nullptr || *end_ptr != '\0' ||
        parsed_id == 0UL || parsed_id > static_cast<unsigned long>(kMaxBallotNodeId)) {
        return false;
    }
    Endpoint ep{};
    if (!parse_host_port(input.substr(first_colon + 1U), ep) || ep.port == 0U) {
        return false;
    }
    out.node_id = static_cast<NodeId>(parsed_id);
    out.ep = ep;
    return true;
}

bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty() || s[0] == '-') {
        return false;
    }
    char* end_ptr = nullptr;
    errno = 0;
    const unsigned long long v = std::strtoull(s.c_str(), &end_ptr, 10);
    if (errno != 0 || end_ptr == nullptr || *end_ptr != '\0') {
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

bool parse_i64(const std::string& s, int64_t& out) {
    if (s.empty()) {
        return false;
    }
    char* end_ptr = nullptr;
    errno = 0;
    const long long v = std::strtoll(s.c_str(), &end_ptr, 10);
    if (errno != 0 || end_ptr == nullptr || *end_ptr != '\0') {
        return false;
    }
    out = static_cast<int64_t>(v);
    return true;
}

bool set_nonblocking(int fd) {
    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return false;
    }
    return ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

void write_atomic_file(const std::string& path, const std::string& content) {
    if (path.empty()) {
        return;
    }
    const std::string tmp = path + ".tmp." + std::to_string(::getpid());
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            return;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
    }
    (void)::rename(tmp.c_str(), path.c_str());
}

std::array<uint8_t, 32U> derive_hmac_key(const std::string& passphrase) {
    const std::span<const uint8_t> bytes(
        reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size());
    return sha256(bytes);
}

bool ensure_directory(const std::string& dir) {
    struct stat st{};
    if (::stat(dir.c_str(), &st) == 0) {
        return S_ISDIR(st.st_mode);
    }
    return ::mkdir(dir.c_str(), 0755) == 0 || errno == EEXIST;
}

// ============================================================================
// Mode 1: Portable POSIX TCP LinearizableSink Server (--mode sink)
// ============================================================================

struct SinkServerOptions {
    std::string bind_addr{"127.0.0.1:19100"};
    std::string control_file{};
    std::string stats_out{};
    int64_t duration_sec{0};
    int64_t bucket_ms{250LL};
    bool bucket_ms_explicit{false};
};

struct SinkAuditEntry {
    uint64_t exec_success_count{0};
    uint64_t revoke_success_count{0};
    std::optional<OutcomeRecord> last_exec_record{};
    std::optional<OutcomeRecord> last_revoke_record{};
};

struct SinkAuditSummary {
    uint64_t unique_executed{0};
    uint64_t unique_revoked{0};
    uint64_t unique_settled{0};
};

SinkAuditSummary summarize_sink_audit(
    const std::unordered_map<EntitySeqKey, SinkAuditEntry, EntitySeqKeyHash>& audit_entries) {
    SinkAuditSummary s{};
    s.unique_settled = static_cast<uint64_t>(audit_entries.size());
    for (const auto& [k, e] : audit_entries) {
        (void)k;
        if (e.exec_success_count > 0ULL) {
            ++s.unique_executed;
        }
        if (e.revoke_success_count > 0ULL) {
            ++s.unique_revoked;
        }
    }
    return s;
}

struct SinkServerMetrics {
    uint64_t executed{0};
    uint64_t revoked{0};
    uint64_t dup_rejected{0};
    uint64_t stale_gen_rejected{0};
    uint64_t conflict_revoked{0};
    uint64_t conflict_executed{0};
    uint64_t other_rejected{0};
    uint64_t duplicate_execution_successes{0};
    uint64_t duplicate_revoke_successes{0};
    uint64_t dual_outcome_violations{0};
    uint64_t rpc_total{0};
};

struct SinkConn {
    int fd{-1};
    std::string read_buf{};
    std::string write_buf{};
};

std::string format_sink_stats_kv(
    const SinkServerMetrics& m,
    const SinkAuditSummary& audit,
    BucketId gc_wm) {
    std::ostringstream oss;
    oss << "executed=" << m.executed << '\n'
        << "revoked=" << m.revoked << '\n'
        << "unique_executed=" << audit.unique_executed << '\n'
        << "unique_revoked=" << audit.unique_revoked << '\n'
        << "unique_settled=" << audit.unique_settled << '\n'
        << "dup_rejected=" << m.dup_rejected << '\n'
        << "stale_gen_rejected=" << m.stale_gen_rejected << '\n'
        << "conflict_revoked=" << m.conflict_revoked << '\n'
        << "conflict_executed=" << m.conflict_executed << '\n'
        << "other_rejected=" << m.other_rejected << '\n'
        << "duplicate_execution_successes=" << m.duplicate_execution_successes << '\n'
        << "duplicate_revoke_successes=" << m.duplicate_revoke_successes << '\n'
        << "dual_outcome_violations=" << m.dual_outcome_violations << '\n'
        << "gc_watermark=" << gc_wm << '\n'
        << "rpc_total=" << m.rpc_total << '\n';
    return oss.str();
}

std::string handle_sink_command(
    const std::string& line,
    InMemoryLinearizableSink& sink,
    SinkServerMetrics& metrics,
    std::unordered_map<EntitySeqKey, SinkAuditEntry, EntitySeqKeyHash>& audit_entries,
    bool& shutdown_requested) {
    ++metrics.rpc_total;
    std::istringstream iss(line);
    std::string cmd;
    if (!(iss >> cmd)) {
        return "ERR empty\n";
    }

    auto audit_terminal = [&](EntityId eid, SeqNo seq, TerminalOutcome outcome) {
        if (outcome != TerminalOutcome::Executed && outcome != TerminalOutcome::Revoked) {
            return;
        }
        auto& entry = audit_entries[EntitySeqKey{eid, seq}];
        const auto rec = sink.query_outcome_record(eid, seq);
        if (outcome == TerminalOutcome::Executed) {
            if (entry.exec_success_count > 0ULL) {
                ++metrics.duplicate_execution_successes;
            }
            if (entry.exec_success_count == 0ULL && entry.revoke_success_count > 0ULL) {
                ++metrics.dual_outcome_violations;
            }
            if (rec.has_value()) {
                entry.last_exec_record = rec;
            }
            ++entry.exec_success_count;
        } else {
            if (entry.revoke_success_count > 0ULL) {
                ++metrics.duplicate_revoke_successes;
            }
            if (entry.revoke_success_count == 0ULL && entry.exec_success_count > 0ULL) {
                ++metrics.dual_outcome_violations;
            }
            if (rec.has_value()) {
                entry.last_revoke_record = rec;
            }
            ++entry.revoke_success_count;
        }
    };

    if (cmd == "CLAIM") {
        uint64_t slot_id = 0;
        uint64_t slot_gen = 0;
        uint64_t owner = 0;
        if (!(iss >> slot_id >> slot_gen >> owner)) {
            return "ERR bad_args\n";
        }
        const auto res = sink.try_claim_slot(
            static_cast<SlotId>(slot_id),
            static_cast<SlotGen>(slot_gen),
            static_cast<NodeId>(owner));
        std::ostringstream oss;
        oss << "OK " << static_cast<unsigned>(res.status.code) << ' '
            << res.observed_owner_node_id << ' '
            << res.observed_slot_gen << ' '
            << (res.slot_busy_in_flight ? 1 : 0) << '\n';
        return oss.str();
    }

    if (cmd == "EXEC") {
        uint64_t entity_id = 0;
        uint64_t seq = 0;
        uint64_t task_id = 0;
        uint64_t due_bucket = 0;
        uint64_t ckey = 0;
        uint64_t cver = 0;
        uint64_t channel = 0;
        uint64_t owner_id = 0;
        uint64_t owner_gen = 0;
        uint64_t bucket_id = 0;
        uint64_t slot_id = 0;
        uint64_t slot_gen = 0;
        int64_t ts_ms = 0;
        if (!(iss >> entity_id >> seq >> task_id >> due_bucket >> ckey >> cver >> channel >>
              owner_id >> owner_gen >> bucket_id >> slot_id >> slot_gen >> ts_ms)) {
            return "ERR bad_args\n";
        }
        TaskRecord task{};
        task.entity_id = entity_id;
        task.seq = seq;
        task.task_id = task_id;
        task.due_bucket = due_bucket;
        task.coalescing_key = ckey;
        task.coalesce_version = cver;
        task.channel = static_cast<ChannelKind>(channel);

        SinkFenceToken fence{};
        fence.owner_node_id = static_cast<NodeId>(owner_id);
        fence.owner_gen = owner_gen;
        fence.bucket_id = bucket_id;
        fence.permit_slot_id = static_cast<SlotId>(slot_id);
        fence.permit_slot_gen = slot_gen;

        const auto res = sink.try_execute(task, fence, ts_ms);
        if (res.status.ok()) {
            ++metrics.executed;
            audit_terminal(entity_id, seq, TerminalOutcome::Executed);
        } else if (res.status.code == StatusCode::AlreadySettled ||
                   res.status.code == StatusCode::ConflictExecuted) {
            ++metrics.dup_rejected;
        } else if (res.status.code == StatusCode::ConflictRevoked) {
            ++metrics.conflict_revoked;
        } else if (res.status.code == StatusCode::StaleGeneration) {
            ++metrics.stale_gen_rejected;
        } else {
            ++metrics.other_rejected;
        }
        std::ostringstream oss;
        oss << "OK " << static_cast<unsigned>(res.status.code) << ' '
            << static_cast<unsigned>(res.terminal_outcome) << ' '
            << res.observed_bucket_gen << ' '
            << res.observed_sink_gc_watermark << ' '
            << res.observed_slot_gen << ' '
            << res.observed_settled_seq << '\n';
        return oss.str();
    }

    if (cmd == "REVOKE") {
        uint64_t entity_id = 0;
        uint64_t target_seq = 0;
        uint64_t target_task_id = 0;
        uint64_t target_due_bucket = 0;
        int64_t revoked_at = 0;
        uint64_t reason = 0;
        uint64_t owner_id = 0;
        uint64_t owner_gen = 0;
        uint64_t bucket_id = 0;
        int64_t ts_ms = 0;
        if (!(iss >> entity_id >> target_seq >> target_task_id >> target_due_bucket >>
              revoked_at >> reason >> owner_id >> owner_gen >> bucket_id >> ts_ms)) {
            return "ERR bad_args\n";
        }
        RevokeTombstoneRecord rev{};
        rev.entity_id = entity_id;
        rev.target_seq = target_seq;
        rev.target_task_id = target_task_id;
        rev.target_due_bucket = target_due_bucket;
        rev.revoked_at_utc_ms = revoked_at;
        rev.reason = static_cast<RevokeReason>(reason);

        SinkFenceToken fence{};
        fence.owner_node_id = static_cast<NodeId>(owner_id);
        fence.owner_gen = owner_gen;
        fence.bucket_id = bucket_id;

        const auto res = sink.try_revoke(rev, fence, ts_ms);
        if (res.status.ok()) {
            ++metrics.revoked;
            audit_terminal(entity_id, target_seq, TerminalOutcome::Revoked);
        } else if (res.status.code == StatusCode::AlreadySettled ||
                   res.status.code == StatusCode::ConflictRevoked) {
            ++metrics.dup_rejected;
        } else if (res.status.code == StatusCode::ConflictExecuted) {
            ++metrics.conflict_executed;
        } else if (res.status.code == StatusCode::StaleGeneration) {
            ++metrics.stale_gen_rejected;
        } else {
            ++metrics.other_rejected;
        }
        std::ostringstream oss;
        oss << "OK " << static_cast<unsigned>(res.status.code) << ' '
            << static_cast<unsigned>(res.terminal_outcome) << ' '
            << res.observed_bucket_gen << ' '
            << res.observed_sink_gc_watermark << ' '
            << res.observed_slot_gen << ' '
            << res.observed_settled_seq << '\n';
        return oss.str();
    }

    if (cmd == "FENCE") {
        uint64_t bucket_id = 0;
        uint64_t new_gen = 0;
        if (!(iss >> bucket_id >> new_gen)) {
            return "ERR bad_args\n";
        }
        const Status st = sink.fence_bucket(bucket_id, new_gen);
        const auto qgen = sink.query_bucket_gen(bucket_id);
        return "OK " + std::to_string(static_cast<unsigned>(st.code)) + " " +
               std::to_string(qgen.ok() ? qgen.value : 0ULL) + "\n";
    }

    if (cmd == "ADVANCE_GC") {
        uint64_t wm = 0;
        uint64_t owner_gen = 0;
        if (!(iss >> wm >> owner_gen)) {
            return "ERR bad_args\n";
        }
        const Status st = sink.advance_gc_watermark(wm, owner_gen);
        return "OK " + std::to_string(static_cast<unsigned>(st.code)) + "\n";
    }

    if (cmd == "QUERY_GC") {
        const auto res = sink.query_gc_watermark();
        return "OK " + std::to_string(static_cast<unsigned>(res.status.code)) + " " +
               std::to_string(res.value) + "\n";
    }

    if (cmd == "QUERY_BUCKET") {
        uint64_t bucket_id = 0;
        if (!(iss >> bucket_id)) {
            return "ERR bad_args\n";
        }
        const auto res = sink.query_bucket_gen(bucket_id);
        return "OK " + std::to_string(static_cast<unsigned>(res.status.code)) + " " +
               std::to_string(res.value) + "\n";
    }

    if (cmd == "QUERY_SLOT") {
        uint64_t slot_id = 0;
        if (!(iss >> slot_id)) {
            return "ERR bad_args\n";
        }
        const auto res = sink.query_slot_state(static_cast<SlotId>(slot_id));
        std::ostringstream oss;
        oss << "OK " << static_cast<unsigned>(res.status.code) << ' '
            << res.value.owner_node_id << ' '
            << res.value.slot_gen << ' '
            << (res.value.in_flight_task.has_value() ? 1 : 0) << '\n';
        return oss.str();
    }

    if (cmd == "STATS") {
        const auto gc = sink.query_gc_watermark();
        const SinkAuditSummary audit = summarize_sink_audit(audit_entries);
        std::ostringstream oss;
        oss << "OK executed=" << metrics.executed
            << " revoked=" << metrics.revoked
            << " unique_executed=" << audit.unique_executed
            << " unique_revoked=" << audit.unique_revoked
            << " unique_settled=" << audit.unique_settled
            << " dup_rejected=" << metrics.dup_rejected
            << " stale_gen_rejected=" << metrics.stale_gen_rejected
            << " conflict_revoked=" << metrics.conflict_revoked
            << " conflict_executed=" << metrics.conflict_executed
            << " duplicate_execution_successes=" << metrics.duplicate_execution_successes
            << " duplicate_revoke_successes=" << metrics.duplicate_revoke_successes
            << " dual_outcome_violations=" << metrics.dual_outcome_violations
            << " gc_watermark=" << gc.value << '\n';
        return oss.str();
    }

    if (cmd == "SETTLED_KEYS") {
        std::vector<EntitySeqKey> keys;
        keys.reserve(audit_entries.size());
        for (const auto& [k, e] : audit_entries) {
            if (e.exec_success_count > 0ULL || e.revoke_success_count > 0ULL) {
                keys.push_back(k);
            }
        }
        std::sort(keys.begin(), keys.end(), [](const EntitySeqKey& a, const EntitySeqKey& b) {
            if (a.entity_id != b.entity_id) {
                return a.entity_id < b.entity_id;
            }
            return a.seq < b.seq;
        });
        std::ostringstream oss;
        oss << "OK " << keys.size();
        for (const auto& k : keys) {
            oss << ' ' << k.entity_id << ':' << k.seq;
        }
        oss << '\n';
        return oss.str();
    }

    if (cmd == "SETTLED_OUTCOMES") {
        // One entry per successful terminal outcome; a dual outcome shows as two entries.
        struct OutcomeLine {
            EntitySeqKey key{};
            char outcome{'?'};
        };
        std::vector<OutcomeLine> lines;
        lines.reserve(audit_entries.size());
        for (const auto& [k, e] : audit_entries) {
            if (e.exec_success_count > 0ULL) {
                lines.push_back(OutcomeLine{k, 'E'});
            }
            if (e.revoke_success_count > 0ULL) {
                lines.push_back(OutcomeLine{k, 'R'});
            }
        }
        std::sort(lines.begin(), lines.end(), [](const OutcomeLine& a, const OutcomeLine& b) {
            if (a.key.entity_id != b.key.entity_id) {
                return a.key.entity_id < b.key.entity_id;
            }
            if (a.key.seq != b.key.seq) {
                return a.key.seq < b.key.seq;
            }
            return a.outcome < b.outcome;
        });
        std::ostringstream oss;
        oss << "OK " << lines.size();
        for (const auto& l : lines) {
            std::optional<OutcomeRecord> rec = sink.query_outcome_record(l.key.entity_id, l.key.seq);
            if (!rec.has_value()) {
                const auto ait = audit_entries.find(l.key);
                if (ait != audit_entries.end()) {
                    rec = (l.outcome == 'E') ? ait->second.last_exec_record
                                             : ait->second.last_revoke_record;
                }
            }
            const BucketId due = rec.has_value() ? rec->due_bucket : 0ULL;
            const UtcMs settled_at = rec.has_value() ? rec->settled_at_utc_ms : 0LL;
            const uint64_t order = rec.has_value() ? rec->settle_order : 0ULL;
            char kind = '-';
            if (l.outcome == 'R') {
                kind = rec.has_value() && rec->revoke_reason == RevokeReason::SupersededByCoalesce
                           ? 'C'
                           : 'X';
            }
            oss << ' ' << l.key.entity_id << ':' << l.key.seq << ':' << l.outcome << ':' << due
                << ':' << settled_at << ':' << order << ':' << kind;
        }
        oss << '\n';
        return oss.str();
    }

    if (cmd == "SINK_ACTIVITY") {
        std::ostringstream oss;
        oss << "OK max_concurrent_active=" << sink.max_concurrent_active()
            << " active=" << sink.active_execution_count() << '\n';
        return oss.str();
    }

    if (cmd == "SHUTDOWN") {
        shutdown_requested = true;
        return "OK 0\n";
    }

    return "ERR unknown_cmd\n";
}

int run_sink_mode(const SinkServerOptions& opts) {
    Endpoint bind_ep{};
    if (!parse_host_port(opts.bind_addr, bind_ep)) {
        std::cerr << "Invalid --bind address: " << opts.bind_addr << '\n';
        return 2;
    }

    const int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        std::perror("socket");
        return 1;
    }
    int one = 1;
    (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (!set_nonblocking(listen_fd)) {
        ::close(listen_fd);
        return 1;
    }

    if (::bind(listen_fd, reinterpret_cast<const sockaddr*>(&bind_ep.addr),
               sizeof(bind_ep.addr)) != 0) {
        std::perror("bind");
        ::close(listen_fd);
        return 1;
    }
    if (::listen(listen_fd, 64) != 0) {
        std::perror("listen");
        ::close(listen_fd);
        return 1;
    }

    sockaddr_in actual_addr{};
    socklen_t actual_len = sizeof(actual_addr);
    if (::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&actual_addr), &actual_len) == 0) {
        bind_ep.port = ntohs(actual_addr.sin_port);
    }

    if (!opts.control_file.empty()) {
        write_atomic_file(
            opts.control_file,
            "READY " + bind_ep.ip + ":" + std::to_string(bind_ep.port) + "\n");
    }

    int64_t active_bucket_ms = opts.bucket_ms;
    bool sink_locked = opts.bucket_ms_explicit;
    auto sink = std::make_unique<InMemoryLinearizableSink>(
        InMemoryLinearizableSinkConfig{active_bucket_ms, kDefaultClockSkewSealMs});
    SinkServerMetrics metrics{};
    std::unordered_map<EntitySeqKey, SinkAuditEntry, EntitySeqKeyHash> audit_entries;
    std::vector<SinkConn> conns;
    bool shutdown_requested = false;
    const int64_t start_ms = now_mono_ms();

    while (g_stop_requested == 0 && !shutdown_requested) {
        if (opts.duration_sec > 0 && (now_mono_ms() - start_ms) >= opts.duration_sec * 1000LL) {
            break;
        }

        std::vector<pollfd> pfds;
        pfds.reserve(1U + conns.size());
        pfds.push_back(pollfd{listen_fd, POLLIN, 0});
        for (const auto& c : conns) {
            short events = POLLIN;
            if (!c.write_buf.empty()) {
                events = static_cast<short>(events | POLLOUT);
            }
            pfds.push_back(pollfd{c.fd, events, 0});
        }

        const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), 50);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            for (;;) {
                sockaddr_in peer_sa{};
                socklen_t peer_len = sizeof(peer_sa);
                const int cfd = ::accept(listen_fd, reinterpret_cast<sockaddr*>(&peer_sa), &peer_len);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        break;
                    }
                    break;
                }
                (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                if (!set_nonblocking(cfd)) {
                    ::close(cfd);
                    continue;
                }
                conns.push_back(SinkConn{cfd, {}, {}});
            }
        }

        const std::size_t existing_count = pfds.size() - 1U;
        for (std::size_t idx = 0U; idx < existing_count; ++idx) {
            const short rev = pfds[idx + 1U].revents;
            if (rev == 0) {
                continue;
            }
            auto& conn = conns[idx];
            bool close_conn = false;

            if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && (rev & POLLIN) == 0) {
                close_conn = true;
            }

            if (!close_conn && (rev & POLLIN) != 0) {
                char tmp[4096];
                for (;;) {
                    const ssize_t n = ::recv(conn.fd, tmp, sizeof(tmp), 0);
                    if (n > 0) {
                        conn.read_buf.append(tmp, static_cast<std::size_t>(n));
                    } else if (n == 0) {
                        close_conn = true;
                        break;
                    } else {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        }
                        if (errno == EINTR) {
                            continue;
                        }
                        close_conn = true;
                        break;
                    }
                }
                std::size_t nl = std::string::npos;
                while ((nl = conn.read_buf.find('\n')) != std::string::npos) {
                    std::string line = conn.read_buf.substr(0U, nl);
                    conn.read_buf.erase(0U, nl + 1U);
                    if (!line.empty() && line.back() == '\r') {
                        line.pop_back();
                    }
                    if (!line.empty()) {
                        if (line.rfind("CONFIG_BUCKET_MS ", 0U) == 0U) {
                            ++metrics.rpc_total;
                            std::istringstream ciss(line);
                            std::string ccmd;
                            int64_t req_ms = 0LL;
                            if (!(ciss >> ccmd >> req_ms) || req_ms <= 0LL) {
                                conn.write_buf += "ERR bad_args\n";
                            } else if (req_ms == active_bucket_ms) {
                                sink_locked = true;
                                conn.write_buf += "OK 0\n";
                            } else if (!sink_locked) {
                                active_bucket_ms = req_ms;
                                sink_locked = true;
                                sink = std::make_unique<InMemoryLinearizableSink>(
                                    InMemoryLinearizableSinkConfig{active_bucket_ms,
                                                                   kDefaultClockSkewSealMs});
                                conn.write_buf += "OK 0\n";
                            } else {
                                conn.write_buf +=
                                    "OK " +
                                    std::to_string(
                                        static_cast<unsigned>(StatusCode::InvalidArgument)) +
                                    "\n";
                            }
                        } else {
                            if (line.rfind("CLAIM ", 0U) == 0U ||
                                line.rfind("EXEC ", 0U) == 0U ||
                                line.rfind("REVOKE ", 0U) == 0U ||
                                line.rfind("FENCE ", 0U) == 0U ||
                                line.rfind("ADVANCE_GC ", 0U) == 0U) {
                                sink_locked = true;
                            }
                            conn.write_buf += handle_sink_command(
                                line, *sink, metrics, audit_entries, shutdown_requested);
                        }
                    }
                }
            }

            if (!close_conn && !conn.write_buf.empty()) {
                while (!conn.write_buf.empty()) {
                    const ssize_t n = ::send(conn.fd, conn.write_buf.data(), conn.write_buf.size(), 0);
                    if (n > 0) {
                        conn.write_buf.erase(0U, static_cast<std::size_t>(n));
                    } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else {
                        close_conn = true;
                        break;
                    }
                }
            }

            if (close_conn) {
                ::close(conn.fd);
                conn.fd = -1;
            }
        }

        conns.erase(
            std::remove_if(conns.begin(), conns.end(),
                           [](const SinkConn& c) { return c.fd < 0; }),
            conns.end());
    }

    for (auto& c : conns) {
        if (c.fd >= 0) {
            if (!c.write_buf.empty()) {
                (void)::send(c.fd, c.write_buf.data(), c.write_buf.size(), 0);
            }
            ::close(c.fd);
        }
    }
    ::close(listen_fd);

    const auto gc_res = sink->query_gc_watermark();
    const SinkAuditSummary final_audit = summarize_sink_audit(audit_entries);
    const std::string summary = format_sink_stats_kv(metrics, final_audit, gc_res.value);
    if (!opts.stats_out.empty()) {
        write_atomic_file(opts.stats_out, summary);
    }
    std::cout << summary;
    std::cout.flush();
    return 0;
}

// ============================================================================
// TCP Client for LinearizableSink RPC
// ============================================================================

class SinkRpcClient {
public:
    explicit SinkRpcClient(Endpoint ep) : ep_(std::move(ep)) {}
    ~SinkRpcClient() { close_conn(); }

    SinkRpcClient(const SinkRpcClient&) = delete;
    SinkRpcClient& operator=(const SinkRpcClient&) = delete;

    bool ensure_connected(int timeout_ms = 2000) {
        if (fd_ >= 0) {
            return true;
        }
        const int64_t deadline = now_mono_ms() + timeout_ms;
        while (now_mono_ms() <= deadline && g_stop_requested == 0) {
            const int s = ::socket(AF_INET, SOCK_STREAM, 0);
            if (s < 0) {
                return false;
            }
            int one = 1;
            (void)::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            if (::connect(s, reinterpret_cast<const sockaddr*>(&ep_.addr), sizeof(ep_.addr)) == 0) {
                fd_ = s;
                read_buf_.clear();
                return true;
            }
            ::close(s);
            ::usleep(25000);
        }
        return false;
    }

    bool request(const std::string& line, std::string& reply, int timeout_ms = 2000) {
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (!ensure_connected(timeout_ms)) {
                return false;
            }
            std::string wire = line;
            if (wire.empty() || wire.back() != '\n') {
                wire.push_back('\n');
            }
            if (!send_all(wire)) {
                close_conn();
                continue;
            }
            if (!read_line(reply, timeout_ms)) {
                close_conn();
                continue;
            }
            return true;
        }
        return false;
    }

    bool configure_bucket_ms(int64_t bucket_ms) {
        std::string rep;
        if (!request("CONFIG_BUCKET_MS " + std::to_string(bucket_ms), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        return static_cast<bool>(iss >> ok_tok >> code) && ok_tok == "OK" && code == 0U;
    }

    bool query_gc_watermark(BucketId& out_wm) {
        std::string rep;
        if (!request("QUERY_GC", rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        uint64_t wm = 0;
        if (!(iss >> ok_tok >> code >> wm) || ok_tok != "OK" || code != 0U) {
            return false;
        }
        out_wm = wm;
        return true;
    }

    bool advance_gc(BucketId new_watermark, EpochGen owner_gen, StatusCode& out_code) {
        std::ostringstream oss;
        oss << "ADVANCE_GC " << new_watermark << ' ' << owner_gen;
        std::string rep;
        if (!request(oss.str(), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        if (!(iss >> ok_tok >> code) || ok_tok != "OK") {
            return false;
        }
        out_code = static_cast<StatusCode>(code);
        return true;
    }

    bool claim_slot(SlotId slot_id, SlotGen slot_gen, NodeId owner,
                    StatusCode& out_code, NodeId& obs_owner, SlotGen& obs_gen) {
        std::ostringstream oss;
        oss << "CLAIM " << slot_id << ' ' << slot_gen << ' ' << owner;
        std::string rep;
        if (!request(oss.str(), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        uint64_t o_owner = 0;
        uint64_t o_gen = 0;
        int busy = 0;
        if (!(iss >> ok_tok >> code >> o_owner >> o_gen >> busy) || ok_tok != "OK") {
            return false;
        }
        out_code = static_cast<StatusCode>(code);
        obs_owner = static_cast<NodeId>(o_owner);
        obs_gen = o_gen;
        return true;
    }

    bool execute_task(const TaskRecord& task, const SinkFenceToken& fence, UtcMs ts_ms,
                      SinkArbitrationResult& out_res) {
        std::ostringstream oss;
        oss << "EXEC " << task.entity_id << ' ' << task.seq << ' ' << task.task_id << ' '
            << task.due_bucket << ' ' << task.coalescing_key << ' ' << task.coalesce_version << ' '
            << static_cast<unsigned>(task.channel) << ' '
            << fence.owner_node_id << ' ' << fence.owner_gen << ' ' << fence.bucket_id << ' '
            << fence.permit_slot_id << ' ' << fence.permit_slot_gen << ' ' << ts_ms;
        std::string rep;
        if (!request(oss.str(), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        unsigned outcome = 0;
        if (!(iss >> ok_tok >> code >> outcome >> out_res.observed_bucket_gen >>
              out_res.observed_sink_gc_watermark >> out_res.observed_slot_gen >>
              out_res.observed_settled_seq) || ok_tok != "OK") {
            return false;
        }
        out_res.status = Status{static_cast<StatusCode>(code)};
        out_res.terminal_outcome = static_cast<TerminalOutcome>(outcome);
        return true;
    }

    bool revoke_task(const RevokeTombstoneRecord& rev, const SinkFenceToken& fence, UtcMs ts_ms,
                     SinkArbitrationResult& out_res) {
        std::ostringstream oss;
        oss << "REVOKE " << rev.entity_id << ' ' << rev.target_seq << ' ' << rev.target_task_id << ' '
            << rev.target_due_bucket << ' ' << rev.revoked_at_utc_ms << ' '
            << static_cast<unsigned>(rev.reason) << ' '
            << fence.owner_node_id << ' ' << fence.owner_gen << ' ' << fence.bucket_id << ' ' << ts_ms;
        std::string rep;
        if (!request(oss.str(), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        unsigned outcome = 0;
        if (!(iss >> ok_tok >> code >> outcome >> out_res.observed_bucket_gen >>
              out_res.observed_sink_gc_watermark >> out_res.observed_slot_gen >>
              out_res.observed_settled_seq) || ok_tok != "OK") {
            return false;
        }
        out_res.status = Status{static_cast<StatusCode>(code)};
        out_res.terminal_outcome = static_cast<TerminalOutcome>(outcome);
        return true;
    }

    bool fence_bucket(BucketId bucket_id, EpochGen new_gen, StatusCode& out_code,
                      EpochGen* out_observed_gen = nullptr) {
        std::ostringstream oss;
        oss << "FENCE " << bucket_id << ' ' << new_gen;
        std::string rep;
        if (!request(oss.str(), rep)) {
            return false;
        }
        std::istringstream iss(rep);
        std::string ok_tok;
        unsigned code = 0;
        EpochGen observed_gen = 0ULL;
        if (!(iss >> ok_tok >> code) || ok_tok != "OK") {
            return false;
        }
        if (iss >> observed_gen) {
            if (out_observed_gen != nullptr) {
                *out_observed_gen = observed_gen;
            }
        }
        out_code = static_cast<StatusCode>(code);
        return true;
    }

private:
    void close_conn() {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        read_buf_.clear();
    }

    bool send_all(const std::string& data) {
        std::size_t off = 0U;
        while (off < data.size()) {
            const ssize_t n = ::send(fd_, data.data() + off, data.size() - off, 0);
            if (n > 0) {
                off += static_cast<std::size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                return false;
            }
        }
        return true;
    }

    bool read_line(std::string& out, int timeout_ms) {
        const int64_t deadline = now_mono_ms() + timeout_ms;
        for (;;) {
            const std::size_t nl = read_buf_.find('\n');
            if (nl != std::string::npos) {
                out = read_buf_.substr(0U, nl);
                read_buf_.erase(0U, nl + 1U);
                return true;
            }
            const int64_t rem = deadline - now_mono_ms();
            if (rem <= 0) {
                return false;
            }
            pollfd pfd{fd_, POLLIN, 0};
            const int pr = ::poll(&pfd, 1U, static_cast<int>(rem));
            if (pr <= 0) {
                if (pr < 0 && errno == EINTR) {
                    continue;
                }
                return false;
            }
            char tmp[2048];
            const ssize_t n = ::recv(fd_, tmp, sizeof(tmp), 0);
            if (n > 0) {
                read_buf_.append(tmp, static_cast<std::size_t>(n));
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                return false;
            }
        }
    }

    Endpoint ep_{};
    int fd_{-1};
    std::string read_buf_{};
};

// ============================================================================
// Mode 2: Real POSIX UDP/TCP Cluster Node (--mode node)
// ============================================================================

enum class PeerTransportMode : uint8_t {
    Udp = 0,
    Tcp = 1,
};

struct NodeOptions {
    NodeId node_id{0};
    std::string bind_addr{};
    std::vector<PeerEndpoint> peers{};
    std::string sink_addr{"127.0.0.1:19100"};
    std::string storage_dir{};
    bool in_memory{false};
    PeerTransportMode transport{PeerTransportMode::Udp};
    std::size_t mtu{1200U};
    std::string hmac_key{"field-engine-default-test-key"};
    uint64_t tasks{0};
    uint64_t entities{16};
    uint64_t entity_offset{0};
    uint32_t revoke_pct{0};
    uint32_t drop_pct{0};
    int64_t duration_sec{5};
    std::string stats_out{};
    std::string ready_file{};
    bool bootstrap_initial{false};
    uint32_t c_max{16U};
    int64_t bucket_ms{250LL};
    int64_t delay_ms{400LL};
    uint64_t boot_id{0};
};

struct BoundedOriginSlabCache {
    static constexpr std::size_t kMaxSlabsPerOrigin = 256U;
    static constexpr std::size_t kMaxTotalBytes = 4U * 1024U * 1024U;
    std::map<NodeId, std::map<SlabSeq, std::pair<FieldSlab, std::size_t>>> by_origin{};
    std::unordered_map<NodeId, uint64_t> origin_boot{};
    std::size_t total_bytes{0U};

    static std::size_t estimate_bytes(const FieldSlab& s) noexcept {
        std::size_t bytes = sizeof(FieldSlabHeader) + s.records.size() * sizeof(SlabRecord);
        for (const auto& rec : s.records) {
            if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                bytes += t->payload.size();
            } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
                bytes += l->known_seq_vector.size() * sizeof(EntityKnownSeq);
            }
        }
        return bytes;
    }

    void put(const FieldSlab& slab, uint64_t boot_id = 0ULL) {
        if (slab.header.origin_node_id == kInvalidNodeId || slab.header.slab_seq == 0ULL) return;
        const NodeId origin = slab.header.origin_node_id;
        if (boot_id != 0ULL) {
            auto bit = origin_boot.find(origin);
            if (bit != origin_boot.end()) {
                if (boot_id < bit->second) {
                    return;
                }
                if (boot_id > bit->second) {
                    clear_origin(origin);
                    origin_boot[origin] = boot_id;
                }
            } else {
                origin_boot.emplace(origin, boot_id);
            }
        }
        const std::size_t est = estimate_bytes(slab);
        if (est > kMaxTotalBytes) return;
        auto& om = by_origin[origin];
        if (om.find(slab.header.slab_seq) != om.end()) return;
        om.emplace(slab.header.slab_seq, std::make_pair(slab, est));
        total_bytes += est;
        while (om.size() > kMaxSlabsPerOrigin) {
            total_bytes -= om.begin()->second.second;
            om.erase(om.begin());
        }
        while (total_bytes > kMaxTotalBytes) {
            auto victim = by_origin.end();
            for (auto it = by_origin.begin(); it != by_origin.end(); ++it) {
                if (!it->second.empty() &&
                    (victim == by_origin.end() || it->second.size() > victim->second.size())) {
                    victim = it;
                }
            }
            if (victim == by_origin.end()) break;
            total_bytes -= victim->second.begin()->second.second;
            victim->second.erase(victim->second.begin());
        }
    }

    void clear_origin(NodeId origin) {
        if (const auto it = by_origin.find(origin); it != by_origin.end()) {
            for (const auto& [seq, e] : it->second) { (void)seq; total_bytes -= e.second; }
            by_origin.erase(it);
        }
        origin_boot.erase(origin);
    }

    void clear_all() {
        by_origin.clear();
        origin_boot.clear();
        total_bytes = 0U;
    }

    uint64_t boot_for(NodeId origin) const {
        const auto bit = origin_boot.find(origin);
        return (bit != origin_boot.end()) ? bit->second : 0ULL;
    }

    std::vector<FieldSlab> range(NodeId origin, uint64_t expected_boot_id, SlabSeq from_seq,
                                 uint32_t max_count, bool& evicted_gap) const {
        evicted_gap = false;
        std::vector<FieldSlab> out;
        if (expected_boot_id != 0ULL) {
            const auto bit = origin_boot.find(origin);
            if (bit == origin_boot.end() || bit->second != expected_boot_id) {
                return out;
            }
        }
        const auto oit = by_origin.find(origin);
        if (oit == by_origin.end() || oit->second.empty() || max_count == 0U) return out;
        if (from_seq < oit->second.begin()->first) { evicted_gap = true; return out; }
        for (auto it = oit->second.lower_bound(from_seq);
             it != oit->second.end() && out.size() < max_count; ++it) {
            out.push_back(it->second.first);
        }
        return out;
    }
};

struct NodeMetrics {
    bool started_as_cold_observer{false};
    bool observer_bootstrap_completed{false};
    bool observer_full_snapshot_verified{false};
    int64_t observer_bootstrap_ms{-1};
    uint64_t observer_writes_blocked{0};
    uint64_t observer_unguarded_writes{0};
    uint64_t observer_partial_slabs_skipped{0};
    bool recovered_from_disk{false};
    uint64_t recovered_slabs{0};
    uint64_t tasks_injected{0};
    uint64_t revokes_injected{0};
    uint64_t local_executed{0};
    uint64_t local_revoked{0};
    uint64_t stale_gen_seen{0};
    uint64_t udp_tx_frames{0};
    uint64_t udp_tx_fragmented_slabs{0};
    uint64_t udp_rx_frames{0};
    uint64_t udp_rx_fragmented_frames{0};
    uint64_t udp_slabs_reassembled{0};
    uint64_t udp_dropped_sim{0};
    uint64_t udp_auth_failures{0};
    uint64_t udp_replays{0};
    uint64_t peers_fenced{0};
    uint64_t fence_takeover_retries{0};
    uint64_t frontier_hb_tx{0};
    uint64_t frontier_hb_rx{0};
    uint64_t slab_pull_req_tx{0};
    uint64_t slab_pull_req_rx{0};
    uint64_t slab_pull_resp_tx{0};
    uint64_t recovery_sync_req_tx{0};
    uint64_t recovery_sync_snap_rx{0};
    uint64_t permit_flux_tx{0};
    uint64_t permit_flux_rx{0};
    uint64_t gc_watermarks_advanced{0};
};

uint16_t read_u16_le_raw(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8U));
}

uint32_t read_u32_be_raw(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24U) |
           (static_cast<uint32_t>(p[1]) << 16U) |
           (static_cast<uint32_t>(p[2]) << 8U) |
           static_cast<uint32_t>(p[3]);
}

void write_u32_be_raw(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

void absorb_observed_slot_owner(PermitField& permits, NodeId local_node_id,
                                SlotId slot_id, SlotGen obs_gen) {
    if (obs_gen == 0ULL) return;
    const NodeId obs_owner = ballot_owner(obs_gen);
    if (!is_valid_ballot_node_id(obs_owner) || !is_valid_ballot_node_id(local_node_id)) return;
    (void)permits.absorb_flux(
        PermitFluxRecord{local_node_id, obs_owner, slot_id, obs_gen, 0ULL, 0ULL});
}

void claim_local_slots(PermitField& permits, SinkRpcClient& sink_client,
                       NodeId local_node_id, bool only_unconfirmed) {
    const auto fluxes = only_unconfirmed ? permits.unconfirmed_local_fluxes()
                                         : permits.snapshot_flux_records();
    for (const auto& f : fluxes) {
        if (f.to_node_id != local_node_id) continue;
        StatusCode code = StatusCode::IoError;
        NodeId obs_owner = kInvalidNodeId;
        SlotGen obs_gen = 0ULL;
        if (sink_client.claim_slot(f.slot_id, f.slot_gen, local_node_id, code, obs_owner, obs_gen)) {
            if (code == StatusCode::Ok) {
                (void)permits.confirm_slot_claim(f.slot_id, f.slot_gen);
            } else if ((code == StatusCode::StaleGeneration ||
                        code == StatusCode::SlotClaimConflict) && obs_gen > 0ULL) {
                absorb_observed_slot_owner(permits, local_node_id, f.slot_id, obs_gen);
            }
        }
    }
}

const PeerEndpoint* find_peer_endpoint(const std::vector<PeerEndpoint>& peers, NodeId id) noexcept {
    for (const auto& peer : peers) {
        if (peer.node_id == id) return &peer;
    }
    return nullptr;
}

struct ReceivedPeerFrame {
    std::vector<uint8_t> bytes{};
    sockaddr_in udp_src{};
    bool has_udp_src{false};
};

// Symmetric non-blocking peer mesh transport supporting UDP datagrams (default) and
// unidirectional-channel length-prefixed TCP (zero node-ID tie-breaking, bounded pools/queues).
class PeerMeshTransport {
public:
    static constexpr uint32_t kMinTcpFrameLen = static_cast<uint32_t>(sizeof(UdpFrameHeader));
    static constexpr uint32_t kMaxTcpFrameLen = 65536U;
    static constexpr std::size_t kMaxTcpTxQueueBytes = 256U * 1024U;
    static constexpr std::size_t kMaxTcpTxQueueFrames = 128U;
    static constexpr int64_t kReconnectMinMs = 100LL;
    static constexpr int64_t kReconnectMaxMs = 500LL;
    static constexpr int64_t kTcpTxStallTimeoutMs = 3000LL;

    PeerMeshTransport() = default;
    ~PeerMeshTransport() { close(); }

    PeerMeshTransport(const PeerMeshTransport&) = delete;
    PeerMeshTransport& operator=(const PeerMeshTransport&) = delete;

    bool open(PeerTransportMode mode, const Endpoint& bind_ep,
              const std::vector<PeerEndpoint>& peers) {
        close();
        mode_ = mode;
        peers_ = peers;
        if (mode_ == PeerTransportMode::Udp) {
            const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (fd < 0) {
                std::perror("udp socket");
                return false;
            }
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
            int rcvbuf = 2 * 1024 * 1024;
            (void)::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
            if (!set_nonblocking(fd)) {
                ::close(fd);
                return false;
            }
            if (::bind(fd, reinterpret_cast<const sockaddr*>(&bind_ep.addr),
                       sizeof(bind_ep.addr)) != 0) {
                std::perror("udp bind");
                ::close(fd);
                return false;
            }
            udp_fd_ = fd;
            udp_rx_scratch_.resize(kMaxTcpFrameLen);
            return true;
        }

        const int lfd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (lfd < 0) {
            std::perror("tcp listen socket");
            return false;
        }
        int one = 1;
        (void)::setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        (void)::setsockopt(lfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (!set_nonblocking(lfd)) {
            ::close(lfd);
            return false;
        }
        if (::bind(lfd, reinterpret_cast<const sockaddr*>(&bind_ep.addr),
                   sizeof(bind_ep.addr)) != 0) {
            std::perror("tcp bind");
            ::close(lfd);
            return false;
        }
        if (::listen(lfd, 64) != 0) {
            std::perror("tcp listen");
            ::close(lfd);
            return false;
        }
        tcp_listen_fd_ = lfd;
        max_inbound_conns_ = std::max<std::size_t>(64U, peers_.size() * 8U);
        const int64_t mono_now = now_mono_ms();
        for (const auto& p : peers_) {
            if (outbound_peers_.find(p.node_id) != outbound_peers_.end()) {
                continue;
            }
            OutboundTcpPeer out{};
            out.node_id = p.node_id;
            out.addr = p.ep.addr;
            auto [it, inserted] = outbound_peers_.emplace(p.node_id, std::move(out));
            if (inserted) {
                start_connect(it->second, mono_now);
            }
        }
        return true;
    }

    void close() noexcept {
        if (udp_fd_ >= 0) {
            ::close(udp_fd_);
            udp_fd_ = -1;
        }
        if (tcp_listen_fd_ >= 0) {
            ::close(tcp_listen_fd_);
            tcp_listen_fd_ = -1;
        }
        for (auto& [_, peer] : outbound_peers_) {
            if (peer.fd >= 0) {
                ::close(peer.fd);
                peer.fd = -1;
            }
            peer.connecting = false;
            peer.connect_started_mono = 0LL;
            peer.tx_stall_since_mono = 0LL;
            peer.tx_queue.clear();
            peer.tx_front_offset = 0U;
            peer.tx_queued_bytes = 0U;
            peer.pending_snapshot.clear();
        }
        outbound_peers_.clear();
        for (auto& conn : inbound_conns_) {
            if (conn.fd >= 0) {
                ::close(conn.fd);
                conn.fd = -1;
            }
        }
        inbound_conns_.clear();
    }

    [[nodiscard]] bool has_pending_snapshot(NodeId peer_id) const noexcept {
        if (mode_ != PeerTransportMode::Tcp) {
            return false;
        }
        const auto it = outbound_peers_.find(peer_id);
        return it != outbound_peers_.end() && it->second.pending_snapshot.active();
    }

    void send_to_peer(NodeId peer_id, const std::vector<uint8_t>& frame, NodeMetrics& metrics) {
        if (mode_ == PeerTransportMode::Udp) {
            if (const PeerEndpoint* ep = find_peer_endpoint(peers_, peer_id); ep != nullptr) {
                send_udp_frame(frame, ep->ep.addr, metrics);
            }
            return;
        }
        const auto it = outbound_peers_.find(peer_id);
        if (it == outbound_peers_.end()) {
            return;
        }
        (void)enqueue_tcp_frame(it->second, frame, now_mono_ms(), metrics);
    }

    void send_reply(NodeId authenticated_sender_id, const sockaddr_in& udp_src_sa,
                    bool has_udp_src, const std::vector<uint8_t>& frame, NodeMetrics& metrics) {
        if (mode_ == PeerTransportMode::Udp) {
            if (has_udp_src) {
                send_udp_frame(frame, udp_src_sa, metrics);
            } else {
                send_to_peer(authenticated_sender_id, frame, metrics);
            }
            return;
        }
        // TCP mode routes replies strictly by authenticated sender_node_id via the
        // symmetric outbound peer channel (never to an inbound ephemeral source port).
        send_to_peer(authenticated_sender_id, frame, metrics);
    }

    void send_reply_datagrams(NodeId authenticated_sender_id, const sockaddr_in& udp_src_sa,
                              bool has_udp_src,
                              const std::vector<std::vector<uint8_t>>& frames,
                              NodeMetrics& metrics) {
        if (frames.size() > 1U) {
            ++metrics.udp_tx_fragmented_slabs;
        }
        for (const auto& frame : frames) {
            send_reply(authenticated_sender_id, udp_src_sa, has_udp_src, frame, metrics);
        }
    }

    void send_recovery_snapshot_reply(NodeId authenticated_sender_id,
                                      const sockaddr_in& udp_src_sa,
                                      bool has_udp_src,
                                      std::vector<std::vector<uint8_t>> frames,
                                      NodeMetrics& metrics) {
        if (mode_ == PeerTransportMode::Udp) {
            send_reply_datagrams(
                authenticated_sender_id, udp_src_sa, has_udp_src, frames, metrics);
            return;
        }
        const auto it = outbound_peers_.find(authenticated_sender_id);
        if (it == outbound_peers_.end()) {
            return;
        }
        OutboundTcpPeer& peer = it->second;
        const int64_t mono_now = now_mono_ms();
        // Keep an active in-progress recovery snapshot pacing cleanly across POLLOUT ticks
        // instead of resetting it to frame 0 on duplicate RecoverySyncReq retries.
        if (!peer.pending_snapshot.active()) {
            if (frames.size() > 1U) {
                ++metrics.udp_tx_fragmented_slabs;
            }
            peer.pending_snapshot.frames = std::move(frames);
            peer.pending_snapshot.next_index = 0U;
        }
        pump_pending_snapshot(peer, mono_now, metrics);
    }

    void broadcast_single_frame(const std::vector<uint8_t>& frame, NodeMetrics& metrics) {
        if (mode_ == PeerTransportMode::Udp) {
            for (const auto& peer : peers_) {
                send_udp_frame(frame, peer.ep.addr, metrics);
            }
            return;
        }
        const int64_t mono_now = now_mono_ms();
        for (auto& [_, peer] : outbound_peers_) {
            (void)enqueue_tcp_frame(peer, frame, mono_now, metrics);
        }
    }

    void broadcast_datagrams(const std::vector<std::vector<uint8_t>>& frames,
                             NodeMetrics& metrics) {
        if (frames.size() > 1U) {
            ++metrics.udp_tx_fragmented_slabs;
        }
        if (mode_ == PeerTransportMode::Udp) {
            for (const auto& peer : peers_) {
                for (const auto& frame : frames) {
                    send_udp_frame(frame, peer.ep.addr, metrics);
                }
            }
            return;
        }
        const int64_t mono_now = now_mono_ms();
        for (auto& [_, peer] : outbound_peers_) {
            for (const auto& frame : frames) {
                if (!enqueue_tcp_frame(peer, frame, mono_now, metrics)) {
                    break;
                }
            }
        }
    }

    void poll_and_receive(int timeout_ms, std::vector<ReceivedPeerFrame>& out_frames,
                          NodeMetrics& metrics) {
        out_frames.clear();
        if (mode_ == PeerTransportMode::Udp) {
            pollfd pfd{udp_fd_, POLLIN, 0};
            const int pr = ::poll(&pfd, 1U, timeout_ms);
            if (pr <= 0 || (pfd.revents & POLLIN) == 0) {
                return;
            }
            for (;;) {
                sockaddr_in src_sa{};
                socklen_t src_len = sizeof(src_sa);
                const ssize_t n = ::recvfrom(
                    udp_fd_,
                    udp_rx_scratch_.data(),
                    udp_rx_scratch_.size(),
                    0,
                    reinterpret_cast<sockaddr*>(&src_sa),
                    &src_len);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                        break;
                    }
                    break;
                }
                if (n == 0) {
                    continue;
                }
                ReceivedPeerFrame rf{};
                rf.bytes.assign(udp_rx_scratch_.data(),
                                udp_rx_scratch_.data() + static_cast<std::size_t>(n));
                rf.udp_src = src_sa;
                rf.has_udp_src = true;
                out_frames.push_back(std::move(rf));
            }
            return;
        }

        const int64_t mono_before = now_mono_ms();
        for (auto& [_, peer] : outbound_peers_) {
            if (peer.fd < 0 && mono_before >= peer.next_reconnect_mono) {
                start_connect(peer, mono_before);
            }
            if (peer.fd >= 0 && !peer.connecting && peer.pending_snapshot.active()) {
                pump_pending_snapshot(peer, mono_before, metrics);
            }
        }

        std::vector<pollfd> pfds;
        std::vector<NodeId> outbound_ids;
        pfds.reserve(1U + outbound_peers_.size() + inbound_conns_.size());
        outbound_ids.reserve(outbound_peers_.size());

        const std::size_t listen_idx = 0U;
        pfds.push_back(pollfd{tcp_listen_fd_, POLLIN, 0});

        const std::size_t outbound_begin = pfds.size();
        for (const auto& [pid, peer] : outbound_peers_) {
            if (peer.fd < 0) {
                continue;
            }
            short ev = POLLIN;
            if (peer.connecting || !peer.tx_queue.empty() || peer.pending_snapshot.active()) {
                ev = static_cast<short>(ev | POLLOUT);
            }
            pfds.push_back(pollfd{peer.fd, ev, 0});
            outbound_ids.push_back(pid);
        }

        const std::size_t inbound_begin = pfds.size();
        const std::size_t polled_inbound_count = inbound_conns_.size();
        for (std::size_t i = 0U; i < polled_inbound_count; ++i) {
            pfds.push_back(pollfd{inbound_conns_[i].fd, POLLIN, 0});
        }

        const int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
        const int64_t mono_now = now_mono_ms();
        if (pr > 0) {
            // 1. Service outbound TCP connections (connect completion, queued flush, snapshot pacing, disconnect).
            for (std::size_t i = 0U; i < outbound_ids.size(); ++i) {
                const short rev = pfds[outbound_begin + i].revents;
                if (rev == 0) {
                    continue;
                }
                const auto it = outbound_peers_.find(outbound_ids[i]);
                if (it == outbound_peers_.end() || it->second.fd < 0) {
                    continue;
                }
                OutboundTcpPeer& peer = it->second;
                if (peer.connecting) {
                    int so_err = 0;
                    socklen_t err_len = sizeof(so_err);
                    if (::getsockopt(peer.fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) != 0 ||
                        so_err != 0 || (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                        close_outbound(peer, mono_now);
                        continue;
                    }
                    peer.connecting = false;
                    peer.connect_started_mono = 0LL;
                    peer.backoff_ms = kReconnectMinMs;
                    if (!peer.tx_queue.empty()) {
                        peer.tx_stall_since_mono = mono_now;
                    }
                    flush_outbound(peer, mono_now);
                    if (peer.fd >= 0 && peer.pending_snapshot.active()) {
                        pump_pending_snapshot(peer, mono_now, metrics);
                    }
                } else {
                    if ((rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                        close_outbound(peer, mono_now);
                        continue;
                    }
                    if ((rev & POLLIN) != 0) {
                        uint8_t probe = 0U;
                        const ssize_t pn = ::recv(peer.fd, &probe, 1U, MSG_PEEK);
                        if (pn == 0 ||
                            (pn < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                            close_outbound(peer, mono_now);
                            continue;
                        }
                    }
                    if ((rev & POLLOUT) != 0) {
                        flush_outbound(peer, mono_now);
                        if (peer.fd >= 0 && peer.pending_snapshot.active()) {
                            pump_pending_snapshot(peer, mono_now, metrics);
                        }
                    }
                }
            }

            // 2. Read & decode length-prefixed frames ONLY from the polled_inbound_count
            //    connections registered in pfds BEFORE accepting new connections (prevents
            //    index shift and out-of-bounds reads on pfds).
            std::vector<bool> drop_inbound(polled_inbound_count, false);
            for (std::size_t i = 0U; i < polled_inbound_count; ++i) {
                const short rev = pfds[inbound_begin + i].revents;
                if (rev == 0) {
                    continue;
                }
                if ((rev & (POLLERR | POLLNVAL)) != 0) {
                    drop_inbound[i] = true;
                    continue;
                }
                if ((rev & (POLLIN | POLLHUP)) != 0) {
                    if (!read_inbound_conn(inbound_conns_[i], mono_now, out_frames)) {
                        drop_inbound[i] = true;
                    }
                }
            }
            std::size_t write_idx = 0U;
            for (std::size_t i = 0U; i < polled_inbound_count; ++i) {
                if (drop_inbound[i]) {
                    if (inbound_conns_[i].fd >= 0) {
                        ::close(inbound_conns_[i].fd);
                        inbound_conns_[i].fd = -1;
                    }
                } else {
                    if (write_idx != i) {
                        inbound_conns_[write_idx] = std::move(inbound_conns_[i]);
                    }
                    ++write_idx;
                }
            }
            inbound_conns_.resize(write_idx);

            // 3. Accept new inbound peer TCP connections AFTER draining & compacting polled ones.
            if ((pfds[listen_idx].revents & POLLIN) != 0) {
                accept_inbound_connections(mono_now);
            }
        }

        // 4. Enforce sustained zero-progress TX/connect stall timeout across all outbound peers.
        for (auto& [_, peer] : outbound_peers_) {
            if (peer.fd < 0) {
                continue;
            }
            if (peer.connecting) {
                if (peer.connect_started_mono > 0LL &&
                    (mono_now - peer.connect_started_mono) >= kTcpTxStallTimeoutMs) {
                    close_outbound(peer, mono_now);
                }
                continue;
            }
            if (!peer.tx_queue.empty() && peer.tx_stall_since_mono > 0LL &&
                (mono_now - peer.tx_stall_since_mono) >= kTcpTxStallTimeoutMs) {
                flush_outbound(peer, mono_now);
                if (peer.fd >= 0 && !peer.tx_queue.empty() && peer.tx_stall_since_mono > 0LL &&
                    (mono_now - peer.tx_stall_since_mono) >= kTcpTxStallTimeoutMs) {
                    close_outbound(peer, mono_now);
                }
            }
        }
    }

private:
    struct PendingSnapshotTx {
        std::vector<std::vector<uint8_t>> frames{};
        std::size_t next_index{0U};

        [[nodiscard]] bool active() const noexcept {
            return next_index < frames.size();
        }
        void clear() noexcept {
            frames.clear();
            next_index = 0U;
        }
    };

    struct OutboundTcpPeer {
        NodeId node_id{kInvalidNodeId};
        sockaddr_in addr{};
        int fd{-1};
        bool connecting{false};
        int64_t connect_started_mono{0LL};
        int64_t next_reconnect_mono{0LL};
        int64_t backoff_ms{kReconnectMinMs};
        int64_t tx_stall_since_mono{0LL};
        std::deque<std::vector<uint8_t>> tx_queue{};
        std::size_t tx_front_offset{0U};
        std::size_t tx_queued_bytes{0U};
        PendingSnapshotTx pending_snapshot{};
    };

    struct InboundTcpConn {
        int fd{-1};
        int64_t last_active_mono{0LL};
        std::vector<uint8_t> rx_buf{};
        std::size_t rx_offset{0U};
    };

    void send_udp_frame(const std::vector<uint8_t>& frame, const sockaddr_in& dst,
                        NodeMetrics& metrics) {
        if (::sendto(udp_fd_, frame.data(), frame.size(), 0,
                     reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) >= 0) {
            ++metrics.udp_tx_frames;
        }
    }

    void close_outbound(OutboundTcpPeer& peer, int64_t mono_now) noexcept {
        if (peer.fd >= 0) {
            ::close(peer.fd);
            peer.fd = -1;
        }
        peer.connecting = false;
        peer.connect_started_mono = 0LL;
        peer.tx_stall_since_mono = 0LL;
        peer.tx_queue.clear();
        peer.tx_front_offset = 0U;
        peer.tx_queued_bytes = 0U;
        peer.pending_snapshot.clear();
        peer.next_reconnect_mono = mono_now + peer.backoff_ms;
        peer.backoff_ms = std::min<int64_t>(kReconnectMaxMs, peer.backoff_ms * 2LL);
    }

    void start_connect(OutboundTcpPeer& peer, int64_t mono_now) {
        if (peer.fd >= 0 || mono_now < peer.next_reconnect_mono) {
            return;
        }
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            peer.pending_snapshot.clear();
            peer.next_reconnect_mono = mono_now + peer.backoff_ms;
            peer.backoff_ms = std::min<int64_t>(kReconnectMaxMs, peer.backoff_ms * 2LL);
            return;
        }
        int one = 1;
        (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (!set_nonblocking(fd)) {
            ::close(fd);
            peer.pending_snapshot.clear();
            peer.next_reconnect_mono = mono_now + peer.backoff_ms;
            peer.backoff_ms = std::min<int64_t>(kReconnectMaxMs, peer.backoff_ms * 2LL);
            return;
        }
        const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&peer.addr),
                                 sizeof(peer.addr));
        if (rc == 0) {
            peer.fd = fd;
            peer.connecting = false;
            peer.connect_started_mono = 0LL;
            peer.backoff_ms = kReconnectMinMs;
        } else if (errno == EINPROGRESS) {
            peer.fd = fd;
            peer.connecting = true;
            peer.connect_started_mono = mono_now;
        } else {
            ::close(fd);
            peer.pending_snapshot.clear();
            peer.next_reconnect_mono = mono_now + peer.backoff_ms;
            peer.backoff_ms = std::min<int64_t>(kReconnectMaxMs, peer.backoff_ms * 2LL);
        }
    }

    void flush_outbound(OutboundTcpPeer& peer, int64_t mono_now) {
        bool wrote_any = false;
        while (peer.fd >= 0 && !peer.connecting && !peer.tx_queue.empty()) {
            const auto& front = peer.tx_queue.front();
            const uint8_t* ptr = front.data() + peer.tx_front_offset;
            const std::size_t rem = front.size() - peer.tx_front_offset;
            const ssize_t n = ::send(peer.fd, ptr, rem, 0);
            if (n > 0) {
                wrote_any = true;
                const std::size_t sent = static_cast<std::size_t>(n);
                peer.tx_front_offset += sent;
                peer.tx_queued_bytes -= sent;
                if (peer.tx_front_offset >= front.size()) {
                    peer.tx_queue.pop_front();
                    peer.tx_front_offset = 0U;
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                close_outbound(peer, mono_now);
                return;
            }
        }
        if (peer.tx_queue.empty()) {
            peer.tx_stall_since_mono = 0LL;
        } else if (wrote_any || peer.tx_stall_since_mono == 0LL) {
            peer.tx_stall_since_mono = mono_now;
        }
    }

    [[nodiscard]] static bool can_enqueue_tcp_frame(const OutboundTcpPeer& peer,
                                                    std::size_t frame_size) noexcept {
        if (frame_size < kMinTcpFrameLen || frame_size > kMaxTcpFrameLen) {
            return false;
        }
        const std::size_t wire_len = 4U + frame_size;
        return peer.tx_queue.size() < kMaxTcpTxQueueFrames &&
               (peer.tx_queued_bytes + wire_len) <= kMaxTcpTxQueueBytes;
    }

    bool enqueue_tcp_frame(OutboundTcpPeer& peer, const std::vector<uint8_t>& frame,
                           int64_t mono_now, NodeMetrics& metrics) {
        if (frame.size() < kMinTcpFrameLen || frame.size() > kMaxTcpFrameLen) {
            return false;
        }
        if (peer.pending_snapshot.active()) {
            // Preserve strict packet_seq monotonicity on TCP: never allow newer non-snapshot
            // frames (e.g., compact FrontierHeartbeat) to leapfrog remaining snapshot chunks
            // and advance the receiver's anti-replay window.
            return false;
        }
        if (peer.fd < 0) {
            start_connect(peer, mono_now);
        }
        if (peer.fd < 0) {
            return false;
        }
        if (!can_enqueue_tcp_frame(peer, frame.size())) {
            if (!peer.connecting) {
                flush_outbound(peer, mono_now);
            }
            if (peer.fd < 0 || !can_enqueue_tcp_frame(peer, frame.size())) {
                // Temporary socket backpressure: do not disconnect the live TCP peer or wipe
                // an in-progress snapshot; sustained stalls are enforced by kTcpTxStallTimeoutMs.
                return false;
            }
        }
        const std::size_t wire_len = 4U + frame.size();
        const bool was_empty = peer.tx_queue.empty();
        std::vector<uint8_t> packet(wire_len);
        write_u32_be_raw(packet.data(), static_cast<uint32_t>(frame.size()));
        std::memcpy(packet.data() + 4U, frame.data(), frame.size());
        peer.tx_queue.push_back(std::move(packet));
        peer.tx_queued_bytes += wire_len;
        if (was_empty && !peer.connecting) {
            peer.tx_stall_since_mono = mono_now;
        }
        ++metrics.udp_tx_frames;
        if (!peer.connecting) {
            flush_outbound(peer, mono_now);
        }
        return true;
    }

    void pump_pending_snapshot(OutboundTcpPeer& peer, int64_t mono_now, NodeMetrics& metrics) {
        if (!peer.pending_snapshot.active()) {
            return;
        }
        if (peer.fd < 0) {
            start_connect(peer, mono_now);
        }
        if (peer.fd < 0 || peer.connecting) {
            return;
        }
        while (peer.pending_snapshot.active()) {
            const auto& frame = peer.pending_snapshot.frames[peer.pending_snapshot.next_index];
            if (frame.size() < kMinTcpFrameLen || frame.size() > kMaxTcpFrameLen) {
                peer.pending_snapshot.clear();
                return;
            }
            if (!can_enqueue_tcp_frame(peer, frame.size())) {
                flush_outbound(peer, mono_now);
                if (peer.fd < 0) {
                    return;
                }
                if (!can_enqueue_tcp_frame(peer, frame.size())) {
                    // Socket send buffer / TX queue is full; resume smoothly on POLLOUT.
                    break;
                }
            }
            const std::size_t wire_len = 4U + frame.size();
            const bool was_empty = peer.tx_queue.empty();
            std::vector<uint8_t> packet(wire_len);
            write_u32_be_raw(packet.data(), static_cast<uint32_t>(frame.size()));
            std::memcpy(packet.data() + 4U, frame.data(), frame.size());
            peer.tx_queue.push_back(std::move(packet));
            peer.tx_queued_bytes += wire_len;
            if (was_empty) {
                peer.tx_stall_since_mono = mono_now;
            }
            ++metrics.udp_tx_frames;
            ++peer.pending_snapshot.next_index;
        }
        flush_outbound(peer, mono_now);
        if (!peer.pending_snapshot.active()) {
            peer.pending_snapshot.clear();
        }
    }

    void accept_inbound_connections(int64_t mono_now) {
        for (int accepted = 0; accepted < 32; ++accepted) {
            sockaddr_in peer_sa{};
            socklen_t peer_len = sizeof(peer_sa);
            const int cfd = ::accept(
                tcp_listen_fd_, reinterpret_cast<sockaddr*>(&peer_sa), &peer_len);
            if (cfd < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                    break;
                }
                break;
            }
            int one = 1;
            (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            if (!set_nonblocking(cfd)) {
                ::close(cfd);
                continue;
            }
            if (inbound_conns_.size() >= max_inbound_conns_ && !inbound_conns_.empty()) {
                std::size_t oldest_idx = 0U;
                for (std::size_t i = 1U; i < inbound_conns_.size(); ++i) {
                    if (inbound_conns_[i].last_active_mono <
                        inbound_conns_[oldest_idx].last_active_mono) {
                        oldest_idx = i;
                    }
                }
                if (inbound_conns_[oldest_idx].fd >= 0) {
                    ::close(inbound_conns_[oldest_idx].fd);
                }
                inbound_conns_.erase(
                    inbound_conns_.begin() + static_cast<std::ptrdiff_t>(oldest_idx));
            }
            InboundTcpConn conn{};
            conn.fd = cfd;
            conn.last_active_mono = mono_now;
            inbound_conns_.push_back(std::move(conn));
        }
    }

    bool read_inbound_conn(InboundTcpConn& conn, int64_t mono_now,
                           std::vector<ReceivedPeerFrame>& out_frames) {
        std::array<uint8_t, 16384U> scratch{};
        for (int iter = 0; iter < 16; ++iter) {
            const ssize_t n = ::recv(conn.fd, scratch.data(), scratch.size(), 0);
            if (n > 0) {
                conn.last_active_mono = mono_now;
                const std::size_t got = static_cast<std::size_t>(n);
                conn.rx_buf.insert(conn.rx_buf.end(), scratch.data(), scratch.data() + got);

                while ((conn.rx_buf.size() - conn.rx_offset) >= 4U) {
                    const uint32_t frame_len =
                        read_u32_be_raw(conn.rx_buf.data() + conn.rx_offset);
                    if (frame_len < kMinTcpFrameLen || frame_len > kMaxTcpFrameLen) {
                        return false;
                    }
                    const std::size_t total_needed = 4U + static_cast<std::size_t>(frame_len);
                    if ((conn.rx_buf.size() - conn.rx_offset) < total_needed) {
                        break;
                    }
                    ReceivedPeerFrame rf{};
                    const uint8_t* payload_ptr = conn.rx_buf.data() + conn.rx_offset + 4U;
                    rf.bytes.assign(payload_ptr, payload_ptr + frame_len);
                    rf.has_udp_src = false;
                    out_frames.push_back(std::move(rf));
                    conn.rx_offset += total_needed;
                }

                if (conn.rx_offset == conn.rx_buf.size()) {
                    conn.rx_buf.clear();
                    conn.rx_offset = 0U;
                } else if (conn.rx_offset >= 4096U) {
                    conn.rx_buf.erase(
                        conn.rx_buf.begin(),
                        conn.rx_buf.begin() + static_cast<std::ptrdiff_t>(conn.rx_offset));
                    conn.rx_offset = 0U;
                }
                if ((conn.rx_buf.size() - conn.rx_offset) > (4U + kMaxTcpFrameLen)) {
                    return false;
                }
            } else if (n == 0) {
                return false;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                }
                if (errno == EINTR) {
                    continue;
                }
                return false;
            }
        }
        return true;
    }

    PeerTransportMode mode_{PeerTransportMode::Udp};
    std::vector<PeerEndpoint> peers_{};
    int udp_fd_{-1};
    std::vector<uint8_t> udp_rx_scratch_{};
    int tcp_listen_fd_{-1};
    std::size_t max_inbound_conns_{64U};
    std::unordered_map<NodeId, OutboundTcpPeer> outbound_peers_{};
    std::vector<InboundTcpConn> inbound_conns_{};
};

int run_node_mode(const NodeOptions& opts) {
    if (!is_valid_ballot_node_id(opts.node_id)) {
        std::cerr << "Invalid --node-id (must be in [1, 65535])\n";
        return 2;
    }
    if (opts.bind_addr.empty()) {
        std::cerr << "--bind <ip:port> is required in node mode\n";
        return 2;
    }
    if (!opts.in_memory && opts.storage_dir.empty()) {
        std::cerr << "Either --storage <dir> or --in-memory is required\n";
        return 2;
    }
    constexpr std::size_t kMinNodeMtuBytes = sizeof(UdpFrameHeader) + 128U;
    constexpr std::size_t kMaxNodeMtuBytes = PeerMeshTransport::kMaxTcpFrameLen;
    if (opts.mtu < kMinNodeMtuBytes || opts.mtu > kMaxNodeMtuBytes) {
        std::cerr << "Invalid --mtu (must be in [" << kMinNodeMtuBytes << ", "
                  << kMaxNodeMtuBytes << "])\n";
        return 2;
    }

    Endpoint bind_ep{};
    if (!parse_host_port(opts.bind_addr, bind_ep)) {
        std::cerr << "Invalid --bind address: " << opts.bind_addr << '\n';
        return 2;
    }
    Endpoint sink_ep{};
    if (!parse_host_port(opts.sink_addr, sink_ep) || sink_ep.port == 0U) {
        std::cerr << "Invalid --sink address: " << opts.sink_addr << '\n';
        return 2;
    }

    PeerMeshTransport transport{};
    if (!transport.open(opts.transport, bind_ep, opts.peers)) {
        return 1;
    }

    std::vector<NodeId> cluster_members;
    cluster_members.push_back(opts.node_id);
    for (const auto& p : opts.peers) {
        cluster_members.push_back(p.node_id);
    }
    std::sort(cluster_members.begin(), cluster_members.end());
    cluster_members.erase(std::unique(cluster_members.begin(), cluster_members.end()),
                          cluster_members.end());

    StateFieldConfig sf_cfg{};
    sf_cfg.bucket_width_ms = opts.bucket_ms;
    sf_cfg.clock_skew_seal_ms = 250LL;
    StateField state(sf_cfg);

    PermitFieldConfig pf_cfg{};
    pf_cfg.local_node_id = opts.node_id;
    pf_cfg.c_max = opts.c_max;
    pf_cfg.initial_member_nodes = cluster_members;
    PermitField permits(pf_cfg);

    std::unique_ptr<StorageBackend> storage;
    if (opts.in_memory) {
        storage = std::make_unique<InMemoryBackend>();
    } else {
        if (!ensure_directory(opts.storage_dir)) {
            std::cerr << "Failed to prepare storage dir: " << opts.storage_dir << '\n';
            return 1;
        }
        SlabFileBackendConfig sfb_cfg{};
        sfb_cfg.data_dir = opts.storage_dir;
        sfb_cfg.segment_target_bytes = 64U * 1024U;
        sfb_cfg.use_full_fsync = true;
        storage = std::make_unique<SlabFileBackend>(sfb_cfg);
    }

    SyncProtocolConfig sync_cfg{};
    sync_cfg.local_node_id = opts.node_id;
    sync_cfg.local_boot_id = (opts.boot_id != 0ULL)
        ? opts.boot_id
        : (static_cast<uint64_t>(now_utc_ms()) * 1000ULL + static_cast<uint64_t>(opts.node_id));
    sync_cfg.shared_hmac_key = derive_hmac_key(opts.hmac_key);
    sync_cfg.heartbeat_interval_ms = 200LL;
    sync_cfg.suspect_timeout_ms = 1200LL;
    sync_cfg.fence_timeout_ms = 3000LL;
    sync_cfg.max_udp_payload_bytes = opts.mtu - sizeof(UdpFrameHeader);
    sync_cfg.cluster_members = cluster_members;

    SyncCoordinator sync(sync_cfg, /*start_as_observer=*/true);
    SinkRpcClient sink_client(sink_ep);
    if (!sink_client.ensure_connected(4000)) {
        std::cerr << "Failed to connect to sink at " << opts.sink_addr << '\n';
        return 1;
    }
    if (!sink_client.configure_bucket_ms(opts.bucket_ms)) {
        std::cerr << "Failed to negotiate sink bucket_ms=" << opts.bucket_ms
                  << " with sink at " << opts.sink_addr << '\n';
        return 1;
    }

    NodeMetrics metrics{};
    const int64_t start_mono = now_mono_ms();
    constexpr std::size_t kMaxPendingRxSlabSeqsPerOrigin = 512U;

    SlabSeq next_slab_seq = 1ULL;
    SlabSeq latest_local_slab_seq = 0ULL;
    BoundedOriginSlabCache origin_slab_cache{};
    std::unordered_map<NodeId, SlabSeq> contiguous_rx_slab_seq;
    std::unordered_map<NodeId, std::set<SlabSeq>> pending_rx_slab_seqs;
    std::unordered_map<NodeId, SlabSeq> highest_observed_slab_seq;
    std::unordered_set<NodeId> peer_progress_observed;
    OriginBootTable origin_boot_table{};
    std::unordered_map<EntityId, SeqNo> recovered_entity_seq_floor;
    std::unordered_map<NodeId, NodeId> advertised_relay_peer;
    std::size_t hb_advertise_cursor = 0U;
    std::unordered_map<NodeId, FrontierHeartbeatPayload> peer_frontiers;
    std::unordered_map<NodeId, int64_t> last_pull_req_mono;
    std::unordered_map<NodeId, std::size_t> pull_target_cursor;
    std::unordered_map<NodeId, PeerHealthState> prev_peer_health;
    std::unordered_map<NodeId, uint32_t> tail_probe_attempts;
    std::unordered_map<NodeId, int64_t> last_tail_probe_mono;
    std::unordered_map<NodeId, ChunkedRecoveryAssembly> observer_assemblies;
    std::unordered_map<NodeId, ChunkedRecoveryAssembly> active_assemblies;
    std::vector<FieldSlab> staged_local_recovery_slabs;
    BucketId highest_observed_bucket = 0ULL;

    auto seed_permit_turn_floor = [&](UtcMs utc_now) {
        if (utc_now > 0LL) {
            const PermitTurn floor_turn =
                static_cast<PermitTurn>(static_cast<uint64_t>(utc_now) & 0x0000FFFFFFFFFFFFULL)
                << 16U;
            permits.seed_demand_turn_floor(floor_turn);
        }
    };

    auto observe_slab_buckets = [&](const FieldSlab& s) {
        for (const auto& rec : s.records) {
            if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                highest_observed_bucket = std::max(highest_observed_bucket, t->due_bucket);
            } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
                highest_observed_bucket = std::max(highest_observed_bucket, r->target_due_bucket);
            } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec);
                       l != nullptr && l->owner_node_id != kInvalidNodeId) {
                highest_observed_bucket = std::max(highest_observed_bucket, l->bucket_id);
            }
        }
    };

    auto track_origin_slab_seq = [&](NodeId origin, SlabSeq seq, bool fast_forward) {
        if (origin == kInvalidNodeId || origin == opts.node_id || seq == 0ULL) return;
        auto& contig = contiguous_rx_slab_seq[origin];
        if (seq <= contig) return;
        const SlabSeq before_contig = contig;
        auto& pending = pending_rx_slab_seqs[origin];
        if (fast_forward) {
            contig = seq;
            while (!pending.empty() && *pending.begin() <= contig) pending.erase(pending.begin());
        } else {
            if (pending.size() >= kMaxPendingRxSlabSeqsPerOrigin) {
                if (seq < *pending.rbegin()) {
                    pending.insert(seq);
                    while (pending.size() > kMaxPendingRxSlabSeqsPerOrigin) {
                        pending.erase(std::prev(pending.end()));
                    }
                }
            } else {
                pending.insert(seq);
            }
        }
        while (!pending.empty() && *pending.begin() == contig + 1ULL) {
            ++contig;
            pending.erase(pending.begin());
        }
        if (contig > before_contig) {
            pull_target_cursor[origin] = 0U;
            tail_probe_attempts[origin] = 0U;
        }
    };

    auto is_unseen_inbound_delta = [&](const FieldSlab& s) -> bool {
        const NodeId origin = s.header.origin_node_id;
        const SlabSeq seq = s.header.slab_seq;
        if (origin == kInvalidNodeId || origin == opts.node_id || seq == 0ULL) {
            return false;
        }
        const auto cit = contiguous_rx_slab_seq.find(origin);
        if (cit != contiguous_rx_slab_seq.end() && seq <= cit->second) {
            return false;
        }
        const auto pit = pending_rx_slab_seqs.find(origin);
        if (pit != pending_rx_slab_seqs.end() && pit->second.count(seq) > 0U) {
            return false;
        }
        return true;
    };

    auto reset_origin_runtime_state = [&](NodeId origin_id) {
        contiguous_rx_slab_seq.erase(origin_id);
        pending_rx_slab_seqs.erase(origin_id);
        highest_observed_slab_seq.erase(origin_id);
        peer_progress_observed.erase(origin_id);
        advertised_relay_peer.erase(origin_id);
        peer_frontiers.erase(origin_id);
        last_pull_req_mono.erase(origin_id);
        pull_target_cursor.erase(origin_id);
        tail_probe_attempts.erase(origin_id);
        last_tail_probe_mono.erase(origin_id);
        observer_assemblies.erase(origin_id);
        active_assemblies.erase(origin_id);
        origin_slab_cache.clear_origin(origin_id);
    };

    auto record_slab_entity_seq_floor = [&](const FieldSlab& s) {
        for (const auto& rec : s.records) {
            if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                auto& f = recovered_entity_seq_floor[t->entity_id];
                if (t->seq > f) f = t->seq;
            } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
                auto& f = recovered_entity_seq_floor[r->entity_id];
                if (r->target_seq > f) f = r->target_seq;
            } else if (const auto* c = std::get_if<EntityCursorRecord>(&rec)) {
                auto& f = recovered_entity_seq_floor[c->entity_id];
                if (c->settled_seq > f) f = c->settled_seq;
            } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
                for (const auto& kv : l->known_seq_vector) {
                    auto& f = recovered_entity_seq_floor[kv.entity_id];
                    if (kv.known_seq > f) f = kv.known_seq;
                }
            }
        }
    };

    // Startup: disk recovery vs clean initial bootstrap vs strict Cold-Start Observer Guard.
    if (!opts.in_memory) {
        PermitField recovered_permits(pf_cfg);
        std::vector<PermitFluxRecord> recovered_fluxes;
        const auto rec = storage->recover([&](const FieldSlab& slab) -> Status {
            staged_local_recovery_slabs.push_back(slab);
            origin_boot_table.note_wal_slab_present(slab);
            record_slab_entity_seq_floor(slab);
            if (slab.header.origin_node_id == opts.node_id &&
                slab.header.slab_seq >= next_slab_seq) {
                next_slab_seq = slab.header.slab_seq + 1ULL;
                latest_local_slab_seq = std::max(latest_local_slab_seq, slab.header.slab_seq);
            } else if (slab.header.origin_node_id != opts.node_id) {
                origin_boot_table.mark_unverified_disk(slab.header.origin_node_id);
                track_origin_slab_seq(slab.header.origin_node_id, slab.header.slab_seq, false);
                auto& obs_max = highest_observed_slab_seq[slab.header.origin_node_id];
                obs_max = std::max(obs_max, slab.header.slab_seq);
            }
            origin_slab_cache.put(slab);
            observe_slab_buckets(slab);
            if (const Status st = state.join_slab_for_recovery(slab); !st.ok()) {
                return st;
            }
            for (const auto& r : slab.records) {
                if (const auto* flux = std::get_if<PermitFluxRecord>(&r)) {
                    (void)recovered_permits.absorb_flux(*flux);
                    recovered_fluxes.push_back(*flux);
                }
            }
            return Status::Ok();
        });
        if (!rec.ok()) {
            std::cerr << "Storage recovery failed: code=" << static_cast<unsigned>(rec.status.code) << '\n';
            return 1;
        }
        if (rec.value.recovered_from_disk && rec.value.slabs_loaded > 0U) {
            BucketId sink_wm = 0ULL;
            (void)sink_client.query_gc_watermark(sink_wm);
            const UtcMs rec_utc = now_utc_ms();
            const Status rst =
                sync.restore_recovered_state(state, recovered_permits, sink_wm, {}, rec_utc);
            if (rst.ok()) {
                for (const auto& flux : recovered_fluxes) {
                    (void)permits.absorb_flux(flux);
                }
                seed_permit_turn_floor(rec_utc);
                staged_local_recovery_slabs.clear();
                metrics.recovered_from_disk = true;
                metrics.recovered_slabs = rec.value.slabs_loaded;
            } else {
                // Recovery continuity/capacity gate refused activation; fall back to cold Observer
                // while retaining staged_local_recovery_slabs and recovered_entity_seq_floor.
                state = StateField(sf_cfg);
                next_slab_seq = 1ULL;
                latest_local_slab_seq = 0ULL;
                origin_slab_cache.clear_all();
                contiguous_rx_slab_seq.clear();
                pending_rx_slab_seqs.clear();
                highest_observed_slab_seq.clear();
                peer_progress_observed.clear();
                origin_boot_table.reset_boots_preserve_wal_counts();
                advertised_relay_peer.clear();
                highest_observed_bucket = 0ULL;
            }
        } else if (opts.bootstrap_initial) {
            staged_local_recovery_slabs.clear();
            (void)sync.bootstrap_initial_cluster(0ULL);
            seed_permit_turn_floor(now_utc_ms());
        } else {
            staged_local_recovery_slabs.clear();
        }
    } else {
        if (opts.bootstrap_initial) {
            (void)sync.bootstrap_initial_cluster(0ULL);
            seed_permit_turn_floor(now_utc_ms());
        }
    }

    auto probe_observer_write_guard = [&](UdpMessageKind kind) {
        const bool was_observer = !sync.can_participate_in_writes();
        FieldSlab probe_slab{};
        probe_slab.header.origin_node_id = opts.node_id;
        probe_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        probe_slab.header.slab_seq = next_slab_seq;
        probe_slab.header.created_utc_ms = now_utc_ms();
        const auto probe_res = sync.prepare_durable_outbound(*storage, probe_slab, kind);
        if (probe_res.status.code == StatusCode::ObserverColdStart) {
            ++metrics.observer_writes_blocked;
        } else if (was_observer && probe_res.ok()) {
            ++metrics.observer_unguarded_writes;
        }
    };

    if (!sync.can_participate_in_writes()) {
        metrics.started_as_cold_observer = true;
        // Verify non-bypassable observer guard rejects premature outbound writes.
        probe_observer_write_guard(UdpMessageKind::Heartbeat);
    } else {
        claim_local_slots(permits, sink_client, opts.node_id, false);
    }

    // Track locally known fenced buckets so stale owners don't spin.
    std::unordered_set<BucketId> fenced_away_buckets;
    struct PendingFenceTakeover {
        NodeId target_peer{kInvalidNodeId};
        std::vector<NodeId> alive_nodes{};
        std::vector<OwnershipLeaseRecord> handoffs{};
        std::vector<PermitFluxRecord> reclaimed{};
        std::unordered_set<BucketId> fenced_buckets{};
        std::unordered_set<BucketId> superseded_buckets{};
        std::unordered_set<SlotId> claimed_slots{};
        std::unordered_set<SlotId> superseded_slots{};
        bool batches_built{false};
        std::vector<FieldSlab> pending_batches{};
        std::size_t committed_batches{0U};
    };
    std::unordered_map<NodeId, PendingFenceTakeover> pending_fence_takeovers_;
    std::unordered_map<EntityId, SeqNo> local_next_seq;
    bool injection_done = (opts.tasks == 0ULL);
    bool ready_written = false;
    int fatal_exit_code = 0;

    auto fail_stop_wal = [&](const char* op_label, Status st) {
        if (fatal_exit_code == 0) {
            std::cerr << "ERROR: local WAL durability failure during " << op_label
                      << " (code=" << static_cast<unsigned>(st.code) << "), fail-stopping\n";
            fatal_exit_code = 2;
        }
    };

    auto seed_local_next_seq = [&]() {
        for (const auto& [eid, seq] : recovered_entity_seq_floor) {
            auto& s = local_next_seq[eid];
            if (seq > s) {
                s = seq;
            }
        }
        for (const auto& kv : state.known_seq_vector()) {
            auto& s = local_next_seq[kv.entity_id];
            if (kv.known_seq > s) {
                s = kv.known_seq;
            }
        }
        for (const auto& t : state.unsettled_tasks()) {
            auto& s = local_next_seq[t.entity_id];
            if (t.seq > s) {
                s = t.seq;
            }
        }
        for (const auto& r : state.unsettled_revokes()) {
            auto& s = local_next_seq[r.entity_id];
            if (r.target_seq > s) {
                s = r.target_seq;
            }
        }
        for (const auto& c : state.active_cursors()) {
            auto& s = local_next_seq[c.entity_id];
            if (c.settled_seq > s) {
                s = c.settled_seq;
            }
        }
    };
    if (sync.can_participate_in_writes()) {
        seed_local_next_seq();
    }

    uint64_t injection_created = 0ULL;
    std::optional<UtcMs> injection_base_utc;
    auto inject_initial_tasks_if_ready = [&]() {
        if (injection_done) {
            return;
        }
        if (!sync.can_participate_in_writes()) {
            // Exercise the real guarded outbound write API rather than synthetic counting.
            probe_observer_write_guard(UdpMessageKind::SlabChunk);
            return;
        }

        if (!injection_base_utc.has_value()) {
            injection_base_utc = now_utc_ms();
        }
        const UtcMs base_utc = *injection_base_utc;
        const uint64_t entity_count = std::max<uint64_t>(uint64_t{1}, opts.entities);
        const std::size_t batch_size = 20U;
        uint64_t& created = injection_created;

        while (created < opts.tasks) {
            const UtcMs batch_now = now_utc_ms();
            const UtcMs sched_utc = std::max(base_utc, batch_now);
            const SlabSeq batch_slab_seq = next_slab_seq;

            FieldSlab slab{};
            slab.header.flags = 0U;  // Incremental submission batch, not a full state snapshot.
            slab.header.origin_node_id = opts.node_id;
            slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
            slab.header.slab_seq = batch_slab_seq;
            slab.header.created_utc_ms = sched_utc;

            std::unordered_set<BucketId> touched_buckets;
            std::unordered_map<EntityId, SeqNo> batch_seq_updates;
            uint64_t batch_tasks = 0ULL;
            uint64_t batch_revokes = 0ULL;
            const uint64_t end_i = std::min<uint64_t>(opts.tasks, created + batch_size);
            for (uint64_t i = created; i < end_i; ++i) {
                const EntityId eid =
                    static_cast<EntityId>(opts.node_id) * 1000000ULL +
                    opts.entity_offset * 10000ULL +
                    (i % entity_count) + 1ULL;
                auto sit = batch_seq_updates.find(eid);
                if (sit == batch_seq_updates.end()) {
                    const auto cur_it = local_next_seq.find(eid);
                    const SeqNo base_seq =
                        (cur_it == local_next_seq.end()) ? 0ULL : cur_it->second;
                    sit = batch_seq_updates.emplace(eid, base_seq).first;
                }
                ++sit->second;
                const SeqNo seq = sit->second;

                // Stagger delayed buckets slightly ahead of now_utc_ms.
                const int64_t stagger_ms = opts.delay_ms + static_cast<int64_t>((i % 6ULL) * 120ULL);
                const BucketId bucket = state.bucket_for_utc_ms(sched_utc + stagger_ms);

                TaskRecord task{};
                task.entity_id = eid;
                task.seq = seq;
                task.task_id = (eid << 16U) ^ seq;
                task.coalescing_key = 0ULL;
                task.due_bucket = bucket;
                task.channel = ChannelKind::Delayed;
                task.coalesce_version = 1ULL;
                task.payload.assign(64U, static_cast<uint8_t>((i ^ opts.node_id) & 0xFFU));

                slab.records.emplace_back(task);
                touched_buckets.insert(bucket);
                ++batch_tasks;

                if (opts.revoke_pct > 0U && ((i * 37ULL + opts.node_id) % 100ULL) < opts.revoke_pct) {
                    RevokeTombstoneRecord rev{};
                    rev.entity_id = eid;
                    rev.target_seq = seq;
                    rev.target_task_id = task.task_id;
                    rev.target_due_bucket = bucket;
                    rev.revoked_at_utc_ms = sched_utc;
                    rev.reason = RevokeReason::ExplicitCancel;
                    slab.records.emplace_back(rev);
                    ++batch_revokes;
                }
            }

            // Attach deterministic partitioned ownership leases for newly created buckets.
            for (BucketId b : touched_buckets) {
                if (!state.lease_for(b).has_value()) {
                    const NodeId owner =
                        cluster_members[static_cast<std::size_t>(b % cluster_members.size())];
                    OwnershipLeaseRecord lease{};
                    lease.bucket_id = b;
                    lease.owner_node_id = owner;
                    lease.epoch_gen = make_epoch_gen(1ULL, owner);
                    slab.records.emplace_back(std::move(lease));
                }
            }

            // Also include permit ledger on first slab so disk recovery always has permits.
            if (created == 0ULL) {
                for (const auto& f : permits.snapshot_flux_records()) {
                    slab.records.emplace_back(f);
                }
            }

            if (state.join_slab(slab).ok()) {
                (void)sync.absorb_slab_leases(slab);
                auto frames_res =
                    sync.prepare_durable_outbound(*storage, slab, UdpMessageKind::SlabChunk);
                if (!frames_res.ok()) {
                    fail_stop_wal("initial_submission", frames_res.status);
                    return;
                }
                next_slab_seq = batch_slab_seq + 1ULL;
                latest_local_slab_seq = std::max(latest_local_slab_seq, batch_slab_seq);
                origin_boot_table.note_wal_slab_present(slab);
                origin_slab_cache.put(slab, sync_cfg.local_boot_id);
                observe_slab_buckets(slab);
                for (const auto& [eid, new_seq] : batch_seq_updates) {
                    local_next_seq[eid] = new_seq;
                }
                metrics.tasks_injected += batch_tasks;
                metrics.revokes_injected += batch_revokes;
                transport.broadcast_datagrams(frames_res.value, metrics);
            }
            created = end_i;
        }
        injection_done = true;
    };

    auto absorb_observed_bucket_fence = [&](BucketId bucket_id, EpochGen observed_gen,
                                            UtcMs utc_now) {
        if (bucket_id == 0ULL || observed_gen == 0ULL) return;
        const NodeId obs_owner = ballot_owner(observed_gen);
        if (!is_valid_ballot_node_id(obs_owner)) return;
        FieldSlab obs_slab{};
        obs_slab.header.origin_node_id = obs_owner;
        obs_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
        obs_slab.header.slab_seq = 0ULL;
        obs_slab.header.created_utc_ms = utc_now;
        obs_slab.records.emplace_back(OwnershipLeaseRecord{bucket_id, obs_owner, observed_gen, {}});
        (void)state.join_slab(obs_slab);
        (void)sync.absorb_slab_leases(obs_slab);
        if (obs_owner != opts.node_id) {
            fenced_away_buckets.insert(bucket_id);
        } else {
            fenced_away_buckets.erase(bucket_id);
        }
    };

    auto persist_outbound_slab = [&](FieldSlab& slab, UdpMessageKind kind,
                                     std::vector<std::vector<uint8_t>>& frames_out,
                                     bool& appended_out) -> Status {
        frames_out.clear();
        appended_out = false;
        const SlabSeq assigned_seq = next_slab_seq++;
        slab.header.slab_seq = assigned_seq;
        auto fr = sync.prepare_durable_outbound(*storage, slab, kind, &appended_out);
        if (!fr.ok()) {
            if (!appended_out && next_slab_seq == assigned_seq + 1ULL) {
                --next_slab_seq;
            }
            fail_stop_wal("outbound_wal", fr.status);
            return fr.status;
        }
        latest_local_slab_seq = std::max(latest_local_slab_seq, assigned_seq);
        origin_boot_table.note_wal_slab_present(slab);
        origin_slab_cache.put(slab, sync_cfg.local_boot_id);
        observe_slab_buckets(slab);
        frames_out = std::move(fr.value);
        return Status::Ok();
    };

    auto absorb_peer_permit_fluxes = [&](const FieldSlab& slab) {
        for (const auto& rec : slab.records) {
            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                if (permits.absorb_flux(*pf).ok() && pf->to_node_id == opts.node_id) {
                    StatusCode code = StatusCode::IoError;
                    NodeId obs_owner = kInvalidNodeId;
                    SlotGen obs_gen = 0ULL;
                    if (sink_client.claim_slot(pf->slot_id, pf->slot_gen, opts.node_id, code,
                                               obs_owner, obs_gen)) {
                        if (code == StatusCode::Ok) {
                            (void)permits.confirm_slot_claim(pf->slot_id, pf->slot_gen);
                        } else if ((code == StatusCode::StaleGeneration ||
                                    code == StatusCode::SlotClaimConflict) && obs_gen > 0ULL) {
                            absorb_observed_slot_owner(permits, opts.node_id, pf->slot_id, obs_gen);
                        }
                    }
                }
            }
        }
    };

    auto apply_verified_inbound_slab = [&](const FieldSlab& slab,
                                           NodeId origin_node_id,
                                           NodeId sender_node_id,
                                           SlabSeq slab_seq,
                                           uint64_t origin_boot_id,
                                           bool is_snapshot,
                                           UtcMs utc_now) -> Status {
        if (origin_node_id == opts.node_id) {
            return Status::Ok();
        }
        const uint64_t active_boot = origin_boot_table.verified_boot_for(origin_node_id);
        if (active_boot == 0ULL || origin_boot_id != active_boot) {
            return Status::Ok();
        }
        Status jst = state.join_slab(slab);
        if (jst.code == StatusCode::FragmentBufferFull) {
            // Reclaim locally retired entity cursors at the existing confirmed watermark
            // (never advancing gc_watermark) before retrying join_slab once.
            const std::size_t pruned =
                state.prune_settled_buckets(state.confirmed_gc_watermark(), utc_now);
            if (pruned > 0U) {
                jst = state.join_slab(slab);
            }
        }
        if (!jst.ok()) {
            return jst;
        }
        (void)sync.absorb_slab_leases(slab);
        absorb_peer_permit_fluxes(slab);
        observe_slab_buckets(slab);
        const bool is_direct = (origin_node_id == sender_node_id);
        if (is_direct ||
            should_accept_relayed_slab_seq(sync.peer_health(origin_node_id),
                                           origin_node_id, sender_node_id,
                                           active_boot, origin_boot_id)) {
            if (!is_snapshot) {
                origin_slab_cache.put(slab, origin_boot_id);
            }
            track_origin_slab_seq(origin_node_id, slab_seq, is_snapshot);
            highest_observed_slab_seq[origin_node_id] =
                std::max<SlabSeq>(highest_observed_slab_seq[origin_node_id], slab_seq);
            peer_progress_observed.insert(origin_node_id);
        }
        return Status::Ok();
    };

    // Perform initial injection immediately if already active.
    inject_initial_tasks_if_ready();
    if (fatal_exit_code != 0) {
        return fatal_exit_code;
    }

    if (!opts.ready_file.empty()) {
        write_atomic_file(opts.ready_file, "READY\n");
        ready_written = true;
    }

    // Seed PRNG for optional simulated inbound UDP packet drop.
    std::mt19937_64 drop_rng(
        static_cast<uint64_t>(opts.node_id) * 0x9E3779B97F4A7C15ULL ^
        static_cast<uint64_t>(now_mono_ms()));

    int64_t last_hb_tx_mono = 0LL;
    int64_t last_pull_scan_mono = 0LL;
    int64_t last_recovery_req_mono = 0LL;
    int64_t last_handoff_mono = 0LL;
    int64_t last_gc_eval_mono = start_mono;
    int64_t last_timeout_eval_mono = start_mono;
    int64_t last_observer_probe_mono = start_mono;
    uint64_t hb_report_seq = 0ULL;
    uint64_t recovery_req_nonce = 0ULL;
    PermitDemand last_sent_demand{};
    std::optional<EntityId> last_revoke_entity_cursor{};
    std::optional<EntityId> last_exec_entity_cursor{};
    std::vector<ReceivedPeerFrame> rx_frames;

    auto compute_local_frontier = [&](UtcMs utc_now, uint32_t local_ready_work,
                                      bool emit_heartbeat) -> FrontierHeartbeatPayload {
        FrontierHeartbeatPayload hb{};
        hb.report_seq = emit_heartbeat ? ++hb_report_seq : hb_report_seq;
        hb.latest_local_slab_seq = latest_local_slab_seq;
        hb.confirmed_gc_watermark = sync.confirmed_gc_watermark();

        bool has_unsettled = false;
        BucketId min_unsettled = std::numeric_limits<BucketId>::max();
        for (const auto& t : state.unsettled_tasks()) {
            has_unsettled = true;
            min_unsettled = std::min(min_unsettled, t.due_bucket);
            highest_observed_bucket = std::max(highest_observed_bucket, t.due_bucket);
        }
        for (const auto& r : state.unsettled_revokes()) {
            has_unsettled = true;
            min_unsettled = std::min(min_unsettled, r.target_due_bucket);
            highest_observed_bucket = std::max(highest_observed_bucket, r.target_due_bucket);
        }
        for (const auto& l : state.all_bucket_leases()) {
            highest_observed_bucket = std::max(highest_observed_bucket, l.bucket_id);
        }

        const int64_t safe_ms = utc_now - sf_cfg.clock_skew_seal_ms - opts.bucket_ms;
        const BucketId safe_past = (safe_ms > 0LL) ? static_cast<BucketId>(safe_ms / opts.bucket_ms) : 0ULL;
        if (!injection_done || highest_observed_bucket == 0ULL) {
            hb.sealed_bucket = 0ULL;
        } else if (has_unsettled) {
            hb.sealed_bucket = (min_unsettled > 0ULL)
                ? std::min<BucketId>({safe_past, highest_observed_bucket,
                                      min_unsettled - static_cast<BucketId>(1)})
                : 0ULL;
        } else {
            hb.sealed_bucket = std::min(safe_past, highest_observed_bucket);
        }
        hb.min_unsettled_bucket = has_unsettled ? min_unsettled : 0ULL;
        if (emit_heartbeat) {
            const PermitDemand demand = permits.build_local_demand(local_ready_work);
            hb.permit_demand_turn = demand.local_permit_turn;
            hb.wanted_permits = demand.wanted_permits;

            // Round-robin advertise one verified peer's buffered contiguous slab_seq
            // (prioritizing non-Alive peers) so surviving nodes can pull dead-origin tails.
            struct AdvCandidate {
                NodeId origin;
                uint64_t boot_id;
                SlabSeq contig;
            };
            std::vector<AdvCandidate> non_alive_cands;
            std::vector<AdvCandidate> all_cands;
            for (const auto& [origin_id, contig_seq] : contiguous_rx_slab_seq) {
                if (origin_id == opts.node_id || contig_seq == 0ULL) continue;
                const uint64_t ob = origin_boot_table.verified_boot_for(origin_id);
                if (ob == 0ULL) continue;
                const AdvCandidate cand{origin_id, ob, contig_seq};
                if (sync.peer_health(origin_id) != PeerHealthState::Alive) {
                    non_alive_cands.push_back(cand);
                }
                all_cands.push_back(cand);
            }
            auto& pool = !non_alive_cands.empty() ? non_alive_cands : all_cands;
            if (!pool.empty()) {
                std::sort(pool.begin(), pool.end(),
                          [](const AdvCandidate& a, const AdvCandidate& b) {
                              return a.origin < b.origin;
                          });
                const auto& picked = pool[hb_advertise_cursor++ % pool.size()];
                hb.advertised_origin_id = picked.origin;
                hb.advertised_origin_boot_id = picked.boot_id;
                hb.advertised_contiguous_seq = picked.contig;
            }
        }
        hb.flags = (has_unsettled ? kFrontierFlagHasUnsettled : 0U) |
                   (sync.can_participate_in_writes() ? kFrontierFlagActiveParticipant : 0U);
        hb.state_digest =
            (hb.latest_local_slab_seq * 0x9E3779B97F4A7C15ULL) ^
            (hb.confirmed_gc_watermark * 0xBF58476D1CE4E5B9ULL) ^
            (static_cast<uint64_t>(state.unsettled_tasks().size()) << 32U) ^
            static_cast<uint64_t>(state.unsettled_revokes().size());
        return hb;
    };

    auto send_slab_pull_if_behind = [&](NodeId origin_id, SlabSeq target_seq, int64_t mono_now,
                                        bool force_probe_unknown = false,
                                        NodeId preferred_responder = kInvalidNodeId) -> bool {
        if (!sync.can_participate_in_writes() || origin_id == opts.node_id) {
            return false;
        }
        const SlabSeq local_contig = contiguous_rx_slab_seq[origin_id];
        if (!force_probe_unknown && (target_seq == 0ULL || target_seq <= local_contig)) return false;
        auto& last_req = last_pull_req_mono[origin_id];
        const int64_t min_interval_ms = force_probe_unknown ? 200LL : 100LL;
        if (last_req != 0LL && (mono_now - last_req) < min_interval_ms) return false;

        std::vector<const PeerEndpoint*> candidates;
        candidates.reserve(opts.peers.size());
        auto push_unique = [&](const PeerEndpoint* ep) {
            if (ep == nullptr) return;
            for (const PeerEndpoint* existing : candidates) {
                if (existing->node_id == ep->node_id) return;
            }
            candidates.push_back(ep);
        };
        const bool origin_alive = (sync.peer_health(origin_id) == PeerHealthState::Alive);
        if (origin_alive) {
            push_unique(find_peer_endpoint(opts.peers, origin_id));
        } else if (preferred_responder != kInvalidNodeId &&
                   sync.peer_health(preferred_responder) == PeerHealthState::Alive) {
            push_unique(find_peer_endpoint(opts.peers, preferred_responder));
        }
        for (const auto& p : opts.peers) {
            if (p.node_id == origin_id) continue;
            if (sync.peer_health(p.node_id) == PeerHealthState::Alive) {
                push_unique(&p);
            }
        }
        if (candidates.empty()) return false;

        auto& cursor = pull_target_cursor[origin_id];
        const PeerEndpoint* target_ep = candidates[cursor % candidates.size()];
        ++cursor;
        const SlabSeq pull_to =
            (target_seq > local_contig) ? target_seq : (local_contig + 8ULL);
        const uint64_t expected_boot = origin_boot_table.verified_boot_for(origin_id);
        const auto encoded = encode_slab_pull_req(
            SlabPullReqPayload{origin_id, 8U, local_contig + 1ULL, pull_to, expected_boot});
        if (auto fr = sync.prepare_control_frame(UdpMessageKind::SlabPullReq, encoded); fr.ok()) {
            last_req = mono_now;
            transport.send_to_peer(target_ep->node_id, fr.value, metrics);
            ++metrics.slab_pull_req_tx;
            return true;
        }
        return false;
    };

    auto send_recovery_sync_snapshot_to = [&](NodeId authenticated_sender_id,
                                              const sockaddr_in& udp_src_sa,
                                              bool has_udp_src,
                                              UtcMs utc_now) {
        if (!sync.can_participate_in_writes()) return;
        if (transport.has_pending_snapshot(authenticated_sender_id)) {
            // Preserve the active TCP recovery snapshot stream rather than restarting it.
            return;
        }
        auto snap_res = state.export_snapshot_slab(
            opts.node_id, HorizonLane::Near, latest_local_slab_seq, utc_now);
        if (!snap_res.ok()) return;
        FieldSlab snap_slab = std::move(snap_res.value);
        snap_slab.header.flags = kSlabFlagFullStateSnapshot;
        for (const auto& pf : permits.snapshot_flux_records()) snap_slab.records.emplace_back(pf);
        if (auto fr = sync.prepare_chunked_recovery_frames(snap_slab); fr.ok()) {
            transport.send_recovery_snapshot_reply(
                authenticated_sender_id, udp_src_sa, has_udp_src, std::move(fr.value), metrics);
        }
    };

    auto count_local_due_work = [&](UtcMs utc_now) -> uint32_t {
        return static_cast<uint32_t>(state.collect_due_tasks_filtered(
            utc_now, 64U, [&](const TaskRecord& task) -> bool {
                if (fenced_away_buckets.count(task.due_bucket) > 0U) return false;
                const auto lease = state.lease_for(task.due_bucket);
                return !lease.has_value() || lease->owner_node_id == opts.node_id;
            }).size());
    };

    while (g_stop_requested == 0) {
        if (fatal_exit_code != 0) {
            break;
        }
        const int64_t mono_now = now_mono_ms();
        if (opts.duration_sec > 0 && (mono_now - start_mono) >= opts.duration_sec * 1000LL) {
            break;
        }

        // Wait up to 25ms for inbound UDP/TCP peer frames.
        transport.poll_and_receive(25, rx_frames, metrics);
        for (const auto& rx_frame : rx_frames) {
            if (fatal_exit_code != 0) {
                break;
            }
            if (opts.drop_pct > 0U && (drop_rng() % 100ULL) < opts.drop_pct) {
                ++metrics.udp_dropped_sim;
                continue;
            }

            const sockaddr_in& src_sa = rx_frame.udp_src;
            const bool has_udp_src = rx_frame.has_udp_src;
            const std::span<const uint8_t> dgram(rx_frame.bytes.data(), rx_frame.bytes.size());
            bool is_frag = false;
            if (dgram.size() >= sizeof(UdpFrameHeader)) {
                const uint16_t frag_count = read_u16_le_raw(dgram.data() + 50U);
                is_frag = (frag_count > 1U);
            }

            const UtcMs utc_now = now_utc_ms();
            auto decoded_res = sync.verify_and_decode_inbound(dgram, utc_now);
            if (!decoded_res.ok()) {
                if (decoded_res.status.code == StatusCode::AuthFailed) {
                    ++metrics.udp_auth_failures;
                } else if (decoded_res.status.code == StatusCode::ReplayDetected) {
                    ++metrics.udp_replays;
                }
                continue;
            }
            ++metrics.udp_rx_frames;
            if (is_frag) {
                ++metrics.udp_rx_fragmented_frames;
            }

            const DecodedUdpFrame& frame = decoded_res.value;
            const NodeId sender_id = frame.header.sender_node_id;
            const auto kind = static_cast<UdpMessageKind>(frame.header.kind);
            if (sender_id != opts.node_id && is_valid_ballot_node_id(sender_id)) {
                const auto direct_boot_obs = origin_boot_table.observe_boot(
                    sender_id, frame.header.sender_boot_id, /*is_direct=*/true);
                if (!direct_boot_obs.accepted) {
                    continue;
                }
                if (direct_boot_obs.state_reset_required) {
                    reset_origin_runtime_state(sender_id);
                }
                permits.note_peer_boot_id(sender_id, frame.header.sender_boot_id);
                if (sync.peer_health(sender_id) == PeerHealthState::Alive) {
                    permits.clear_fenced_peer(sender_id);
                }
            }

            if (kind == UdpMessageKind::Heartbeat) {
                if (const auto hb_res = decode_frontier_heartbeat(frame.payload); hb_res.ok()) {
                    ++metrics.frontier_hb_rx;
                    const auto& hb = hb_res.value;
                    auto it = peer_frontiers.find(sender_id);
                    if (it == peer_frontiers.end() || hb.report_seq >= it->second.report_seq) {
                        peer_frontiers[sender_id] = hb;
                    }
                    if (sender_id != opts.node_id) {
                        peer_progress_observed.insert(sender_id);
                        auto& obs_max = highest_observed_slab_seq[sender_id];
                        obs_max = std::max<SlabSeq>(obs_max, hb.latest_local_slab_seq);
                        (void)permits.update_demand(
                            PermitDemand{sender_id, hb.wanted_permits, hb.permit_demand_turn});
                        if (sync.can_participate_in_writes()) {
                            send_slab_pull_if_behind(sender_id, hb.latest_local_slab_seq, now_mono_ms());
                        }
                        const NodeId adv_origin = hb.advertised_origin_id;
                        if (adv_origin != opts.node_id && adv_origin != sender_id &&
                            is_valid_ballot_node_id(adv_origin) &&
                            hb.advertised_origin_boot_id != 0ULL &&
                            hb.advertised_contiguous_seq > 0ULL) {
                            const auto adv_boot_obs = origin_boot_table.observe_boot(
                                adv_origin, hb.advertised_origin_boot_id, /*is_direct=*/false);
                            if (adv_boot_obs.accepted) {
                                if (adv_boot_obs.state_reset_required) {
                                    reset_origin_runtime_state(adv_origin);
                                }
                                auto& adv_obs = highest_observed_slab_seq[adv_origin];
                                if (hb.advertised_contiguous_seq > adv_obs) {
                                    adv_obs = hb.advertised_contiguous_seq;
                                    advertised_relay_peer[adv_origin] = sender_id;
                                } else if (hb.advertised_contiguous_seq >
                                               contiguous_rx_slab_seq[adv_origin] &&
                                           advertised_relay_peer.find(adv_origin) ==
                                               advertised_relay_peer.end()) {
                                    advertised_relay_peer[adv_origin] = sender_id;
                                }
                                if (sync.can_participate_in_writes() &&
                                    sync.peer_health(adv_origin) != PeerHealthState::Alive &&
                                    hb.advertised_contiguous_seq >
                                        contiguous_rx_slab_seq[adv_origin]) {
                                    (void)send_slab_pull_if_behind(
                                        adv_origin, hb.advertised_contiguous_seq, now_mono_ms(),
                                        false, sender_id);
                                }
                            }
                        }
                    }
                }
                continue;
            }
            if (kind == UdpMessageKind::SlabPullReq) {
                ++metrics.slab_pull_req_rx;
                if (sync.can_participate_in_writes()) {
                    if (const auto req_res = decode_slab_pull_req(frame.payload); req_res.ok()) {
                        const auto& req = req_res.value;
                        const bool is_local_origin = (req.origin_node_id == opts.node_id);
                        uint64_t relay_boot = 0ULL;
                        std::optional<VerifiedBootWalFloor> wal_floor_opt;
                        if (is_local_origin) {
                            relay_boot = sync_cfg.local_boot_id;
                            if (req.origin_boot_id != 0ULL &&
                                relay_boot != req.origin_boot_id) {
                                continue;
                            }
                            wal_floor_opt = VerifiedBootWalFloor{relay_boot, 0U, 0U};
                        } else {
                            relay_boot = origin_boot_table.verified_boot_for(req.origin_node_id);
                            wal_floor_opt = origin_boot_table.wal_floor_for(
                                req.origin_node_id, req.origin_boot_id);
                            if (relay_boot == 0ULL || !wal_floor_opt.has_value()) {
                                continue;
                            }
                        }
                        const uint32_t max_slabs =
                            std::min<uint32_t>(std::max<uint32_t>(1U, req.max_slabs), 8U);
                        bool evicted_gap = false;
                        auto slabs = origin_slab_cache.range(
                            req.origin_node_id, relay_boot, req.from_slab_seq,
                            max_slabs, evicted_gap);
                        bool scan_failed = false;
                        if ((evicted_gap || slabs.empty()) && !opts.in_memory &&
                            wal_floor_opt.has_value()) {
                            auto scan_res = storage->scan_slabs_readonly();
                            if (!scan_res.ok()) {
                                std::cerr << "ERROR: read-only slab scan failed during pull (code="
                                          << static_cast<unsigned>(scan_res.status.code)
                                          << ")\n";
                                scan_failed = true;
                            } else {
                                auto disk_slabs = select_verified_wal_pull_slabs(
                                    scan_res.value, req.origin_node_id, *wal_floor_opt,
                                    req.from_slab_seq, req.to_slab_seq, max_slabs);
                                if (!disk_slabs.empty()) {
                                    slabs = std::move(disk_slabs);
                                    evicted_gap = false;
                                }
                            }
                        }
                        if (scan_failed) {
                            continue;
                        }
                        if (!evicted_gap && !slabs.empty()) {
                            for (const auto& cached_slab : slabs) {
                                if (auto rf = sync.prepare_read_only_slab_frames(
                                        cached_slab, UdpMessageKind::SlabChunk,
                                        is_local_origin ? 0ULL : relay_boot); rf.ok()) {
                                    transport.send_reply_datagrams(
                                        sender_id, src_sa, has_udp_src, rf.value, metrics);
                                    ++metrics.slab_pull_resp_tx;
                                }
                            }
                        } else if (is_local_origin &&
                                   (evicted_gap ||
                                    req.from_slab_seq <= latest_local_slab_seq)) {
                            // Only the origin itself falls back to a full snapshot; relays
                            // NEVER substitute their own snapshot for a missing peer delta.
                            send_recovery_sync_snapshot_to(sender_id, src_sa, has_udp_src, utc_now);
                        }
                    }
                }
                continue;
            }
            if (kind == UdpMessageKind::RecoverySyncReq) {
                if (sync.can_participate_in_writes() &&
                    decode_recovery_sync_req(frame.payload).ok()) {
                    send_recovery_sync_snapshot_to(sender_id, src_sa, has_udp_src, utc_now);
                }
                continue;
            }
                if (kind != UdpMessageKind::SlabChunk && kind != UdpMessageKind::OwnershipHandoff &&
                    kind != UdpMessageKind::FenceNotice && kind != UdpMessageKind::PermitFluxTransfer &&
                    kind != UdpMessageKind::RecoverySyncSnap) {
                    continue;
                }
                auto slab_res = sync.feed_verified_slab_frame(frame, utc_now);
                if (!slab_res.ok() || !slab_res.value.has_value()) continue;
                ++metrics.udp_slabs_reassembled;
                const FieldSlab& rx_slab = *slab_res.value;
                if (kind == UdpMessageKind::RecoverySyncSnap) ++metrics.recovery_sync_snap_rx;
                else if (kind == UdpMessageKind::PermitFluxTransfer) ++metrics.permit_flux_rx;

                if (!sync.can_participate_in_writes()) {
                    // Cold-Start Observer Guard: stream single or multi-chunk snapshots via
                    // ChunkedRecoveryAssembly (bounded by semilattice state, zero raw buffer cliff).
                    const bool is_prefix_chunk =
                        (rx_slab.header.flags & kSlabFlagRecoveryPrefixChunk) != 0U;
                    const bool is_full_snapshot =
                        (rx_slab.header.flags & kSlabFlagFullStateSnapshot) != 0U;
                    const bool valid_peer_origin =
                        (rx_slab.header.origin_node_id != opts.node_id) &&
                        is_valid_ballot_node_id(rx_slab.header.origin_node_id);

                    if ((!is_prefix_chunk && !is_full_snapshot) || !valid_peer_origin) {
                        ++metrics.observer_partial_slabs_skipped;
                        continue;
                    }

                    auto [ait, _] =
                        observer_assemblies.try_emplace(rx_slab.header.origin_node_id, sf_cfg);
                    auto& assembly = ait->second;
                    if (!assembly.feed_chunk(rx_slab).ok()) {
                        assembly.reset();
                        ++metrics.observer_partial_slabs_skipped;
                        continue;
                    }
                    if (!assembly.is_complete()) {
                        continue;
                    }

                    std::unordered_set<SlotId> seen_slots;
                    for (const auto& pf : assembly.permits()) {
                        seen_slots.insert(pf.slot_id);
                    }

                    if (seen_slots.size() == permits.c_max()) {
                        BucketId sink_wm = 0ULL;
                        if (sink_client.query_gc_watermark(sink_wm)) {
                            auto snap_res = assembly.build_bootstrap_snapshot(sink_wm);
                            auto persist_res =
                                assembly.export_assembled_snapshot(HorizonLane::Near, utc_now);
                            if (snap_res.ok() && persist_res.ok()) {
                                StateField candidate_state(sf_cfg);
                                for (const auto& staged : staged_local_recovery_slabs) {
                                    (void)candidate_state.join_slab_for_recovery(staged);
                                }
                                const Status bst = !opts.in_memory
                                    ? sync.complete_observer_bootstrap(
                                          snap_res.value, candidate_state, permits, *storage,
                                          persist_res.value, utc_now)
                                    : sync.complete_observer_bootstrap(
                                          snap_res.value, candidate_state, permits, utc_now);
                                if (bst.ok()) {
                                    state = std::move(candidate_state);
                                    for (const auto& staged : staged_local_recovery_slabs) {
                                        if (staged.header.origin_node_id == opts.node_id &&
                                            staged.header.slab_seq >= next_slab_seq) {
                                            next_slab_seq = staged.header.slab_seq + 1ULL;
                                            latest_local_slab_seq =
                                                std::max(latest_local_slab_seq, staged.header.slab_seq);
                                            origin_slab_cache.put(staged, sync_cfg.local_boot_id);
                                        } else if (staged.header.origin_node_id == opts.node_id) {
                                            origin_slab_cache.put(staged, sync_cfg.local_boot_id);
                                        } else if (!origin_boot_table.has_verified_boot(
                                                       staged.header.origin_node_id)) {
                                            origin_boot_table.mark_unverified_disk(
                                                staged.header.origin_node_id);
                                            track_origin_slab_seq(staged.header.origin_node_id,
                                                                  staged.header.slab_seq, false);
                                            origin_slab_cache.put(staged);
                                        }
                                        observe_slab_buckets(staged);
                                        for (const auto& rec : staged.records) {
                                            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                                                (void)permits.absorb_flux(*pf);
                                            }
                                        }
                                    }
                                    const NodeId snap_origin = assembly.origin_node_id();
                                    const SlabSeq snap_seq = assembly.final_slab_seq();
                                    staged_local_recovery_slabs.clear();
                                    observer_assemblies.clear();
                                    seed_permit_turn_floor(utc_now);
                                    metrics.observer_bootstrap_completed = true;
                                    metrics.observer_full_snapshot_verified = true;
                                    metrics.observer_bootstrap_ms = now_mono_ms() - start_mono;
                                    observe_slab_buckets(persist_res.value);
                                    track_origin_slab_seq(snap_origin, snap_seq, true);
                                    highest_observed_slab_seq[snap_origin] =
                                        std::max(highest_observed_slab_seq[snap_origin], snap_seq);
                                    if (snap_origin != opts.node_id) {
                                        peer_progress_observed.insert(snap_origin);
                                    }
                                    claim_local_slots(permits, sink_client, opts.node_id, false);
                                    seed_local_next_seq();
                                    inject_initial_tasks_if_ready();
                                    if (fatal_exit_code != 0) {
                                        break;
                                    }
                                } else {
                                    if (bst.code == StatusCode::IoError) {
                                        fail_stop_wal("observer_bootstrap", bst);
                                        break;
                                    }
                                    assembly.reset();
                                }
                            } else {
                                assembly.reset();
                            }
                        }
                    } else {
                        assembly.reset();
                        ++metrics.observer_partial_slabs_skipped;
                    }
                } else {
                    const NodeId slab_origin = rx_slab.header.origin_node_id;
                    if (slab_origin == opts.node_id || !is_valid_ballot_node_id(slab_origin)) {
                        continue;
                    }
                    const bool is_prefix_chunk =
                        (rx_slab.header.flags & kSlabFlagRecoveryPrefixChunk) != 0U;
                    const bool is_snap =
                        (rx_slab.header.flags & kSlabFlagFullStateSnapshot) != 0U ||
                        kind == UdpMessageKind::RecoverySyncSnap;
                    const bool is_direct_slab = (slab_origin == sender_id);
                    const uint64_t effective_boot =
                        is_direct_slab
                            ? frame.header.sender_boot_id
                            : (((frame.header.flags & kUdpFrameFlagRelayedOriginBootId) != 0U)
                                   ? frame.header.sender_epoch_gen
                                   : 0ULL);
                    if (!is_direct_slab) {
                        if (effective_boot == 0ULL ||
                            sync.peer_health(slab_origin) == PeerHealthState::Alive) {
                            continue;
                        }
                        const auto relay_boot_obs = origin_boot_table.observe_boot(
                            slab_origin, effective_boot, /*is_direct=*/false);
                        if (!relay_boot_obs.accepted) {
                            continue;
                        }
                        if (relay_boot_obs.state_reset_required) {
                            reset_origin_runtime_state(slab_origin);
                        }
                        if (!should_accept_relayed_slab_seq(
                                sync.peer_health(slab_origin), slab_origin, sender_id,
                                relay_boot_obs.active_boot_id, effective_boot)) {
                            continue;
                        }
                    }

                    if (is_prefix_chunk || is_snap) {
                        auto [ait, _] =
                            active_assemblies.try_emplace(slab_origin, sf_cfg);
                        auto& assembly = ait->second;
                        if (!assembly.feed_chunk(rx_slab).ok()) {
                            assembly.reset();
                            continue;
                        }
                        if (!assembly.is_complete()) {
                            continue;
                        }
                        auto snap_res =
                            assembly.export_assembled_snapshot(HorizonLane::Near, utc_now);
                        const NodeId snap_origin = assembly.origin_node_id();
                        const SlabSeq snap_seq = assembly.final_slab_seq();
                        assembly.reset();
                        if (!snap_res.ok()) {
                            continue;
                        }
                        // Persist inbound snapshot durably BEFORE applying to in-memory state;
                        // fail-stop immediately on any local WAL durability failure.
                        const Status ast = storage->append_slab(snap_res.value);
                        if (!ast.ok()) {
                            fail_stop_wal("inbound_snapshot_append", ast);
                            break;
                        }
                        const Status fst = storage->flush_and_sync();
                        if (!fst.ok()) {
                            fail_stop_wal("inbound_snapshot_fsync", fst);
                            break;
                        }
                        (void)apply_verified_inbound_slab(
                            snap_res.value, snap_origin, sender_id, snap_seq, effective_boot,
                            /*is_snapshot=*/true, utc_now);
                    } else {
                        // Persist unseen inbound delta slab durably BEFORE applying to in-memory
                        // state or advancing contiguous_rx_slab_seq; fail-stop on WAL failure.
                        const bool unseen = is_unseen_inbound_delta(rx_slab);
                        if (unseen) {
                            const Status ast = storage->append_slab(rx_slab);
                            if (!ast.ok()) {
                                fail_stop_wal("inbound_delta_append", ast);
                                break;
                            }
                            const Status fst = storage->flush_and_sync();
                            if (!fst.ok()) {
                                fail_stop_wal("inbound_delta_fsync", fst);
                                break;
                            }
                            origin_boot_table.note_wal_slab_present(rx_slab);
                        }
                        (void)apply_verified_inbound_slab(
                            rx_slab, slab_origin, sender_id, rx_slab.header.slab_seq,
                            effective_boot, /*is_snapshot=*/false, utc_now);
                    }
                }
        }
        if (fatal_exit_code != 0) {
            break;
        }

        // ColdStartObserver: proactively broadcast decoupled 112B RecoverySyncReq to active peers.
        if (!sync.can_participate_in_writes()) {
            if (!injection_done && (mono_now - last_observer_probe_mono >= 100LL)) {
                last_observer_probe_mono = mono_now;
                probe_observer_write_guard(UdpMessageKind::SlabChunk);
            }
            if (!opts.peers.empty() &&
                (last_recovery_req_mono == 0LL || (mono_now - last_recovery_req_mono >= 150LL))) {
                last_recovery_req_mono = mono_now;
                const auto encoded = encode_recovery_sync_req(
                    RecoverySyncReqPayload{++recovery_req_nonce, sync.confirmed_gc_watermark(),
                                           latest_local_slab_seq});
                if (auto fr = sync.prepare_control_frame(UdpMessageKind::RecoverySyncReq, encoded); fr.ok()) {
                    transport.broadcast_single_frame(fr.value, metrics);
                    ++metrics.recovery_sync_req_tx;
                }
            }
            continue;
        }

        if (!ready_written && !opts.ready_file.empty()) {
            write_atomic_file(opts.ready_file, "READY\n");
            ready_written = true;
        }

        claim_local_slots(permits, sink_client, opts.node_id, true);

        const UtcMs utc_now = now_utc_ms();
        std::map<EntityId, SeqNo> tick_settled_seq;
        std::vector<OwnershipLeaseRecord> new_leases;

        // 1. Settle ready revocations in causal order (filter by local eligibility BEFORE truncation).
        const auto revokes = state.collect_settleable_revokes_filtered(
            utc_now,
            32U,
            [&](const RevokeTombstoneRecord& rev) -> bool {
                if (fenced_away_buckets.count(rev.target_due_bucket) > 0U) {
                    return false;
                }
                const auto lease = state.lease_for(rev.target_due_bucket);
                if (lease.has_value() && lease->owner_node_id != opts.node_id) {
                    return false;
                }
                return true;
            },
            last_revoke_entity_cursor);
        for (const auto& rev : revokes) {
            last_revoke_entity_cursor = rev.entity_id;
            auto lease = state.lease_for(rev.target_due_bucket);
            if (!lease.has_value()) {
                OwnershipLeaseRecord claimed{};
                claimed.bucket_id = rev.target_due_bucket;
                claimed.owner_node_id = opts.node_id;
                claimed.epoch_gen = make_epoch_gen(1ULL, opts.node_id);
                lease = claimed;
                new_leases.push_back(claimed);
            }
            if (lease->owner_node_id != opts.node_id) {
                continue;
            }
            SinkFenceToken fence{};
            fence.owner_node_id = opts.node_id;
            fence.owner_gen = lease->epoch_gen;
            fence.bucket_id = rev.target_due_bucket;

            SinkArbitrationResult sres{};
            if (!sink_client.revoke_task(rev, fence, utc_now, sres)) {
                continue;
            }
            if (sres.status.ok()) {
                ++metrics.local_revoked;
                auto& s = tick_settled_seq[rev.entity_id];
                if (rev.target_seq > s) s = rev.target_seq;
            } else if (sres.status.code == StatusCode::AlreadySettled ||
                       sres.terminal_outcome == TerminalOutcome::Revoked ||
                       sres.terminal_outcome == TerminalOutcome::Executed) {
                auto& s = tick_settled_seq[rev.entity_id];
                if (rev.target_seq > s) s = rev.target_seq;
            } else if (sres.status.code == StatusCode::StaleGeneration) {
                ++metrics.stale_gen_seen;
                if (sres.observed_bucket_gen > 0ULL) {
                    absorb_observed_bucket_fence(rev.target_due_bucket, sres.observed_bucket_gen,
                                                 utc_now);
                } else {
                    fenced_away_buckets.insert(rev.target_due_bucket);
                }
            }
        }

        // 2. Execute due tasks owned by this node using conserved permits (filter BEFORE truncation).
        // When a peer has active permit demand, bound per-tick execution so hysteresis-qualified
        // slots yield fairly instead of draining an entire backlog before handoff.
        const bool peer_needs_permit = permits.select_demand_transfer_target().has_value();
        const std::size_t exec_batch_limit =
            peer_needs_permit ? std::max<std::size_t>(2U, static_cast<std::size_t>(permits.c_max()) * 2U)
                              : 32U;
        const auto due_tasks = state.collect_due_tasks_filtered(
            utc_now,
            exec_batch_limit,
            [&](const TaskRecord& task) -> bool {
                if (fenced_away_buckets.count(task.due_bucket) > 0U) {
                    return false;
                }
                const auto lease = state.lease_for(task.due_bucket);
                if (lease.has_value() && lease->owner_node_id != opts.node_id) {
                    return false;
                }
                return true;
            },
            last_exec_entity_cursor);
        for (const auto& task : due_tasks) {
            auto lease = state.lease_for(task.due_bucket);
            if (!lease.has_value()) {
                OwnershipLeaseRecord claimed{};
                claimed.bucket_id = task.due_bucket;
                claimed.owner_node_id = opts.node_id;
                claimed.epoch_gen = make_epoch_gen(1ULL, opts.node_id);
                lease = claimed;
                new_leases.push_back(claimed);
            }
            if (lease->owner_node_id != opts.node_id) {
                continue;
            }

            auto slot_res = permits.try_acquire_slot(utc_now);
            if (!slot_res.ok()) {
                break;
            }
            last_exec_entity_cursor = task.entity_id;
            const PermitSlotLease slot = slot_res.value;

            SinkFenceToken fence{};
            fence.owner_node_id = opts.node_id;
            fence.owner_gen = lease->epoch_gen;
            fence.bucket_id = task.due_bucket;
            fence.permit_slot_id = slot.slot_id;
            fence.permit_slot_gen = slot.slot_gen;

            SinkArbitrationResult sres{};
            const bool rpc_ok = sink_client.execute_task(task, fence, utc_now, sres);
            (void)permits.release_slot(slot);
            if (!rpc_ok) {
                continue;
            }
            if (sres.status.ok()) {
                ++metrics.local_executed;
                auto& s = tick_settled_seq[task.entity_id];
                if (task.seq > s) s = task.seq;
            } else if (sres.status.code == StatusCode::AlreadySettled ||
                       sres.terminal_outcome == TerminalOutcome::Executed ||
                       sres.terminal_outcome == TerminalOutcome::Revoked) {
                auto& s = tick_settled_seq[task.entity_id];
                if (task.seq > s) s = task.seq;
            } else if (sres.status.code == StatusCode::StaleGeneration ||
                       sres.status.code == StatusCode::SlotClaimConflict) {
                ++metrics.stale_gen_seen;
                if (sres.observed_bucket_gen > 0ULL) {
                    absorb_observed_bucket_fence(task.due_bucket, sres.observed_bucket_gen, utc_now);
                }
                if (sres.observed_slot_gen > 0ULL) {
                    absorb_observed_slot_owner(permits, opts.node_id, slot.slot_id,
                                               sres.observed_slot_gen);
                }
                if (sres.status.code == StatusCode::StaleGeneration &&
                    sres.observed_bucket_gen == 0ULL && sres.observed_slot_gen == 0ULL) {
                    fenced_away_buckets.insert(task.due_bucket);
                }
            }
        }

        // P1-3: Persist settlement updates BEFORE mutating live state (zero pending_durable_deltas).
        if (!tick_settled_seq.empty() || !new_leases.empty()) {
            FieldSlab delta{};
            delta.header.origin_node_id = opts.node_id;
            delta.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
            delta.header.created_utc_ms = utc_now;
            for (const auto& [eid, seq] : tick_settled_seq) {
                delta.records.emplace_back(EntityCursorRecord{eid, seq, false, 0LL, 0LL});
            }
            for (auto& l : new_leases) {
                delta.records.emplace_back(std::move(l));
            }
            std::vector<std::vector<uint8_t>> delta_frames;
            bool appended = false;
            const Status pst =
                persist_outbound_slab(delta, UdpMessageKind::SlabChunk, delta_frames, appended);
            if (!pst.ok()) {
                break;
            }
            (void)state.join_slab(delta);
            (void)sync.absorb_slab_leases(delta);
            if (!delta_frames.empty()) {
                transport.broadcast_datagrams(delta_frames, metrics);
            }
        }

        // 3. Peer timeout evaluation & leaderless symmetric fence takeover.
        const bool eval_timeouts_now = (mono_now - last_timeout_eval_mono >= 250LL);
        if (eval_timeouts_now || !pending_fence_takeovers_.empty()) {
            if (eval_timeouts_now) {
                last_timeout_eval_mono = mono_now;
                sync.evaluate_peer_timeouts(utc_now);
                (void)sync.evict_expired_fragments(utc_now);
            }

            std::vector<NodeId> alive_nodes;
            alive_nodes.push_back(opts.node_id);
            for (const auto& p : opts.peers) {
                const PeerHealthState hs = sync.peer_health(p.node_id);
                if (hs == PeerHealthState::Alive || hs == PeerHealthState::Suspect) {
                    alive_nodes.push_back(p.node_id);
                }
            }
            std::sort(alive_nodes.begin(), alive_nodes.end());
            alive_nodes.erase(std::unique(alive_nodes.begin(), alive_nodes.end()),
                              alive_nodes.end());

            // Process active in-flight takeovers alongside newly timed-out TakingOver peers
            // and any late-arriving leases/slots still owned by already-Fenced peers.
            std::vector<NodeId> takeover_peers;
            takeover_peers.reserve(pending_fence_takeovers_.size() + opts.peers.size());
            for (const auto& [pending_peer_id, _] : pending_fence_takeovers_) {
                takeover_peers.push_back(pending_peer_id);
            }
            if (eval_timeouts_now) {
                std::unordered_set<NodeId> fenced_peers;
                for (const auto& p : opts.peers) {
                    const PeerHealthState hs = sync.peer_health(p.node_id);
                    if (pending_fence_takeovers_.count(p.node_id) > 0U) {
                        continue;
                    }
                    if (hs == PeerHealthState::TakingOver) {
                        takeover_peers.push_back(p.node_id);
                    } else if (hs == PeerHealthState::Fenced) {
                        fenced_peers.insert(p.node_id);
                    }
                }
                if (!fenced_peers.empty() && !alive_nodes.empty()) {
                    std::unordered_set<NodeId> late_peers;
                    for (const auto& lease : state.all_bucket_leases()) {
                        if (fenced_peers.count(lease.owner_node_id) > 0U) {
                            late_peers.insert(lease.owner_node_id);
                        }
                    }
                    for (const auto& flux : permits.snapshot_flux_records()) {
                        if (fenced_peers.count(flux.to_node_id) > 0U) {
                            late_peers.insert(flux.to_node_id);
                        }
                    }
                    for (const NodeId lp : late_peers) {
                        takeover_peers.push_back(lp);
                    }
                }
            }
            std::sort(takeover_peers.begin(), takeover_peers.end());

            auto is_dead_or_self = [&](NodeId holder, NodeId target_peer) -> bool {
                if (holder == kInvalidNodeId) {
                    return false;
                }
                if (holder == opts.node_id || holder == target_peer) {
                    return true;
                }
                const PeerHealthState hs = sync.peer_health(holder);
                return hs == PeerHealthState::TakingOver || hs == PeerHealthState::Fenced;
            };

            for (const NodeId peer_id : takeover_peers) {
                auto pending_it = pending_fence_takeovers_.find(peer_id);
                if (pending_it == pending_fence_takeovers_.end()) {
                    // Step 1: Build symmetric takeover proposal without mutating live state/permits.
                    std::vector<BucketId> my_takeover_buckets;
                    for (const auto& lease : state.all_bucket_leases()) {
                        if (lease.owner_node_id == peer_id) {
                            my_takeover_buckets.push_back(lease.bucket_id);
                        }
                    }
                    PendingFenceTakeover plan{};
                    plan.target_peer = peer_id;
                    plan.alive_nodes = alive_nodes;
                    plan.handoffs =
                        sync.build_fence_handoff(peer_id, my_takeover_buckets, state);

                    PermitField staged_permits(pf_cfg);
                    (void)staged_permits.absorb_flux_batch(permits.snapshot_flux_records());
                    plan.reclaimed =
                        staged_permits.fence_failed_node(peer_id, alive_nodes, utc_now);

                    if (sync.peer_health(peer_id) == PeerHealthState::Fenced &&
                        plan.handoffs.empty() && plan.reclaimed.empty()) {
                        continue;
                    }

                    // Track the plan before any external sink fence_bucket/claim_slot RPC
                    // so partial fencing is driven to completion even if heartbeats resume.
                    pending_it = pending_fence_takeovers_.emplace(peer_id, std::move(plan)).first;
                }
                PendingFenceTakeover& pending = pending_it->second;

                // Step 2: Fence every target bucket on LinearizableSink; bump ballot above
                // dead-fencer stale generations so crashed fencers never wedge a bucket.
                bool all_buckets_fenced = true;
                for (auto& h : pending.handoffs) {
                    if (pending.fenced_buckets.count(h.bucket_id) > 0U ||
                        pending.superseded_buckets.count(h.bucket_id) > 0U) {
                        continue;
                    }
                    StatusCode fcode = StatusCode::IoError;
                    EpochGen observed_gen = 0ULL;
                    if (!sink_client.fence_bucket(h.bucket_id, h.epoch_gen, fcode, &observed_gen)) {
                        all_buckets_fenced = false;
                        break;
                    }
                    if (fcode == StatusCode::StaleGeneration && observed_gen > 0ULL &&
                        is_dead_or_self(ballot_owner(observed_gen), peer_id)) {
                        h.epoch_gen = next_ballot_above(observed_gen, opts.node_id);
                        observed_gen = 0ULL;
                        if (!sink_client.fence_bucket(h.bucket_id, h.epoch_gen, fcode,
                                                      &observed_gen)) {
                            all_buckets_fenced = false;
                            break;
                        }
                    }
                    if (fcode == StatusCode::Ok) {
                        pending.fenced_buckets.insert(h.bucket_id);
                    } else if (fcode == StatusCode::StaleGeneration ||
                               fcode == StatusCode::BelowGcWatermark) {
                        pending.superseded_buckets.insert(h.bucket_id);
                        if (fcode == StatusCode::StaleGeneration) {
                            if (observed_gen > 0ULL) {
                                absorb_observed_bucket_fence(h.bucket_id, observed_gen, utc_now);
                            } else {
                                fenced_away_buckets.insert(h.bucket_id);
                            }
                        }
                    } else {
                        all_buckets_fenced = false;
                        break;
                    }
                }
                if (!all_buckets_fenced) {
                    ++metrics.fence_takeover_retries;
                    continue;
                }

                // Step 3: Claim every reclaimed permit slot on LinearizableSink; bump ballot
                // above dead-fencer stale slot generations.
                bool all_slots_claimed = true;
                for (auto& rf : pending.reclaimed) {
                    if (pending.claimed_slots.count(rf.slot_id) > 0U ||
                        pending.superseded_slots.count(rf.slot_id) > 0U) {
                        continue;
                    }
                    StatusCode ccode = StatusCode::IoError;
                    NodeId obs_owner = kInvalidNodeId;
                    SlotGen obs_gen = 0ULL;
                    if (!sink_client.claim_slot(rf.slot_id, rf.slot_gen, opts.node_id,
                                                ccode, obs_owner, obs_gen)) {
                        all_slots_claimed = false;
                        break;
                    }
                    if (ccode == StatusCode::StaleGeneration && obs_gen > 0ULL &&
                        is_dead_or_self(obs_owner, peer_id)) {
                        rf.slot_gen = next_ballot_above(obs_gen, opts.node_id);
                        obs_owner = kInvalidNodeId;
                        obs_gen = 0ULL;
                        if (!sink_client.claim_slot(rf.slot_id, rf.slot_gen, opts.node_id,
                                                    ccode, obs_owner, obs_gen)) {
                            all_slots_claimed = false;
                            break;
                        }
                    }
                    if (ccode == StatusCode::Ok) {
                        pending.claimed_slots.insert(rf.slot_id);
                    } else if (ccode == StatusCode::StaleGeneration) {
                        pending.superseded_slots.insert(rf.slot_id);
                        if (obs_gen > 0ULL) {
                            absorb_observed_slot_owner(permits, opts.node_id, rf.slot_id, obs_gen);
                        }
                    } else {
                        all_slots_claimed = false;
                        break;
                    }
                }
                if (!all_slots_claimed) {
                    ++metrics.fence_takeover_retries;
                    continue;
                }

                // Step 4: Build MTU-bounded FenceNotice batches (unassigned known_seq carriers +
                // confirmed bucket handoffs + confirmed reclaimed permit fluxes) and commit each
                // batch independently: persist -> apply -> broadcast.
                if (!pending.batches_built) {
                    std::vector<OwnershipLeaseRecord> confirmed_handoffs;
                    confirmed_handoffs.reserve(pending.fenced_buckets.size());
                    for (const auto& h : pending.handoffs) {
                        if (pending.fenced_buckets.count(h.bucket_id) > 0U) {
                            confirmed_handoffs.push_back(h);
                        }
                    }
                    std::vector<PermitFluxRecord> confirmed_reclaimed;
                    confirmed_reclaimed.reserve(pending.claimed_slots.size());
                    for (const auto& rf : pending.reclaimed) {
                        if (pending.claimed_slots.count(rf.slot_id) > 0U) {
                            confirmed_reclaimed.push_back(rf);
                        }
                    }
                    if (!confirmed_handoffs.empty() || !confirmed_reclaimed.empty()) {
                        auto batches_res = sync.build_mtu_bounded_fence_slabs(
                            confirmed_handoffs, confirmed_reclaimed, state, HorizonLane::Near,
                            utc_now);
                        if (!batches_res.ok()) {
                            ++metrics.fence_takeover_retries;
                            continue;
                        }
                        pending.pending_batches = std::move(batches_res.value);
                    }
                    pending.batches_built = true;
                }

                bool all_batches_committed = true;
                while (pending.committed_batches < pending.pending_batches.size()) {
                    FieldSlab& batch = pending.pending_batches[pending.committed_batches];
                    batch.header.created_utc_ms = utc_now;
                    std::vector<std::vector<uint8_t>> batch_frames;
                    bool appended = false;
                    const Status pst = persist_outbound_slab(
                        batch, UdpMessageKind::FenceNotice, batch_frames, appended);
                    if (!pst.ok()) {
                        all_batches_committed = false;
                        break;
                    }
                    (void)state.join_slab(batch);
                    (void)sync.absorb_slab_leases(batch);
                    for (const auto& rec : batch.records) {
                        if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
                            if (l->owner_node_id == opts.node_id) {
                                fenced_away_buckets.erase(l->bucket_id);
                            }
                        } else if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                            if (permits.absorb_flux(*pf).ok() && pf->to_node_id == opts.node_id) {
                                (void)permits.confirm_slot_claim(pf->slot_id, pf->slot_gen);
                            }
                        }
                    }
                    if (!batch_frames.empty()) {
                        transport.broadcast_datagrams(batch_frames, metrics);
                    }
                    ++pending.committed_batches;
                }
                if (fatal_exit_code != 0) {
                    break;
                }
                if (!all_batches_committed) {
                    ++metrics.fence_takeover_retries;
                    continue;
                }

                // Step 5: All external fencing, slot claims, and durable batches committed;
                // confirm peer fenced and erase the reconciled takeover entry.
                permits.mark_peer_fenced(peer_id);
                const bool newly_fenced = (sync.peer_health(peer_id) != PeerHealthState::Fenced);
                if (sync.confirm_peer_fenced(peer_id).ok() && newly_fenced) {
                    ++metrics.peers_fenced;
                }
                pending_fence_takeovers_.erase(pending_it);
            }
            if (fatal_exit_code != 0) {
                break;
            }
        }

        // 4. Hysteresis-guarded permit handoff (surplus batch or 1 contended quantum-qualified slot).
        const uint32_t local_ready_work = count_local_due_work(utc_now);
        if (injection_done && !opts.peers.empty() &&
            (last_handoff_mono == 0LL || (mono_now - last_handoff_mono >= 20LL))) {
            std::vector<std::vector<uint8_t>> outbound_flux_frames;
            const auto transfers_res = permits.transfer_idle_slots_to_demands_durable(
                local_ready_work,
                [&](std::span<const PermitFluxRecord> tx_records, bool& appended_out) -> Status {
                    FieldSlab flux_slab{};
                    flux_slab.header.origin_node_id = opts.node_id;
                    flux_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
                    flux_slab.header.created_utc_ms = utc_now;
                    for (const auto& pf : tx_records) flux_slab.records.emplace_back(pf);
                    return persist_outbound_slab(flux_slab, UdpMessageKind::PermitFluxTransfer,
                                                 outbound_flux_frames, appended_out);
                });
            if (fatal_exit_code != 0) {
                break;
            }
            if (transfers_res.ok() && !transfers_res.value.empty() && !outbound_flux_frames.empty()) {
                last_handoff_mono = mono_now;
                transport.broadcast_datagrams(outbound_flux_frames, metrics);
                ++metrics.permit_flux_tx;
            }
        }

        // 5. Compact 152B FrontierHeartbeat broadcast (200ms steady-state, 40ms debounced on demand).
        if (!opts.peers.empty()) {
            const bool periodic_hb = (last_hb_tx_mono == 0LL || (mono_now - last_hb_tx_mono >= 200LL));
            if (periodic_hb || (mono_now - last_hb_tx_mono >= 40LL)) {
                const auto hb = compute_local_frontier(utc_now, local_ready_work, true);
                const bool demand_changed =
                    (hb.wanted_permits != last_sent_demand.wanted_permits) ||
                    (hb.permit_demand_turn != last_sent_demand.local_permit_turn);
                if (periodic_hb || demand_changed) {
                    const auto encoded = encode_frontier_heartbeat(hb);
                    if (auto fr = sync.prepare_control_frame(UdpMessageKind::Heartbeat, encoded); fr.ok()) {
                        last_hb_tx_mono = mono_now;
                        last_sent_demand = PermitDemand{opts.node_id, hb.wanted_permits, hb.permit_demand_turn};
                        transport.broadcast_single_frame(fr.value, metrics);
                        ++metrics.frontier_hb_tx;
                    }
                }
            }
        }

        // 6. Periodic on-demand SlabPullReq retry + bounded tail probe (max 2 spaced 200ms per
        //    Suspect/TakingOver/Fenced transition, reset on new slab).
        if (mono_now - last_pull_scan_mono >= 100LL) {
            last_pull_scan_mono = mono_now;
            for (const auto& [peer_id, pf] : peer_frontiers) {
                (void)send_slab_pull_if_behind(peer_id, pf.latest_local_slab_seq, mono_now);
            }
            for (const auto& [origin_id, target_seq] : highest_observed_slab_seq) {
                if (origin_id == opts.node_id) continue;
                if (target_seq > contiguous_rx_slab_seq[origin_id]) {
                    NodeId pref = kInvalidNodeId;
                    if (sync.peer_health(origin_id) != PeerHealthState::Alive) {
                        if (const auto rit = advertised_relay_peer.find(origin_id);
                            rit != advertised_relay_peer.end()) {
                            pref = rit->second;
                        }
                    }
                    (void)send_slab_pull_if_behind(origin_id, target_seq, mono_now, false, pref);
                }
            }
            for (const auto& p : opts.peers) {
                const PeerHealthState cur_h = sync.peer_health(p.node_id);
                const auto prev_it = prev_peer_health.find(p.node_id);
                const PeerHealthState prev_h =
                    (prev_it != prev_peer_health.end()) ? prev_it->second : PeerHealthState::Alive;
                if (cur_h != prev_h) {
                    prev_peer_health[p.node_id] = cur_h;
                    tail_probe_attempts[p.node_id] = 0U;
                    last_tail_probe_mono[p.node_id] = 0LL;
                }
                if (cur_h == PeerHealthState::Alive) {
                    tail_probe_attempts[p.node_id] = 0U;
                    continue;
                }
                auto& attempts = tail_probe_attempts[p.node_id];
                auto& last_probe = last_tail_probe_mono[p.node_id];
                if (attempts < 2U && (last_probe == 0LL || (mono_now - last_probe) >= 200LL)) {
                    NodeId pref = kInvalidNodeId;
                    if (const auto rit = advertised_relay_peer.find(p.node_id);
                        rit != advertised_relay_peer.end()) {
                        pref = rit->second;
                    }
                    if (send_slab_pull_if_behind(p.node_id, 0ULL, mono_now, true, pref)) {
                        ++attempts;
                        last_probe = mono_now;
                    }
                }
            }
        }

        // 7. Online leaderless global contiguous GC watermark advancement (every 250ms).
        // P0-2 / P1-10: Exclude confirmed-Fenced peers ONLY when no replication gap is known
        // (contiguous_rx_slab_seq >= highest_observed_slab_seq and zero pending out-of-order seqs).
        if (injection_done &&
            pending_fence_takeovers_.empty() &&
            (mono_now - last_gc_eval_mono >= 250LL)) {
            last_gc_eval_mono = mono_now;
            BucketId candidate_wm = compute_local_frontier(utc_now, 0U, false).sealed_bucket;
            bool can_advance = (candidate_wm > sync.confirmed_gc_watermark());
            for (const auto& p : opts.peers) {
                if (!can_advance) break;
                const PeerHealthState ph = sync.peer_health(p.node_id);
                if (ph == PeerHealthState::Fenced) {
                    const SlabSeq contig = contiguous_rx_slab_seq[p.node_id];
                    const auto oit = highest_observed_slab_seq.find(p.node_id);
                    const SlabSeq obs_max =
                        (oit != highest_observed_slab_seq.end()) ? oit->second : 0ULL;
                    const auto pit = pending_rx_slab_seqs.find(p.node_id);
                    const bool has_pending_ooo =
                        (pit != pending_rx_slab_seqs.end() && !pit->second.empty());
                    const bool observed_progress =
                        (peer_progress_observed.count(p.node_id) > 0U);
                    if (!can_exclude_fenced_peer_from_gc(ph, observed_progress, contig, obs_max,
                                                         has_pending_ooo)) {
                        can_advance = false;
                        break;
                    }
                    continue;
                }
                if (ph != PeerHealthState::Alive) {
                    can_advance = false;
                    break;
                }
                const auto fit = peer_frontiers.find(p.node_id);
                if (fit == peer_frontiers.end() ||
                    (fit->second.flags & kFrontierFlagActiveParticipant) == 0U ||
                    contiguous_rx_slab_seq[p.node_id] < fit->second.latest_local_slab_seq) {
                    can_advance = false;
                    break;
                }
                candidate_wm = std::min(candidate_wm, fit->second.sealed_bucket);
                if ((fit->second.flags & kFrontierFlagHasUnsettled) != 0U) {
                    if (fit->second.min_unsettled_bucket == 0ULL) { can_advance = false; break; }
                    candidate_wm = std::min<BucketId>(
                        candidate_wm, fit->second.min_unsettled_bucket - static_cast<BucketId>(1));
                }
            }
            if (can_advance && candidate_wm > sync.confirmed_gc_watermark()) {
                StatusCode gc_code = StatusCode::IoError;
                if (sink_client.advance_gc(candidate_wm, make_epoch_gen(1ULL, opts.node_id), gc_code) &&
                    gc_code == StatusCode::Ok) {
                    (void)state.prune_settled_buckets(candidate_wm, utc_now);
                    sync.advance_confirmed_gc_watermark(candidate_wm);
                    ++metrics.gc_watermarks_advanced;
                }
            }
        }
    }

    if (fatal_exit_code == 0) {
        if (const Status shutdown_st = storage->flush_and_sync(); !shutdown_st.ok()) {
            fail_stop_wal("shutdown_fsync", shutdown_st);
        }
    }
    transport.close();
    if (fatal_exit_code != 0) {
        return fatal_exit_code;
    }

    std::ostringstream oss;
    oss << "node_id=" << opts.node_id << '\n'
        << "role_state=" << static_cast<unsigned>(sync.role_state()) << '\n'
        << "started_as_cold_observer=" << (metrics.started_as_cold_observer ? 1 : 0) << '\n'
        << "observer_bootstrap_completed=" << (metrics.observer_bootstrap_completed ? 1 : 0) << '\n'
        << "observer_full_snapshot_verified="
        << (metrics.observer_full_snapshot_verified ? 1 : 0) << '\n'
        << "observer_bootstrap_ms=" << metrics.observer_bootstrap_ms << '\n'
        << "observer_writes_blocked=" << metrics.observer_writes_blocked << '\n'
        << "observer_unguarded_writes=" << metrics.observer_unguarded_writes << '\n'
        << "observer_partial_slabs_skipped=" << metrics.observer_partial_slabs_skipped << '\n'
        << "recovered_from_disk=" << (metrics.recovered_from_disk ? 1 : 0) << '\n'
        << "recovered_slabs=" << metrics.recovered_slabs << '\n'
        << "tasks_injected=" << metrics.tasks_injected << '\n'
        << "revokes_injected=" << metrics.revokes_injected << '\n'
        << "local_executed=" << metrics.local_executed << '\n'
        << "local_revoked=" << metrics.local_revoked << '\n'
        << "stale_gen_seen=" << metrics.stale_gen_seen << '\n'
        << "unsettled_tasks=" << state.unsettled_tasks().size() << '\n'
        << "unsettled_revokes=" << state.unsettled_revokes().size() << '\n'
        << "active_cursors=" << state.active_cursors().size() << '\n'
        << "udp_tx_frames=" << metrics.udp_tx_frames << '\n'
        << "udp_tx_fragmented_slabs=" << metrics.udp_tx_fragmented_slabs << '\n'
        << "udp_rx_frames=" << metrics.udp_rx_frames << '\n'
        << "udp_rx_fragmented_frames=" << metrics.udp_rx_fragmented_frames << '\n'
        << "udp_slabs_reassembled=" << metrics.udp_slabs_reassembled << '\n'
        << "udp_dropped_sim=" << metrics.udp_dropped_sim << '\n'
        << "udp_auth_failures=" << metrics.udp_auth_failures << '\n'
        << "udp_replays=" << metrics.udp_replays << '\n'
        << "peers_fenced=" << metrics.peers_fenced << '\n'
        << "fence_takeover_retries=" << metrics.fence_takeover_retries << '\n'
        << "permits_conserved_total=" << permits.conserved_total() << '\n'
        << "permits_c_max=" << permits.c_max() << '\n'
        << "frontier_hb_tx=" << metrics.frontier_hb_tx << '\n'
        << "frontier_hb_rx=" << metrics.frontier_hb_rx << '\n'
        << "slab_pull_req_tx=" << metrics.slab_pull_req_tx << '\n'
        << "slab_pull_req_rx=" << metrics.slab_pull_req_rx << '\n'
        << "slab_pull_resp_tx=" << metrics.slab_pull_resp_tx << '\n'
        << "recovery_sync_req_tx=" << metrics.recovery_sync_req_tx << '\n'
        << "recovery_sync_snap_rx=" << metrics.recovery_sync_snap_rx << '\n'
        << "permit_flux_tx=" << metrics.permit_flux_tx << '\n'
        << "permit_flux_rx=" << metrics.permit_flux_rx << '\n'
        << "gc_watermarks_advanced=" << metrics.gc_watermarks_advanced << '\n';

    const std::string out_str = oss.str();
    if (!opts.stats_out.empty()) {
        write_atomic_file(opts.stats_out, out_str);
    }
    std::cout << out_str;
    std::cout.flush();
    return 0;
}

void print_usage(const char* argv0) {
    std::cerr
        << "Usage:\n"
        << "  " << argv0
        << " --mode sink --bind <ip:port> [--control-file <path>] [--duration-sec <S>] [--stats-out <path>]\n"
        << "  " << argv0
        << " --mode node --node-id <1..65535> --bind <ip:port> --sink <ip:port>\n"
        << "      [--peer <id:ip:port>]... (--storage <dir> | --in-memory)\n"
        << "      [--transport <udp|tcp>] [--mtu <bytes>] [--hmac-key <str>]\n"
        << "      [--tasks <N>] [--entities <E>]\n"
        << "      [--entity-offset <K>] [--revoke-pct <0..100>] [--drop-pct <0..100>]\n"
        << "      [--duration-sec <S>] [--stats-out <path>] [--ready-file <path>]\n"
        << "      [--c-max <N>] [--bucket-ms <ms>] [--delay-ms <ms>] [--boot-id <u64>]\n"
        << "      [--bootstrap-initial]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);
    std::signal(SIGTERM, handle_signal);
    std::signal(SIGINT, handle_signal);

    std::string mode;
    SinkServerOptions sink_opts{};
    NodeOptions node_opts{};

    auto require_arg = [&](int& i, std::string& val) -> bool {
        if (i + 1 >= argc) {
            return false;
        }
        val = argv[++i];
        return true;
    };

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        std::string val;
        if (arg == "--mode") {
            if (!require_arg(i, mode)) return 2;
        } else if (arg == "--bind") {
            if (!require_arg(i, val)) return 2;
            sink_opts.bind_addr = val;
            node_opts.bind_addr = val;
        } else if (arg == "--control-file") {
            if (!require_arg(i, sink_opts.control_file)) return 2;
        } else if (arg == "--stats-out") {
            if (!require_arg(i, val)) return 2;
            sink_opts.stats_out = val;
            node_opts.stats_out = val;
        } else if (arg == "--ready-file") {
            if (!require_arg(i, node_opts.ready_file)) return 2;
        } else if (arg == "--duration-sec") {
            if (!require_arg(i, val)) return 2;
            int64_t d = 0;
            if (!parse_i64(val, d) || d < 0) return 2;
            sink_opts.duration_sec = d;
            node_opts.duration_sec = d;
        } else if (arg == "--node-id") {
            if (!require_arg(i, val)) return 2;
            uint64_t id = 0;
            if (!parse_u64(val, id) || id == 0ULL || id > kMaxBallotNodeId) return 2;
            node_opts.node_id = static_cast<NodeId>(id);
        } else if (arg == "--peer") {
            if (!require_arg(i, val)) return 2;
            PeerEndpoint pe{};
            if (!parse_peer_spec(val, pe)) {
                std::cerr << "Invalid --peer spec: " << val << '\n';
                return 2;
            }
            node_opts.peers.push_back(pe);
        } else if (arg == "--sink") {
            if (!require_arg(i, node_opts.sink_addr)) return 2;
        } else if (arg == "--storage") {
            if (!require_arg(i, node_opts.storage_dir)) return 2;
            node_opts.in_memory = false;
        } else if (arg == "--in-memory") {
            node_opts.in_memory = true;
            node_opts.storage_dir.clear();
        } else if (arg == "--transport") {
            if (!require_arg(i, val)) return 2;
            if (val == "udp") {
                node_opts.transport = PeerTransportMode::Udp;
            } else if (val == "tcp") {
                node_opts.transport = PeerTransportMode::Tcp;
            } else {
                std::cerr << "Invalid --transport value (expected 'udp' or 'tcp'): " << val << '\n';
                print_usage(argv[0]);
                return 2;
            }
        } else if (arg == "--mtu") {
            if (!require_arg(i, val)) return 2;
            uint64_t m = 0;
            constexpr uint64_t kMinCliMtuBytes = static_cast<uint64_t>(sizeof(UdpFrameHeader) + 128U);
            constexpr uint64_t kMaxCliMtuBytes = static_cast<uint64_t>(PeerMeshTransport::kMaxTcpFrameLen);
            if (!parse_u64(val, m) || m < kMinCliMtuBytes || m > kMaxCliMtuBytes) {
                std::cerr << "Invalid --mtu value (must be in [" << kMinCliMtuBytes << ", "
                          << kMaxCliMtuBytes << "]): " << val << '\n';
                print_usage(argv[0]);
                return 2;
            }
            node_opts.mtu = static_cast<std::size_t>(m);
        } else if (arg == "--hmac-key") {
            if (!require_arg(i, node_opts.hmac_key)) return 2;
        } else if (arg == "--tasks") {
            if (!require_arg(i, val)) return 2;
            if (!parse_u64(val, node_opts.tasks)) return 2;
        } else if (arg == "--entities") {
            if (!require_arg(i, val)) return 2;
            if (!parse_u64(val, node_opts.entities) || node_opts.entities == 0ULL) return 2;
        } else if (arg == "--entity-offset") {
            if (!require_arg(i, val)) return 2;
            if (!parse_u64(val, node_opts.entity_offset)) return 2;
        } else if (arg == "--revoke-pct") {
            if (!require_arg(i, val)) return 2;
            uint64_t v = 0;
            if (!parse_u64(val, v) || v > 100ULL) return 2;
            node_opts.revoke_pct = static_cast<uint32_t>(v);
        } else if (arg == "--drop-pct") {
            if (!require_arg(i, val)) return 2;
            uint64_t v = 0;
            if (!parse_u64(val, v) || v > 100ULL) return 2;
            node_opts.drop_pct = static_cast<uint32_t>(v);
        } else if (arg == "--c-max") {
            if (!require_arg(i, val)) return 2;
            uint64_t v = 0;
            if (!parse_u64(val, v) || v == 0ULL || v > 1024ULL) return 2;
            node_opts.c_max = static_cast<uint32_t>(v);
        } else if (arg == "--bucket-ms") {
            if (!require_arg(i, val)) return 2;
            if (!parse_i64(val, node_opts.bucket_ms) || node_opts.bucket_ms <= 0LL) return 2;
            sink_opts.bucket_ms = node_opts.bucket_ms;
            sink_opts.bucket_ms_explicit = true;
        } else if (arg == "--delay-ms") {
            if (!require_arg(i, val)) return 2;
            if (!parse_i64(val, node_opts.delay_ms) || node_opts.delay_ms < 0LL) return 2;
        } else if (arg == "--boot-id") {
            if (!require_arg(i, val)) return 2;
            if (!parse_u64(val, node_opts.boot_id)) return 2;
        } else if (arg == "--bootstrap-initial") {
            node_opts.bootstrap_initial = true;
        } else if (arg == "--help" || arg == "-h") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << '\n';
            print_usage(argv[0]);
            return 2;
        }
    }

    if (mode == "sink") {
        return run_sink_mode(sink_opts);
    }
    if (mode == "node") {
        return run_node_mode(node_opts);
    }

    print_usage(argv[0]);
    return 2;
}
