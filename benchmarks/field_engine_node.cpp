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
#include <fstream>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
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
// Mode 2: Real POSIX UDP Cluster Node (--mode node)
// ============================================================================

struct NodeOptions {
    NodeId node_id{0};
    std::string bind_addr{};
    std::vector<PeerEndpoint> peers{};
    std::string sink_addr{"127.0.0.1:19100"};
    std::string storage_dir{};
    bool in_memory{false};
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

// Explicit FieldSlabHeader::flags bit marking a complete 7-item anti-entropy snapshot
// (unsettled tasks, unsettled revokes, active coalesce watermarks, known_seq vector,
// active cursors, bucket leases, and complete CMax permit flux ledger).
constexpr uint16_t kSlabFlagFullStateSnapshot = 0x0001U;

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
};

uint16_t read_u16_le_raw(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8U));
}

void claim_locally_owned_slots(PermitField& permits,
                               SinkRpcClient& sink_client,
                               NodeId local_node_id) {
    const auto fluxes = permits.snapshot_flux_records();
    for (const auto& f : fluxes) {
        if (f.to_node_id != local_node_id) {
            continue;
        }
        StatusCode code = StatusCode::IoError;
        NodeId obs_owner = kInvalidNodeId;
        SlotGen obs_gen = 0ULL;
        if (sink_client.claim_slot(f.slot_id, f.slot_gen, local_node_id, code, obs_owner, obs_gen)) {
            if (code == StatusCode::Ok) {
                (void)permits.confirm_slot_claim(f.slot_id, f.slot_gen);
            }
        }
    }
}

void broadcast_datagrams(int udp_fd,
                         const std::vector<std::vector<uint8_t>>& frames,
                         const std::vector<PeerEndpoint>& peers,
                         NodeMetrics& metrics) {
    if (frames.size() > 1U) {
        ++metrics.udp_tx_fragmented_slabs;
    }
    for (const auto& peer : peers) {
        for (const auto& frame : frames) {
            const ssize_t sent = ::sendto(
                udp_fd,
                frame.data(),
                frame.size(),
                0,
                reinterpret_cast<const sockaddr*>(&peer.ep.addr),
                sizeof(peer.ep.addr));
            if (sent >= 0) {
                ++metrics.udp_tx_frames;
            }
        }
    }
}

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
    if (opts.mtu < sizeof(UdpFrameHeader) + 128U) {
        std::cerr << "--mtu too small\n";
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

    const int udp_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        std::perror("udp socket");
        return 1;
    }
    int one = 1;
    (void)::setsockopt(udp_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    int rcvbuf = 2 * 1024 * 1024;
    (void)::setsockopt(udp_fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if (!set_nonblocking(udp_fd)) {
        ::close(udp_fd);
        return 1;
    }
    if (::bind(udp_fd, reinterpret_cast<const sockaddr*>(&bind_ep.addr),
               sizeof(bind_ep.addr)) != 0) {
        std::perror("udp bind");
        ::close(udp_fd);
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
            ::close(udp_fd);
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
        ::close(udp_fd);
        return 1;
    }
    if (!sink_client.configure_bucket_ms(opts.bucket_ms)) {
        std::cerr << "Failed to negotiate sink bucket_ms=" << opts.bucket_ms
                  << " with sink at " << opts.sink_addr << '\n';
        ::close(udp_fd);
        return 1;
    }

    NodeMetrics metrics{};
    const int64_t start_mono = now_mono_ms();
    SlabSeq next_slab_seq = 1ULL;

    // Startup: disk recovery vs clean initial bootstrap vs strict Cold-Start Observer Guard.
    if (!opts.in_memory) {
        PermitField recovered_permits(pf_cfg);
        std::vector<PermitFluxRecord> recovered_fluxes;
        const auto rec = storage->recover([&](const FieldSlab& slab) -> Status {
            if (slab.header.slab_seq >= next_slab_seq) {
                next_slab_seq = slab.header.slab_seq + 1ULL;
            }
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
            ::close(udp_fd);
            return 1;
        }
        if (rec.value.recovered_from_disk && rec.value.slabs_loaded > 0U) {
            BucketId sink_wm = 0ULL;
            (void)sink_client.query_gc_watermark(sink_wm);
            const Status rst =
                sync.restore_recovered_state(state, recovered_permits, sink_wm, {}, now_utc_ms());
            if (rst.ok()) {
                for (const auto& flux : recovered_fluxes) {
                    (void)permits.absorb_flux(flux);
                }
                metrics.recovered_from_disk = true;
                metrics.recovered_slabs = rec.value.slabs_loaded;
            } else {
                // Recovery continuity/capacity gate refused activation; fall back to cold Observer.
                state = StateField(sf_cfg);
            }
        } else if (opts.bootstrap_initial) {
            (void)sync.bootstrap_initial_cluster(0ULL);
        }
    } else {
        if (opts.bootstrap_initial) {
            (void)sync.bootstrap_initial_cluster(0ULL);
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
        claim_locally_owned_slots(permits, sink_client, opts.node_id);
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
        bool durable_prepared{false};
        FieldSlab durable_fence_slab{};
        std::vector<std::vector<uint8_t>> outbound_frames{};
    };
    std::unordered_map<NodeId, PendingFenceTakeover> pending_fence_takeovers_;
    std::unordered_map<EntityId, SeqNo> local_next_seq;
    bool injection_done = (opts.tasks == 0ULL);
    bool ready_written = false;
    int fatal_exit_code = 0;

    auto seed_local_next_seq = [&]() {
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
        const uint64_t entity_count = std::max<uint64_t>(1ULL, opts.entities);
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
                    std::cerr << "fatal: durable persist of local submission batch failed (code="
                              << static_cast<unsigned>(frames_res.status.code) << ")\n";
                    fatal_exit_code = 1;
                    return;
                }
                next_slab_seq = batch_slab_seq + 1ULL;
                for (const auto& [eid, new_seq] : batch_seq_updates) {
                    local_next_seq[eid] = new_seq;
                }
                metrics.tasks_injected += batch_tasks;
                metrics.revokes_injected += batch_revokes;
                broadcast_datagrams(udp_fd, frames_res.value, opts.peers, metrics);
            }
            created = end_i;
        }
        injection_done = true;
    };

    auto absorb_peer_permit_fluxes = [&](const FieldSlab& slab) {
        for (const auto& rec : slab.records) {
            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                if (permits.absorb_flux(*pf).ok() && pf->to_node_id == opts.node_id) {
                    StatusCode code = StatusCode::IoError;
                    NodeId obs_owner = kInvalidNodeId;
                    SlotGen obs_gen = 0ULL;
                    if (sink_client.claim_slot(pf->slot_id, pf->slot_gen, opts.node_id, code,
                                               obs_owner, obs_gen) &&
                        code == StatusCode::Ok) {
                        (void)permits.confirm_slot_claim(pf->slot_id, pf->slot_gen);
                    }
                }
            }
        }
    };

    // Perform initial injection immediately if already active.
    inject_initial_tasks_if_ready();
    if (fatal_exit_code != 0) {
        ::close(udp_fd);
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

    int64_t last_sync_mono = 0LL;
    int64_t last_timeout_eval_mono = start_mono;
    int64_t last_observer_probe_mono = start_mono;
    std::optional<EntityId> last_revoke_entity_cursor{};
    std::optional<EntityId> last_exec_entity_cursor{};
    std::vector<uint8_t> rx_buf(65536U);

    while (g_stop_requested == 0) {
        if (fatal_exit_code != 0) {
            break;
        }
        const int64_t mono_now = now_mono_ms();
        if (opts.duration_sec > 0 && (mono_now - start_mono) >= opts.duration_sec * 1000LL) {
            break;
        }

        // Wait up to 25ms for inbound UDP datagrams.
        pollfd pfd{udp_fd, POLLIN, 0};
        const int pr = ::poll(&pfd, 1U, 25);
        if (pr > 0 && (pfd.revents & POLLIN) != 0) {
            for (;;) {
                sockaddr_in src_sa{};
                socklen_t src_len = sizeof(src_sa);
                const ssize_t n = ::recvfrom(
                    udp_fd,
                    rx_buf.data(),
                    rx_buf.size(),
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

                if (opts.drop_pct > 0U && (drop_rng() % 100ULL) < opts.drop_pct) {
                    ++metrics.udp_dropped_sim;
                    continue;
                }

                const std::span<const uint8_t> dgram(rx_buf.data(), static_cast<std::size_t>(n));
                bool is_frag = false;
                if (dgram.size() >= sizeof(UdpFrameHeader)) {
                    const uint16_t frag_count = read_u16_le_raw(dgram.data() + 50U);
                    is_frag = (frag_count > 1U);
                }

                const UtcMs utc_now = now_utc_ms();
                auto rx_res = sync.receive_authenticated_slab_datagram(dgram, utc_now);
                if (!rx_res.ok()) {
                    if (rx_res.status.code == StatusCode::AuthFailed) {
                        ++metrics.udp_auth_failures;
                    } else if (rx_res.status.code == StatusCode::ReplayDetected) {
                        ++metrics.udp_replays;
                    }
                    continue;
                }
                ++metrics.udp_rx_frames;
                if (is_frag) {
                    ++metrics.udp_rx_fragmented_frames;
                }

                if (rx_res.value.has_value()) {
                    ++metrics.udp_slabs_reassembled;
                    const FieldSlab& slab = *rx_res.value;

                    if (!sync.can_participate_in_writes()) {
                        // Cold-Start Observer Guard: accept ONLY an explicitly marked complete
                        // 7-item full-state snapshot slab from an active peer (never a partial
                        // incremental batch), cross-checked against LinearizableSink.
                        const bool is_full_snapshot =
                            (slab.header.flags & kSlabFlagFullStateSnapshot) != 0U;
                        const bool valid_peer_origin =
                            (slab.header.origin_node_id != opts.node_id) &&
                            is_valid_ballot_node_id(slab.header.origin_node_id);
                        if (!is_full_snapshot || !valid_peer_origin) {
                            ++metrics.observer_partial_slabs_skipped;
                            continue;
                        }

                        std::unordered_set<SlotId> seen_slots;
                        for (const auto& rec : slab.records) {
                            if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                                seen_slots.insert(pf->slot_id);
                            }
                        }

                        if (seen_slots.size() == permits.c_max()) {
                            BucketId sink_wm = 0ULL;
                            if (sink_client.query_gc_watermark(sink_wm)) {
                                ObserverBootstrapSnapshot snap{};
                                std::map<EntityId, SeqNo> merged_known;
                                auto record_known_seq = [&](EntityId eid, SeqNo seq) {
                                    if (seq == 0ULL) {
                                        return;
                                    }
                                    auto [it, ins] = merged_known.emplace(eid, seq);
                                    if (!ins && seq > it->second) {
                                        it->second = seq;
                                    }
                                };
                                EpochGen max_gen = 0ULL;

                                for (const auto& rec : slab.records) {
                                    if (const auto* t = std::get_if<TaskRecord>(&rec)) {
                                        if (sink_wm > 0ULL && t->due_bucket <= sink_wm) {
                                            continue;
                                        }
                                        snap.unsettled_tasks.push_back(*t);
                                    } else if (const auto* r = std::get_if<RevokeTombstoneRecord>(&rec)) {
                                        if (sink_wm > 0ULL && r->target_due_bucket <= sink_wm) {
                                            continue;
                                        }
                                        snap.unsettled_revokes.push_back(*r);
                                    } else if (const auto* w = std::get_if<CoalesceWatermarkRecord>(&rec)) {
                                        if (sink_wm > 0ULL && w->witness_due_bucket <= sink_wm) {
                                            continue;
                                        }
                                        snap.active_coalesce_watermarks.push_back(*w);
                                    } else if (const auto* c = std::get_if<EntityCursorRecord>(&rec)) {
                                        snap.active_cursors.push_back(*c);
                                    } else if (const auto* l = std::get_if<OwnershipLeaseRecord>(&rec)) {
                                        if (l->owner_node_id != kInvalidNodeId) {
                                            if (sink_wm > 0ULL && l->bucket_id <= sink_wm) {
                                                continue;
                                            }
                                            snap.bucket_leases.push_back(*l);
                                            if (l->epoch_gen > max_gen) {
                                                max_gen = l->epoch_gen;
                                            }
                                        } else {
                                            for (const auto& kv : l->known_seq_vector) {
                                                record_known_seq(kv.entity_id, kv.known_seq);
                                            }
                                        }
                                    } else if (const auto* pf = std::get_if<PermitFluxRecord>(&rec)) {
                                        snap.permit_flux_ledger.push_back(*pf);
                                    }
                                }
                                for (const auto& [eid, kseq] : merged_known) {
                                    snap.known_seq_vector.push_back(EntityKnownSeq{eid, kseq});
                                }
                                snap.observed_gc_watermark = sink_wm;
                                snap.observed_epoch_gen = max_gen;
                                snap.verified_from_cluster_and_sink = true;
                                const Status bst = !opts.in_memory
                                    ? sync.complete_observer_bootstrap(snap, state, permits,
                                                                       *storage, slab, utc_now)
                                    : sync.complete_observer_bootstrap(snap, state, permits, utc_now);
                                if (bst.ok()) {
                                    metrics.observer_bootstrap_completed = true;
                                    metrics.observer_full_snapshot_verified = true;
                                    metrics.observer_bootstrap_ms = now_mono_ms() - start_mono;
                                    claim_locally_owned_slots(permits, sink_client, opts.node_id);
                                    seed_local_next_seq();
                                    inject_initial_tasks_if_ready();
                                }
                            }
                        } else {
                            ++metrics.observer_partial_slabs_skipped;
                        }
                    } else {
                        if (state.join_slab(slab).ok()) {
                            (void)sync.absorb_slab_leases(slab);
                            absorb_peer_permit_fluxes(slab);
                        }
                    }
                }
            }
        }

        // If still observer and tasks pending, probe the real guarded outbound write API
        // periodically so observer_writes_blocked counts only actual ObserverColdStart rejections.
        if (!sync.can_participate_in_writes()) {
            if (!injection_done && (mono_now - last_observer_probe_mono >= 100LL)) {
                last_observer_probe_mono = mono_now;
                probe_observer_write_guard(UdpMessageKind::SlabChunk);
            }
            continue;
        }

        if (!ready_written && !opts.ready_file.empty()) {
            write_atomic_file(opts.ready_file, "READY\n");
            ready_written = true;
        }

        const UtcMs utc_now = now_utc_ms();
        std::vector<EntityCursorRecord> new_cursors;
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
                auto cur = state.record_settlement(rev.entity_id, rev.target_seq, utc_now);
                if (cur.ok()) {
                    new_cursors.push_back(cur.value);
                }
            } else if (sres.status.code == StatusCode::AlreadySettled ||
                       sres.terminal_outcome == TerminalOutcome::Revoked ||
                       sres.terminal_outcome == TerminalOutcome::Executed) {
                auto cur = state.record_settlement(rev.entity_id, rev.target_seq, utc_now);
                if (cur.ok()) {
                    new_cursors.push_back(cur.value);
                }
            } else if (sres.status.code == StatusCode::StaleGeneration) {
                ++metrics.stale_gen_seen;
                fenced_away_buckets.insert(rev.target_due_bucket);
            }
        }

        // 2. Execute due tasks owned by this node using conserved permits (filter BEFORE truncation).
        const auto due_tasks = state.collect_due_tasks_filtered(
            utc_now,
            32U,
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
                auto cur = state.record_settlement(task.entity_id, task.seq, utc_now);
                if (cur.ok()) {
                    new_cursors.push_back(cur.value);
                }
            } else if (sres.status.code == StatusCode::AlreadySettled ||
                       sres.terminal_outcome == TerminalOutcome::Executed ||
                       sres.terminal_outcome == TerminalOutcome::Revoked) {
                auto cur = state.record_settlement(task.entity_id, task.seq, utc_now);
                if (cur.ok()) {
                    new_cursors.push_back(cur.value);
                }
            } else if (sres.status.code == StatusCode::StaleGeneration) {
                ++metrics.stale_gen_seen;
                fenced_away_buckets.insert(task.due_bucket);
            }
        }

        // Persist & replicate settlement updates (cursors / newly claimed leases).
        if (!new_cursors.empty() || !new_leases.empty()) {
            FieldSlab delta{};
            delta.header.origin_node_id = opts.node_id;
            delta.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
            delta.header.slab_seq = next_slab_seq++;
            delta.header.created_utc_ms = utc_now;
            for (auto& c : new_cursors) {
                delta.records.emplace_back(std::move(c));
            }
            for (auto& l : new_leases) {
                delta.records.emplace_back(std::move(l));
            }
            (void)state.join_slab(delta);
            (void)sync.absorb_slab_leases(delta);
            auto frames_res = sync.prepare_durable_outbound(*storage, delta, UdpMessageKind::SlabChunk);
            if (frames_res.ok()) {
                broadcast_datagrams(udp_fd, frames_res.value, opts.peers, metrics);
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
                        if (fenced_peers.count(lease.owner_node_id) > 0U &&
                            alive_nodes[static_cast<std::size_t>(
                                lease.bucket_id % alive_nodes.size())] == opts.node_id) {
                            late_peers.insert(lease.owner_node_id);
                        }
                    }
                    for (const auto& flux : permits.snapshot_flux_records()) {
                        if (fenced_peers.count(flux.to_node_id) > 0U &&
                            alive_nodes[static_cast<std::size_t>(
                                flux.slot_id % alive_nodes.size())] == opts.node_id) {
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
                    // Step 1: Build takeover proposal without mutating live state or permits.
                    std::vector<BucketId> my_takeover_buckets;
                    for (const auto& lease : state.all_bucket_leases()) {
                        if (lease.owner_node_id == peer_id && !alive_nodes.empty()) {
                            const NodeId chosen =
                                alive_nodes[static_cast<std::size_t>(lease.bucket_id % alive_nodes.size())];
                            if (chosen == opts.node_id) {
                                my_takeover_buckets.push_back(lease.bucket_id);
                            }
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
                            fenced_away_buckets.insert(h.bucket_id);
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
                    } else {
                        all_slots_claimed = false;
                        break;
                    }
                }
                if (!all_slots_claimed) {
                    ++metrics.fence_takeover_retries;
                    continue;
                }

                // Step 4: Persist + fsync the confirmed FenceNotice (flags = 0) carrying
                // ONLY sink-confirmed buckets and slots BEFORE applying/broadcasting.
                if (!pending.durable_prepared) {
                    FieldSlab fence_slab{};
                    fence_slab.header.flags = 0U;
                    fence_slab.header.origin_node_id = opts.node_id;
                    fence_slab.header.lane_id = static_cast<uint8_t>(HorizonLane::Near);
                    fence_slab.header.slab_seq = next_slab_seq;
                    fence_slab.header.created_utc_ms = utc_now;
                    for (const auto& h : pending.handoffs) {
                        if (pending.fenced_buckets.count(h.bucket_id) > 0U) {
                            fence_slab.records.emplace_back(h);
                        }
                    }
                    for (const auto& rf : pending.reclaimed) {
                        if (pending.claimed_slots.count(rf.slot_id) > 0U) {
                            fence_slab.records.emplace_back(rf);
                        }
                    }
                    if (!fence_slab.records.empty()) {
                        auto frames_res = sync.prepare_durable_outbound(
                            *storage, fence_slab, UdpMessageKind::FenceNotice);
                        if (!frames_res.ok()) {
                            ++metrics.fence_takeover_retries;
                            continue;
                        }
                        ++next_slab_seq;
                        pending.outbound_frames = std::move(frames_res.value);
                        pending.durable_fence_slab = std::move(fence_slab);
                    }
                    pending.durable_prepared = true;
                }

                // Step 5: All external fencing, slot claims, and durable fsync succeeded;
                // now commit to live state/permits, broadcast FenceNotice, confirm peer fenced,
                // and erase the reconciled takeover entry.
                if (!pending.durable_fence_slab.records.empty()) {
                    (void)state.join_slab(pending.durable_fence_slab);
                    (void)sync.absorb_slab_leases(pending.durable_fence_slab);
                    for (const auto& h : pending.handoffs) {
                        if (pending.fenced_buckets.count(h.bucket_id) > 0U) {
                            fenced_away_buckets.erase(h.bucket_id);
                        }
                    }
                    std::vector<PermitFluxRecord> confirmed_reclaimed;
                    confirmed_reclaimed.reserve(pending.claimed_slots.size());
                    for (const auto& rf : pending.reclaimed) {
                        if (pending.claimed_slots.count(rf.slot_id) > 0U) {
                            confirmed_reclaimed.push_back(rf);
                        }
                    }
                    if (!confirmed_reclaimed.empty()) {
                        (void)permits.absorb_flux_batch(confirmed_reclaimed);
                        for (const auto& rf : confirmed_reclaimed) {
                            (void)permits.confirm_slot_claim(rf.slot_id, rf.slot_gen);
                        }
                    }
                }
                if (sync.peer_health(peer_id) == PeerHealthState::TakingOver &&
                    pending.superseded_slots.empty() && !pending.alive_nodes.empty()) {
                    (void)permits.fence_failed_node(peer_id, pending.alive_nodes, utc_now);
                }
                if (!pending.outbound_frames.empty()) {
                    broadcast_datagrams(udp_fd, pending.outbound_frames, opts.peers, metrics);
                }
                const bool newly_fenced = (sync.peer_health(peer_id) != PeerHealthState::Fenced);
                if (sync.confirm_peer_fenced(peer_id).ok() && newly_fenced) {
                    ++metrics.peers_fenced;
                }
                pending_fence_takeovers_.erase(pending_it);
            }
        }

        // 4. Periodic full 7-item anti-entropy snapshot broadcast (recovers UDP drops & bootstraps observers).
        if (injection_done && (mono_now - last_sync_mono >= 300LL)) {
            last_sync_mono = mono_now;
            auto snap_res = state.export_snapshot_slab(
                opts.node_id, HorizonLane::Near, next_slab_seq, utc_now);
            if (snap_res.ok()) {
                FieldSlab snap_slab = std::move(snap_res.value);
                snap_slab.header.flags = kSlabFlagFullStateSnapshot;
                for (const auto& pf : permits.snapshot_flux_records()) {
                    snap_slab.records.emplace_back(pf);
                }
                auto frames_res =
                    sync.prepare_durable_outbound(*storage, snap_slab, UdpMessageKind::SlabChunk);
                if (frames_res.ok()) {
                    ++next_slab_seq;
                    broadcast_datagrams(udp_fd, frames_res.value, opts.peers, metrics);
                }
            }
        }
    }

    (void)storage->flush_and_sync();
    ::close(udp_fd);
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
        << "permits_c_max=" << permits.c_max() << '\n';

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
        << "      [--mtu <bytes>] [--hmac-key <str>] [--tasks <N>] [--entities <E>]\n"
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
        } else if (arg == "--mtu") {
            if (!require_arg(i, val)) return 2;
            uint64_t m = 0;
            if (!parse_u64(val, m)) return 2;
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
