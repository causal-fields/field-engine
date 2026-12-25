#pragma once

#include <utility>

#include "field_engine/field_slab.hpp"
#include "field_engine/types.hpp"

namespace field_engine {

enum class TerminalOutcome : uint8_t {
    Pending = 0,
    Executed = 1,
    Revoked = 2,
};

// Fence token presented to the linearizable downstream sink on every terminal transition.
// The sink MUST enforce:
//   1. owner_gen >= sink_gen
//   2. bucket_id > sink_gc_watermark
//   3. permit_slot_gen >= sink_slot_gen[permit_slot_id]
struct SinkFenceToken {
    EpochGen owner_gen{0};
    BucketId bucket_id{0};
    SlotId permit_slot_id{0};
    SlotGen permit_slot_gen{0};
};

struct SinkArbitrationResult {
    Status status{};
    TerminalOutcome terminal_outcome{TerminalOutcome::Pending};
    EpochGen observed_sink_gen{0};
    BucketId observed_sink_gc_watermark{0};
};

// Linearizable downstream sink contract responsible for mutually exclusive
// terminal arbitration (Executed vs Revoked) and authoritative GC watermark tracking.
class SinkInterface {
public:
    virtual ~SinkInterface() = default;

    // Conditionally transition a pending task to Executed if and only if
    // fence checks pass, hard_deadline_utc_ms is not exceeded, and no terminal
    // outcome has been committed yet.
    [[nodiscard]] virtual SinkArbitrationResult try_execute(const TaskRecord& task,
                                                            const SinkFenceToken& fence,
                                                            UtcMs now_utc_ms) = 0;

    // Conditionally transition a pending task to Revoked if and only if
    // fence checks pass and the task has not already been Executed.
    [[nodiscard]] virtual SinkArbitrationResult try_revoke(const RevokeTombstoneRecord& revoke,
                                                           const SinkFenceToken& fence,
                                                           UtcMs now_utc_ms) = 0;

    // Monotonically advance the authoritative sink GC watermark under owner_gen fencing.
    [[nodiscard]] virtual Status advance_gc_watermark(BucketId new_watermark,
                                                      EpochGen owner_gen) = 0;

    // Query authoritative (sink_gen, sink_gc_watermark) for safe recovery pruning
    // and Cold-Start Observer Guard bootstrap.
    [[nodiscard]] virtual Result<std::pair<EpochGen, BucketId>> query_watermarks() const = 0;
};

}  // namespace field_engine
