#!/usr/bin/env python3
"""Instrument only the benchmark node. Keep the upstream judge binary unchanged."""
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
observe = '        auto& entry = audit_entries[EntitySeqKey{eid, seq}];'
inject = '            if (state.join_slab(slab).ok()) {\n                (void)sync.absorb_slab_leases(slab);'
assert s.count(observe) == s.count(inject) == 1, 'Node code changed. Review injection sites first.'
s = s.replace(observe, r"""
        if (const char* log = std::getenv("CF_AUDIT_TRACE")) {
            std::ofstream trace(log, std::ios::app);
            trace << ::getpid() << " " << eid << " " << seq << " "
                  << (outcome == TerminalOutcome::Executed ? "E" : "R") << std::endl;
        }
""" + observe)
s = s.replace(inject, r"""
            // Only Bench 4a. Keep generated inputs intact up to the point of handoff.
            // Deliberately redirect the first queued cancellation to the next task
            // in the same entity, same time bucket. Never change the benchmark judge.
            if (opts.node_id == 1 && opts.revoke_pct == 20 && created == 0 &&
                std::getenv("CF_INJECT_SWAP")) {
                const TaskRecord* successor = nullptr;
                RevokeTombstoneRecord* first = nullptr;
                for (auto& item : slab.records) {
                    if (auto* t = std::get_if<TaskRecord>(&item);
                        t && t->entity_id == 1000001 && t->seq == 2) successor = t;
                    if (auto* r = std::get_if<RevokeTombstoneRecord>(&item);
                        r && r->entity_id == 1000001 && r->target_seq == 1) first = r;
                }
                if (!successor || !first || successor->due_bucket != first->target_due_bucket)
                    std::abort();
                first->target_seq = successor->seq;
                first->target_task_id = successor->task_id;
            }
""" + inject)
Path(sys.argv[2]).write_text(s)
