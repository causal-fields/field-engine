"""Compare two takeover progress representations for one ordered plan.

Each item has a distinct ID (its initial index). A means confirmed, S means
superseded, and R means a transient failure. An attempt models the result
after any immediate ballot adjustment. No storage or network is simulated.
"""

from itertools import product


OUTCOMES = ("A", "S", "RA", "RS")


def by_sets(plan, skip_failure=False):
    """Revisit the full plan each round, skipping both kinds of decided ID."""
    confirmed, superseded = set(), set()
    replies = [iter(events) for events in plan]
    trace = []
    while len(confirmed) + len(superseded) < len(plan):
        calls = []
        for item in range(len(plan)):
            if item in confirmed or item in superseded:
                continue
            reply = next(replies[item])
            calls.append((item, reply))
            if reply == "A":
                confirmed.add(item)
            elif reply == "S":
                superseded.add(item)
            elif not skip_failure:
                break
        trace.append(tuple(calls))
    return trace, tuple(item for item in range(len(plan)) if item in confirmed)


def by_prefix(plan, skip_failure=False):
    """Compact confirmed IDs in place. Skipping an unresolved ID is the mutant."""
    items = list(range(len(plan)))
    replies = [iter(events) for events in plan]
    read = kept = 0
    trace = []
    while read < len(items):
        calls = []
        while read < len(items):
            item = items[read]
            reply = next(replies[item])
            calls.append((item, reply))
            if reply == "R" and not skip_failure:
                break
            if reply == "A":
                items[kept] = item
                kept += 1
            read += 1
        trace.append(tuple(calls))
    return trace, tuple(items[:kept])


def main():
    total = 0
    for size in range(1, 8):
        count = 0
        for plan in product(OUTCOMES, repeat=size):
            baseline = by_sets(plan)
            compact = by_prefix(plan)
            expected = tuple(i for i, replies in enumerate(plan) if replies[-1] == "A")
            if baseline != compact or compact[1] != expected:
                raise AssertionError((plan, baseline, compact, expected))
            count += 1
        if count != 4**size:
            raise AssertionError((size, count))
        total += count
        print(f"length={size} matched={count}")
    print(f"ordered_plans={total} mismatches=0")

    # Only change the policy on R. The second ID can now be confirmed while
    # the first still needs a retry. Advancing a prefix past that hole loses it.
    witness = ("RA", "A")
    baseline = by_sets(witness, skip_failure=True)
    mutant = by_prefix(witness, skip_failure=True)
    if baseline[0] == mutant[0] or baseline[1] != (0, 1) or mutant[1] != (1,):
        raise AssertionError((witness, baseline, mutant))
    print(f"skip_failure={witness} negative_control=detected")
    print(f"sets   rounds={baseline[0]} confirmed={baseline[1]}")
    print(f"prefix rounds={mutant[0]} confirmed={mutant[1]}")


if __name__ == "__main__":
    main()
