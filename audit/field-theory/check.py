#!/usr/bin/env python3
"""Compare every sink success with the independent Bench 4a input contract."""
from pathlib import Path
from collections import defaultdict
import sys
runs = defaultdict(list)
for row in Path(sys.argv[1]).read_text().splitlines():
    pid, eid, seq, out = row.split()
    runs[pid].append(((int(eid),int(seq)),out))
if not runs: raise SystemExit("Missing terminal trace")
first = next(iter(runs.values()))
expected = {}
for node in (1,2,3):
    for i in range(60):
        key = (node*1000000 + (i % 6)+1, i//6+1)
        expected[key] = 'R' if (37*i+node)%100 < 20 else 'E'
observed = defaultdict(list)
for k,v in first: observed[k].append(v)
keys = set(observed) | set(expected)
wrong = {k:(expected.get(k), observed.get(k,[])) for k in sorted(keys)
         if k not in expected or observed.get(k) != [expected[k]]}
print('4a events=%d keys=%d executed=%d revoked=%d outcome_mismatches=%d' % (
    len(first),len(observed),sum(v=='E' for k,v in first),sum(v=='R' for k,v in first),len(wrong)))
for key,(exp,got) in wrong.items():
    print(f'  {key}: expected={exp} actual={got}')
if len(sys.argv)>2 and sys.argv[2]=='swap':
    if wrong != {(1000001,1): ('R',['E']), (1000001,2): ('E',['R'])}:
        raise SystemExit('Swap was not reproduced exactly')
    print('Negative control: both mismatches detected as expected')
elif wrong:
    raise SystemExit('Unexpected terminal outcomes')
