# Design: generation-pinned audit event ordering

## Problem

A rule reload can race with an in-flight privileged syscall, a container mount,
a worker restart, PID reuse, event-sequence reuse, and a rollback.  A safe
audit pipeline must make one operation belong to exactly one complete rule
generation and emit at most one final record for that operation.

## Core invariant

For every admitted privileged operation `o`:

1. `o` is associated with a unique `op_id`.
2. At admission time the coordinator reads the current immutable rule
   generation `g(o)` and stores that pin.
3. Every terminal audit event for `o` is adjudicated using the rules in
   `g(o)`, never the active generation at processing time.
4. The ledger accepts one final `AuditRecord` per `op_id`.
5. The record's unique event UID is
   `(boot_id, worker_id, worker_incarnation, audit_sequence)`.
6. The process fence is
   `(boot_id, pid, incarnation, pid_namespace, mount_namespace, container_id)`;
   PID reuse creates a new incarnation and therefore a new fence.

These rules make duplicate processing idempotent and prevent a reused event id
from overwriting another process's result.

## Reload and rollback state machine

```text
INITIAL_G1 --reload--> ACTIVE_G2 --rollback(target=G1 snapshot)--> ACTIVE_G3(copy of G1)
```

- Generation ids are monotonic and immutable.
- A reload creates `G(n+1)` and a `SwitchBarrier` whose boundary is the set of
  active operations pinned to the previous generation.
- The barrier converges when every boundary operation has a final ledger record
  and its pinned generation has no remaining active operation.
- An empty boundary converges immediately.
- Rollback does not reactivate generation id `G1`.  It copies the target
  snapshot into a new `ROLLBACK` generation `G3`, records the source/target/
  restored ids and revoked rule ids, and installs `G3` as active.
- Operations admitted before rollback and pinned to `G2` still finish under
  `G2`.  Operations admitted after rollback use `G3`; revoked `G2` rule ids are
  absent from `G3`.

This distinguishes “historical adjudication of an already admitted operation”
from “revoked rules becoming active for new operations”.

## Worker restart and recovery

The Journal is an append-only JSONL/WAL-like log.  It records:

- `generation.installed` with the complete immutable rule snapshot and hash;
- `process.registered`;
- `operation.started` with the pinned generation;
- `raw.event.received`;
- `record.committed`;
- `rollback.committed`;
- `switch.opened` / `switch.converged`;
- `worker.restarted` with old and new epoch ids.

Recovery replays these entries, restores generations/processes/rollback and
ledger records, removes finalized active operations, and requeues raw events
whose operation has no committed record.  A restart increments
`worker_incarnation`; audit sequences may restart at one, but the full event UID
remains unique.

## Bounded memory

Each hot structure has both an entry/item cap and a deterministic JSON UTF-8
byte cap:

- rule table/generations;
- pending raw event queue;
- process identity map;
- active operation map;
- rollback records;
- audit ledger.

Limits are enforced before insertion.  Overflow raises
`CapacityExceededError` instead of growing unbounded.  Metrics expose current
and peak counts/bytes and rejected writes.  In the acceptance workload all
structures remain far below their defaults and `rejected == 0`.

## Deterministic validation

`scenarios.py` produces ordered logical steps.  The primary scenario covers the
complete reported failure chain.  `build_stress_script(seed, operations)`
generates reloads, rollbacks, restarts, PID reuse, event-sequence reset,
container mounts and bypass attempts from a seeded RNG.

`invariants.check_run` verifies pin equality, exactly-once records, identity
fences, rollback rule exclusion, barrier latency, queue drainage, memory caps
and unaffected-process auditing.  `validator.run_acceptance` also replays each
scenario and compares ledger fingerprints.

## Mapping to a real auditd deployment

1. Assign a stable operation id at the syscall entry/audit-context creation
   point and carry it through all audit fragments.
2. Pin an immutable rule-set snapshot/RCU generation into the audit context.
3. Publish a new rule generation atomically; track worker acknowledgement and
   in-flight pinned contexts for the convergence barrier.
4. Use kernel audit serial plus boot id and worker epoch as the durable event
   UID; do not key results by a reusable sequence alone.
5. Key process metadata by `(pid, start_time/incarnation, pid namespace, mount
   namespace)` rather than PID alone.
6. Persist generation/rollback and commit offsets in a WAL; make record
   consumption idempotent by operation/event UID.
7. Apply explicit queue/table bounds and backpressure or fail-closed admission;
   never silently drop a privileged audit event.
8. Keep a deterministic replay/regression harness like the one in this
   repository for rule-reload ordering tests.
