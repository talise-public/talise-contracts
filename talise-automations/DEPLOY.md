# talise_automations — mainnet deployment

- PACKAGE_ID:  0xf6190d582f88dc3301e060820ebe81b656d96f6bf71c0f6f2e0cf23cbde0339c
- REGISTRY_ID: 0x7a1d890e9b03ace32048ed09acb3856cbfbb021db67baf97e0fe41feebd10178  (AutomationRegistry, shared)
- ADMIN_CAP:   0x8d4d84c31f3a7c2aa1f9002ea963a1ef7acd887c8e180936ee67fd136ae3604e  (held by publisher 0x8a319…)
- publish digest: 9nMnoLHXwJgm9rpWyF1GCYY3eM1CpytVG2nTq7h1qCHW

## There is no worker gate

`execute_due` is PERMISSIONLESS and has never consulted the registry's worker
allowlist. The registered worker
`0x91f2aafd089acadd893935ec083928bb8804313b557fe6b111787acc31e8a64b`
(`add_worker` digest `HYDDY4Ljy2RXrhHW4adaqgs5xWqUVEc3ubHfUVjh2CXc`) holds NO
special authority — it is an ordinary funded caller, and removing it would stop
nothing. `worker_addresses` and `registry.admin` are vestigial fields kept only
because a published struct's layout is frozen under `compatible`. If you are
paging in during an incident: the only lever that stops releases is
`set_paused(registry, admin_cap, true)`, which now emits `RegistryPauseSet`.

Money safety does not rest on who calls: the caller cannot choose the
destination, the amount, or the timing, and missed intervals are skipped rather
than banked (`next_cursor_ms`), so a long-paused rule cannot fire a backlog.

## What the next upgrade does and does not fix

The active policy is `compatible`, so the backlog clamp, the interval bounds and
the `set_paused` event all ship as function-BODY changes — no struct or
signature moves. Two things that does NOT achieve, and both must be tracked:

1. **Old bytecode stays callable.** Publishing this upgrade does not retire
   v2's `execute_due`; that version remains callable against the same shared
   `StandingOrder` objects and still banks the backlog. The clamp is only
   effective once the old package version is no longer reachable, which a
   `compatible` upgrade cannot enforce. There is no operational version field on
   `StandingOrder` to gate on — the layout is frozen — so the residual exposure
   is real until the orders are migrated to a fresh package lineage.
2. **`create` stays callable with an unchecked `first_due_ms`.** Move the client
   PTB builder (`web/lib/automations.ts`) to `create_v2`, which takes a `Clock`.

`AutomationRegistry` has no way to identify itself to `execute_due`, so the
global pause depends on `init` remaining the only place a registry is shared.
Never add a function that shares a second one.

## Tests

`sui move build` clean + `sui move test` 14/14 pass — create/execute/topup/cancel,
can't-execute-before-due, permissionless-execute, owner-gate, the resume backlog
clamp (and that a merely-late release keeps its cadence), the `create_v2` clock
bounds, the interval bounds, cursor saturation, registry-pause precedence, and
no-op pause rejection.
