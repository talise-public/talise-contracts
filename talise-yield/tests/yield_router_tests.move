/// Full-coverage tests for `talise_yield::yield_router`.
///
/// A `Mock` object (key + store) stands in for a real venue receipt
/// (Suilend Obligation / NAVI AccountCap / Scallop sUSDC / AlphaLend
/// position) — the router custodies + rotates receipts opaquely, so the
/// type doesn't matter for its own logic. Covers: mint, deposit/take, the
/// inline rebalance authority (arm/pause/disable), the v2 registry (bounded
/// + revocable worker set, global stop, circuit breaker, two-step admin
/// rotation), and the begin/end_rotation_v2 hot-potato pair including every
/// guard branch and its precedence.
///
/// TESTS CHANGED BY THE 2026-08-31 AUDIT REMEDIATION:
///   • `rotation_moves_receipt_between_venues` asserted BUGGY behaviour. It
///     withdrew the real receipt, transferred it away, and closed the potato
///     with a brand-new unrelated `Mock` — the exact keeper-theft shape — and
///     passed. Its successor `rotation_v2_completes_with_adapter_attestation`
///     needs a sealed `VenueDeposit` attesting the landed value, which no
///     caller outside this package can construct.
///   • `rotation_by_non_worker_aborts`, `rotation_over_cap_aborts`,
///     `rotation_same_venue_aborts` and `rotation_into_paused_venue_aborts`
///     drove the v1 entry points, which are now disabled outright; they were
///     re-pointed at `*_v2`, and the disabled v1 entry points are covered by
///     `v1_enable_rebalance_is_disabled` + `v1_begin_rotation_is_disabled`.
///     `end_rotation` has no test of its own: its ticket can only come from
///     `begin_rotation`, which now aborts first, so the call is unreachable.
///
/// NOT TESTABLE AT RUNTIME, BY DESIGN: closing a rotation with a junk receipt
/// is now a TYPE error, not a policy failure — `end_rotation_v2` demands a
/// `VenueDeposit`, whose only constructor is `public(package)`. An attacker's
/// package cannot name it, so there is no aborting call to assert on. What is
/// asserted below is the next layer: an attestation for the wrong venue, and
/// one whose value is under the rotated notional's floor.
#[test_only]
module talise_yield::yield_router_tests;

use std::unit_test::{assert_eq, destroy};
use sui::{clock, test_scenario as ts, transfer};
use talise_yield::yield_router::{
    Self,
    YieldPosition,
    YieldPositionV2,
    RebalanceRegistry,
    RebalanceRegistryV2,
};

const ADMIN: address = @0xA;
const USER: address = @0xB;
const RANDO: address = @0xC;
const WORKER: address = @0xE;

const SUILEND: u8 = 1;
const NAVI: u8 = 2;

const WINDOW_MS: u64 = 86_400_000;
const DELAY_MS: u64 = 172_800_000;

/// Stands in for a venue receipt — carries a notional like a real cToken /
/// sUSDC balance would, so it isn't a bare-UID struct the linter mistakes
/// for a capability.
public struct Mock has key, store { id: UID, notional: u64 }

fun mint_mock(scenario: &mut ts::Scenario): Mock {
    Mock { id: object::new(ts::ctx(scenario)), notional: 0 }
}

fun a_clock(scenario: &mut ts::Scenario): clock::Clock {
    clock::create_for_testing(ts::ctx(scenario))
}

/// Legacy (v1) registry + a v1 position, for the paths that still use them.
fun setup_v1(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, ADMIN);
    yield_router::new_registry(ts::ctx(scenario));
    ts::next_tx(scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(scenario);
    yield_router::add_worker(&mut reg, WORKER, ts::ctx(scenario));
    ts::return_shared(reg);
    ts::next_tx(scenario, USER);
    yield_router::mint_position(ts::ctx(scenario));
}

/// The canonical-registry pin makes the production `new_registry_v2`
/// uncallable in a test VM (no object can be given a chosen id), so the v2
/// registry is built directly and kept as a local — `begin_rotation_v2` only
/// needs a reference.
fun a_registry_v2(scenario: &mut ts::Scenario, worker: address): RebalanceRegistryV2 {
    ts::next_tx(scenario, ADMIN);
    let mut reg = yield_router::new_registry_v2_for_testing(ADMIN, ts::ctx(scenario));
    yield_router::add_worker_v2(&mut reg, worker, ts::ctx(scenario));
    reg
}

/// Mint a v2 position, fund it at NAVI, and arm rotation against `reg`.
fun arm_v2(
    scenario: &mut ts::Scenario,
    reg: &RebalanceRegistryV2,
    clk: &clock::Clock,
    max_per_rotation: u64,
    max_per_window: u64,
) {
    ts::next_tx(scenario, USER);
    yield_router::mint_position_v2(ts::ctx(scenario));
    ts::next_tx(scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(scenario);
    let m = mint_mock(scenario);
    yield_router::deposit_receipt_v2(&mut pos, m, NAVI, 5_000, ts::ctx(scenario));
    yield_router::enable_rebalance_v2(
        &mut pos,
        reg,
        max_per_rotation,
        max_per_window,
        clk.timestamp_ms() + 10 * WINDOW_MS,
        clk,
        ts::ctx(scenario),
    );
    ts::return_shared(pos);
}

// ── Lifecycle (v1, still owner-signed) ─────────────────────────────

#[test]
fun mint_sets_owner_and_empty_state() {
    let mut scenario = ts::begin(ADMIN);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position(ts::ctx(&mut scenario));
    ts::next_tx(&mut scenario, USER);
    let pos = ts::take_shared<YieldPosition>(&scenario);
    assert_eq!(yield_router::owner(&pos), USER);
    assert_eq!(yield_router::basis_usdc(&pos), 0);
    assert_eq!(yield_router::active_venues(&pos), 0);
    assert_eq!(yield_router::rotations_total(&pos), 0);
    assert_eq!(yield_router::rebalance_enabled(&pos), false);
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test]
fun deposit_then_take_tracks_basis_and_venue() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);

    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt(&mut pos, m, NAVI, 1_000, ts::ctx(&mut scenario));
    assert_eq!(yield_router::basis_usdc(&pos), 1_000);
    assert_eq!(yield_router::holds(&pos, NAVI), true);

    let back: Mock = yield_router::take_receipt(&mut pos, NAVI, 400, ts::ctx(&mut scenario));
    assert_eq!(yield_router::basis_usdc(&pos), 600);
    assert_eq!(yield_router::holds(&pos, NAVI), false);
    transfer::public_transfer(back, USER);
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::ENotOwner)]
fun deposit_by_non_owner_aborts() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, RANDO);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt(&mut pos, m, NAVI, 1, ts::ctx(&mut scenario));
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EVenueNotAllowed)]
fun deposit_unknown_venue_aborts() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt(&mut pos, m, 9, 1, ts::ctx(&mut scenario)); // venue 9 invalid
    ts::return_shared(pos);
    ts::end(scenario);
}

/// AUDIT FIX: an over-large `basis_removed` used to clamp the basis to zero,
/// silently and permanently breaking `earned = value − basis`.
#[test, expected_failure(abort_code = yield_router::EBasisUnderflow)]
fun take_receipt_rejects_basis_underflow() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt(&mut pos, m, NAVI, 1_000, ts::ctx(&mut scenario));
    let back: Mock = yield_router::take_receipt(&mut pos, NAVI, 1_001, ts::ctx(&mut scenario));
    transfer::public_transfer(back, USER);
    ts::return_shared(pos);
    ts::end(scenario);
}

// ── Lifecycle (v2) ─────────────────────────────────────────────────

#[test]
fun mint_v2_starts_unarmed_and_unbound() {
    let mut scenario = ts::begin(ADMIN);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));
    ts::next_tx(&mut scenario, USER);
    let pos = ts::take_shared<YieldPositionV2>(&scenario);
    assert_eq!(yield_router::owner_v2(&pos), USER);
    assert_eq!(yield_router::basis_usdc_v2(&pos), 0);
    assert_eq!(yield_router::rebalance_enabled_v2(&pos), false);
    assert_eq!(yield_router::bound_registry_id(&pos).is_none(), true);
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test]
fun deposit_then_take_v2_tracks_basis_and_venue() {
    let mut scenario = ts::begin(ADMIN);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt_v2(&mut pos, m, NAVI, 1_000, ts::ctx(&mut scenario));
    assert_eq!(yield_router::basis_usdc_v2(&pos), 1_000);
    assert_eq!(yield_router::holds_v2(&pos, NAVI), true);

    let back: Mock = yield_router::take_receipt_v2(&mut pos, NAVI, 400, ts::ctx(&mut scenario));
    assert_eq!(yield_router::basis_usdc_v2(&pos), 600);
    assert_eq!(yield_router::holds_v2(&pos, NAVI), false);
    transfer::public_transfer(back, USER);
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EBasisUnderflow)]
fun take_receipt_v2_rejects_basis_underflow() {
    let mut scenario = ts::begin(ADMIN);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt_v2(&mut pos, m, NAVI, 10, ts::ctx(&mut scenario));
    let back: Mock = yield_router::take_receipt_v2(&mut pos, NAVI, 11, ts::ctx(&mut scenario));
    transfer::public_transfer(back, USER);
    ts::return_shared(pos);
    ts::end(scenario);
}

/// Named rejection instead of a raw framework abort out of `dof::add`.
#[test, expected_failure(abort_code = yield_router::EVenueOccupied)]
fun deposit_v2_into_occupied_venue_aborts() {
    let mut scenario = ts::begin(ADMIN);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let a = mint_mock(&mut scenario);
    let b = mint_mock(&mut scenario);
    yield_router::deposit_receipt_v2(&mut pos, a, NAVI, 1, ts::ctx(&mut scenario));
    yield_router::deposit_receipt_v2(&mut pos, b, NAVI, 1, ts::ctx(&mut scenario));
    ts::return_shared(pos);
    ts::end(scenario);
}

// ── The v1 rotation trio is disabled ───────────────────────────────

#[test, expected_failure(abort_code = yield_router::EDeprecatedUnsafePath)]
fun v1_enable_rebalance_is_disabled() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let clk = a_clock(&mut scenario);
    yield_router::enable_rebalance(&mut pos, 1, 1, 1, &clk, ts::ctx(&mut scenario));
    clock::destroy_for_testing(clk);
    ts::return_shared(pos);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EDeprecatedUnsafePath)]
fun v1_begin_rotation_is_disabled() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    let reg = ts::take_shared<RebalanceRegistry>(&scenario);
    let clk = a_clock(&mut scenario);
    let (old, ticket) = yield_router::begin_rotation<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 1, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, USER);
    yield_router::end_rotation(&mut pos, mint_mock(&mut scenario), ticket, &clk);
    clock::destroy_for_testing(clk);
    ts::return_shared(pos);
    ts::return_shared(reg);
    ts::end(scenario);
}

/// The v1 owner kill switch stays live — it is the exit from an authority a
/// position may already have been granted before this upgrade.
#[test]
fun v1_owner_kill_switch_still_works() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPosition>(&scenario);
    yield_router::pause(&mut pos, ts::ctx(&mut scenario));
    yield_router::pause(&mut pos, ts::ctx(&mut scenario)); // redundant, must not abort
    yield_router::resume(&mut pos, ts::ctx(&mut scenario));
    yield_router::disable_rebalance(&mut pos, ts::ctx(&mut scenario));
    assert_eq!(yield_router::rebalance_enabled(&pos), false);
    ts::return_shared(pos);
    ts::end(scenario);
}

// ── Rebalance authority (v2) ───────────────────────────────────────

#[test]
fun enable_v2_binds_the_registry_and_disable_drops_it() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    assert_eq!(yield_router::rebalance_enabled_v2(&pos), true);
    assert_eq!(yield_router::bound_registry_id(&pos), option::some(object::id(&reg)));

    yield_router::set_rebalance_paused_v2(&mut pos, true, ts::ctx(&mut scenario));
    assert_eq!(yield_router::rebalance_paused_v2(&pos), true);
    yield_router::set_rebalance_paused_v2(&mut pos, false, ts::ctx(&mut scenario));

    yield_router::disable_rebalance_v2(&mut pos, ts::ctx(&mut scenario));
    assert_eq!(yield_router::rebalance_enabled_v2(&pos), false);
    assert_eq!(yield_router::bound_registry_id(&pos).is_none(), true);

    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::ENotOwner)]
fun enable_v2_by_non_owner_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, RANDO);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let clk = a_clock(&mut scenario);
    yield_router::enable_rebalance_v2(&mut pos, &reg, 1, 1, 1_000, &clk, ts::ctx(&mut scenario));
    clock::destroy_for_testing(clk);
    ts::return_shared(pos);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EInvalidCaps)]
fun enable_v2_with_window_cap_under_one_rotation_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let clk = a_clock(&mut scenario);
    yield_router::enable_rebalance_v2(
        &mut pos, &reg, 10_000, 5_000, 1_000, &clk, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(clk);
    ts::return_shared(pos);
    destroy(reg);
    ts::end(scenario);
}

// ── Rotation (v2 hot-potato pair) ──────────────────────────────────

/// THE headline fix. The attacker mints their own registry, names themselves a
/// worker, and passes it in — exactly the v1 bypass, which consulted the
/// attacker's own answers for the keeper allowlist and the circuit breaker.
/// The position is bound to the registry its OWNER armed against, so the
/// attacker's registry is rejected before anything else is read.
#[test, expected_failure(abort_code = yield_router::EWrongRegistry)]
fun rotation_v2_rejects_attacker_registry() {
    let mut scenario = ts::begin(ADMIN);
    let real = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &real, &clk, 10_000, 50_000);

    // RANDO's own registry, with RANDO as admin AND worker.
    ts::next_tx(&mut scenario, RANDO);
    let mut fake = yield_router::new_registry_v2_for_testing(RANDO, ts::ctx(&mut scenario));
    yield_router::add_worker_v2(&mut fake, RANDO, ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, RANDO);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &fake, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, RANDO);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(real);
    destroy(fake);
    ts::end(scenario);
}

/// An unarmed position has no binding at all, so every registry is the wrong
/// one — the guard fails closed rather than defaulting to "any registry".
#[test, expected_failure(abort_code = yield_router::EWrongRegistry)]
fun rotation_v2_on_unarmed_position_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    yield_router::mint_position_v2(ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let clk = a_clock(&mut scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 1, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, USER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 1),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// The happy path, and the shape the old `rotation_moves_receipt_between_venues`
/// used to prove was UNGUARDED: withdraw the receipt, hand back a different
/// object. It only closes now because the test module is part of this package
/// and can therefore reach the `public(package)` attestation constructor that
/// stands in for a venue adapter. No external caller can.
#[test]
fun rotation_v2_completes_with_adapter_attestation() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    assert_eq!(yield_router::holds_v2(&pos, NAVI), false);
    assert_eq!(yield_router::spent_in_window(&pos), 5_000);

    let fresh = mint_mock(&mut scenario);
    yield_router::end_rotation_v2(
        &mut pos,
        fresh,
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    assert_eq!(yield_router::holds_v2(&pos, SUILEND), true);
    assert_eq!(yield_router::rotations_total_v2(&pos), 1);

    transfer::public_transfer(old, USER);
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// The value binding: an attestation under the rotated notional's floor is
/// rejected, so a keeper cannot withdraw 5_000 and re-deposit 4_000.
#[test, expected_failure(abort_code = yield_router::EValueBelowFloor)]
fun rotation_v2_rejects_undervalued_destination() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 4_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// An attestation for a venue other than the ticket's destination cannot be
/// recycled to close the rotation.
#[test, expected_failure(abort_code = yield_router::EWrongVenueAttestation)]
fun rotation_v2_rejects_wrong_venue_attestation() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(NAVI, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EWrongWorker)]
fun rotation_v2_by_non_worker_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, RANDO); // not a registered worker
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, RANDO);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// Revocation now exists, and it bites: the same worker that could rotate a
/// moment ago is rejected once removed.
#[test, expected_failure(abort_code = yield_router::EWrongWorker)]
fun removed_worker_cannot_rotate() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::remove_worker_v2(&mut reg, WORKER, ts::ctx(&mut scenario));
    assert_eq!(yield_router::is_worker_v2(&reg, WORKER), false);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// Guard precedence: the global stop is consulted before the worker set, so a
/// stopped registry reports "rotation halted" rather than leaking whether the
/// caller happened to be a keeper.
#[test, expected_failure(abort_code = yield_router::ERotationPaused)]
fun global_stop_precedes_the_worker_check() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::set_rotation_paused(&mut reg, true, ts::ctx(&mut scenario));
    assert_eq!(yield_router::rotation_paused(&reg), true);

    ts::next_tx(&mut scenario, RANDO); // ALSO not a worker
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, RANDO);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EAmountExceedsCap)]
fun rotation_v2_over_cap_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 20_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 20_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::ESameVenue)]
fun rotation_v2_same_venue_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, NAVI, 1_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(NAVI, 1_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EVenuePaused)]
fun rotation_v2_into_paused_venue_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, ADMIN);
    yield_router::set_venue_paused_v2(&mut reg, SUILEND, true, ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// AUDIT FIX: v1 discovered an occupied destination only inside `dof::add`,
/// with a raw framework error, AFTER the external withdraw and deposit legs
/// had already run. It is now the last cheap check before any mutation.
#[test, expected_failure(abort_code = yield_router::EVenueOccupied)]
fun rotation_v2_into_occupied_venue_aborts_before_mutating() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 10_000, 50_000);

    // Fund the DESTINATION too, so the rotation has nowhere to land.
    ts::next_tx(&mut scenario, USER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let m = mint_mock(&mut scenario);
    yield_router::deposit_receipt_v2(&mut pos, m, SUILEND, 1_000, ts::ctx(&mut scenario));
    ts::return_shared(pos);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos2 = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos2, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos2,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    ts::return_shared(pos2);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// The window cap is a leaky bucket, so a second full-cap rotation cannot
/// follow the first "seconds apart" the way the v1 wholesale reset allowed.
#[test, expected_failure(abort_code = yield_router::EDailyCapExceeded)]
fun second_full_cap_rotation_in_the_same_window_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 5_000, 5_000); // window cap == one rotation

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );

    // Same millisecond, rotate straight back: the accumulator has not drained.
    let (old2, ticket2) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, SUILEND, NAVI, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old2, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(NAVI, 5_000),
        ticket2,
        &clk,
    );
    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test]
fun spend_accumulator_drains_over_the_window() {
    let mut scenario = ts::begin(ADMIN);
    let reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, USER);
    let mut clk = a_clock(&mut scenario);
    arm_v2(&mut scenario, &reg, &clk, 5_000, 5_000);

    ts::next_tx(&mut scenario, WORKER);
    let mut pos = ts::take_shared<YieldPositionV2>(&scenario);
    let (old, ticket) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, NAVI, SUILEND, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(SUILEND, 5_000),
        ticket,
        &clk,
    );
    assert_eq!(yield_router::spent_in_window(&pos), 5_000);

    // A full window later the bucket is empty and the same size rotates again.
    clk.set_for_testing(WINDOW_MS + 1);
    let (old2, ticket2) = yield_router::begin_rotation_v2<Mock>(
        &mut pos, &reg, SUILEND, NAVI, 5_000, &clk, ts::ctx(&mut scenario),
    );
    transfer::public_transfer(old2, WORKER);
    yield_router::end_rotation_v2(
        &mut pos,
        mint_mock(&mut scenario),
        yield_router::new_venue_deposit_for_testing(NAVI, 5_000),
        ticket2,
        &clk,
    );
    assert_eq!(yield_router::rotations_total_v2(&pos), 2);
    assert_eq!(yield_router::spent_in_window(&pos), 5_000);

    ts::return_shared(pos);
    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

// ── Registry admin ─────────────────────────────────────────────────

#[test, expected_failure(abort_code = yield_router::ENotOwner)]
fun add_worker_by_non_admin_aborts() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, RANDO);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    yield_router::add_worker(&mut reg, RANDO, ts::ctx(&mut scenario));
    ts::return_shared(reg);
    ts::end(scenario);
}

/// AUDIT FIX: revocation on the LEGACY registry matters even after v2 exists,
/// because anyone calling the retired v1 package id with this registry reads
/// this live worker set.
#[test]
fun legacy_worker_can_be_revoked() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    assert_eq!(yield_router::is_worker(&reg, WORKER), true);
    yield_router::remove_worker(&mut reg, WORKER, ts::ctx(&mut scenario));
    assert_eq!(yield_router::is_worker(&reg, WORKER), false);
    assert_eq!(yield_router::worker_count(&reg), 0);
    ts::return_shared(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EWorkerNotFound)]
fun removing_an_unknown_worker_aborts() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    yield_router::remove_worker(&mut reg, RANDO, ts::ctx(&mut scenario));
    ts::return_shared(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EWorkerExists)]
fun add_worker_v2_rejects_duplicate() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, ADMIN);
    yield_router::add_worker_v2(&mut reg, WORKER, ts::ctx(&mut scenario));
    destroy(reg);
    ts::end(scenario);
}

/// The worker set is bounded: it is scanned linearly on every rotation and an
/// append-only vector is a slow leak of both gas and revocation clarity.
#[test, expected_failure(abort_code = yield_router::EWorkerLimit)]
fun worker_set_is_bounded() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    ts::next_tx(&mut scenario, ADMIN);
    // The fixture already holds one worker, so the 16th addition is the one
    // that hits `MAX_WORKERS`.
    let mut i = 0u64;
    while (i < 16) {
        yield_router::add_worker_v2(
            &mut reg,
            sui::address::from_u256((i as u256) + 100),
            ts::ctx(&mut scenario),
        );
        i = i + 1;
    };
    destroy(reg);
    ts::end(scenario);
}

#[test]
fun admin_transfer_v2_needs_the_delay_and_the_successor() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    let mut clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::begin_admin_transfer_v2(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));

    clk.set_for_testing(DELAY_MS);
    ts::next_tx(&mut scenario, RANDO);
    yield_router::accept_admin_transfer_v2(&mut reg, &clk, ts::ctx(&mut scenario));
    assert_eq!(yield_router::registry_admin_v2(&reg), RANDO);

    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EDelayNotElapsed)]
fun admin_transfer_v2_before_the_delay_aborts() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    let mut clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::begin_admin_transfer_v2(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));

    clk.set_for_testing(DELAY_MS - 1);
    ts::next_tx(&mut scenario, RANDO);
    yield_router::accept_admin_transfer_v2(&mut reg, &clk, ts::ctx(&mut scenario));

    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EWrongPendingAcceptor)]
fun only_the_named_successor_can_accept_v2() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    let mut clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::begin_admin_transfer_v2(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));

    clk.set_for_testing(DELAY_MS);
    ts::next_tx(&mut scenario, WORKER); // not the named successor
    yield_router::accept_admin_transfer_v2(&mut reg, &clk, ts::ctx(&mut scenario));

    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

#[test]
fun cancelled_admin_transfer_v2_leaves_the_admin_alone() {
    let mut scenario = ts::begin(ADMIN);
    let mut reg = a_registry_v2(&mut scenario, WORKER);
    let clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    yield_router::begin_admin_transfer_v2(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));
    yield_router::cancel_admin_transfer_v2(&mut reg, ts::ctx(&mut scenario));
    // Cancelling frees the slot, so a fresh handoff can start.
    yield_router::begin_admin_transfer_v2(&mut reg, WORKER, &clk, ts::ctx(&mut scenario));
    assert_eq!(yield_router::registry_admin_v2(&reg), ADMIN);

    clock::destroy_for_testing(clk);
    destroy(reg);
    ts::end(scenario);
}

/// The LEGACY registry gets the same two-step rotation, stored in a dynamic
/// field because its published layout cannot gain one. Without it, a lost
/// legacy key would freeze the circuit breaker AND make the canonical v2
/// registry unissuable forever.
#[test]
fun legacy_admin_rotates_through_the_delayed_two_step() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    let mut clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    yield_router::begin_admin_transfer(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));

    clk.set_for_testing(DELAY_MS);
    ts::next_tx(&mut scenario, RANDO);
    yield_router::accept_admin_transfer(&mut reg, &clk, ts::ctx(&mut scenario));
    assert_eq!(yield_router::registry_admin(&reg), RANDO);

    clock::destroy_for_testing(clk);
    ts::return_shared(reg);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = yield_router::EPendingTransferExists)]
fun legacy_admin_transfer_is_single_flight() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    let clk = a_clock(&mut scenario);

    ts::next_tx(&mut scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    yield_router::begin_admin_transfer(&mut reg, RANDO, &clk, ts::ctx(&mut scenario));
    yield_router::begin_admin_transfer(&mut reg, WORKER, &clk, ts::ctx(&mut scenario));

    clock::destroy_for_testing(clk);
    ts::return_shared(reg);
    ts::end(scenario);
}

/// `new_registry_v2` is pinned to the one legacy registry the deployer shared
/// at publication, so nobody can mint a rival "canonical" v2 registry from a
/// registry they created themselves.
#[test, expected_failure(abort_code = yield_router::ENotCanonicalRegistry)]
fun registry_v2_can_only_come_from_the_canonical_legacy_registry() {
    let mut scenario = ts::begin(ADMIN);
    setup_v1(&mut scenario);
    ts::next_tx(&mut scenario, ADMIN);
    let mut reg = ts::take_shared<RebalanceRegistry>(&scenario);
    yield_router::new_registry_v2(&mut reg, ts::ctx(&mut scenario));
    ts::return_shared(reg);
    ts::end(scenario);
}

// ── Pure helpers ───────────────────────────────────────────────────

#[test]
fun venue_bit_covers_the_whole_bitset() {
    assert_eq!(yield_router::venue_bit_for_testing(1), 1);
    assert_eq!(yield_router::venue_bit_for_testing(4), 8);
    assert_eq!(yield_router::venue_bit_for_testing(8), 128);
}

/// AUDIT FIX: `venue_bit(0)` used to underflow and `venue_bit(9)` used to
/// shift-overflow, both with raw arithmetic aborts. Every call site happened
/// to be guarded first — the kind of coincidence an upgrade breaks.
#[test, expected_failure(abort_code = yield_router::EVenueNotAllowed)]
fun venue_bit_rejects_zero() {
    yield_router::venue_bit_for_testing(0);
}

#[test, expected_failure(abort_code = yield_router::EVenueNotAllowed)]
fun venue_bit_rejects_above_the_bitset() {
    yield_router::venue_bit_for_testing(9);
}

#[test]
fun spend_decay_is_linear_and_total() {
    // Half a window elapsed → half drained.
    let (spent, start) = yield_router::decayed_spend_for_testing(5_000, 0, WINDOW_MS / 2);
    assert_eq!(spent, 2_500);
    assert_eq!(start, WINDOW_MS / 2);

    // A full window → empty.
    let (spent2, start2) = yield_router::decayed_spend_for_testing(5_000, 0, WINDOW_MS);
    assert_eq!(spent2, 0);
    assert_eq!(start2, WINDOW_MS);

    // A clock that went backwards changes nothing rather than underflowing.
    let (spent3, start3) = yield_router::decayed_spend_for_testing(5_000, 1_000, 999);
    assert_eq!(spent3, 5_000);
    assert_eq!(start3, 1_000);
}

#[test]
fun rotation_floor_allows_exactly_the_compiled_slippage() {
    assert_eq!(yield_router::rotation_value_floor_for_testing(10_000), 9_950); // 0.50%
    assert_eq!(yield_router::rotation_value_floor_for_testing(0), 0);
}
