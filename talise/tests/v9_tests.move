/// v9 security suite — the owner-set rate floor.
///
/// The bug this exists for: `SwapTicket` and `SwapTicketV2` bind an
/// object, not a value. Every sink through v3 asks only "is the output
/// non-zero?", so a worker could extract 4_000 Source and close the hot
/// potato with 1 unit of Dest. `from_amount` rode on the ticket the whole
/// time and no sink ever compared anything to it.
///
/// Scenarios:
///   * A large extract closed with one unit — the regression test, paired
///     with the same sequence succeeding through the shipped v3 sink.
///   * A swap exactly at the floor, and one unit below it.
///   * The floor is rejected at mint when either half is zero.
///   * `update_rate_floor_v4` is owner-only, and a raised floor is
///     actually what the sink then enforces.
///   * `auto_swap_deposit_to_owner_v4` measures the swap output, not the
///     stale bag balance it flushes alongside it.
///   * The v2-extract-into-v1-sink gap, recorded as it currently behaves.
///
/// Not testable here, and that is the point: a worker cannot widen the
/// floor mid-PTB. `update_rate_floor_v4` requires `ctx.sender()` to be
/// the vault owner, and `validate_for_swap_v4` requires it to be a
/// registry worker, so no single sender can do both. The ticket also
/// carries the floor by value, so even a same-transaction change lands
/// too late for a swap already open.
#[test_only]
module talise::v9_tests;

use std::unit_test::assert_eq;
use sui::{test_scenario as ts, clock::{Self, Clock}, sui::SUI};

use talise::{
    auto_swap::{
        Self,
        AdminCap,
        AutoSwapRegistryV2,
        AutoSwapCapV2,
        AutoSwapCapV3,
        AutoSwapCapV4,
    },
    vault::{Self, TaliseVault},
};

const PUBLISHER: address = @0xA;
const USER: address = @0xB;
const RANDO: address = @0xC;

// ───────────────────────────────────────────────────────────────────
// The regression test

/// The actual reported bug, stated as a test. Under v1-v3 this sequence
/// succeeds and the worker keeps 3_999 units; the v4 sink refuses it.
#[test, expected_failure(abort_code = vault::ESlippageExceeded)]
fun worker_cannot_close_a_large_extract_with_one_unit() {
    let mut scenario = ts::begin(PUBLISHER);
    // Floor 1/1: at least one unit of Dest for every unit of Source.
    let rid = start_v4_swap_fixture(&mut scenario, 1, 1);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v4<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    // The worker walks off with the source balance and returns dust.
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v4<SUI>(
        &mut v, &r, sui::balance::create_for_testing<SUI>(1), ticket, &c,
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

/// DOCUMENTS EXISTING BEHAVIOUR — the bug, live on mainnet, running
/// through the shipped v3 sink. This is the same sequence as the test
/// above, and here it SUCCEEDS: the vault books an auto-swap, the worker
/// keeps 3_999 units, and the vault ends 3_999 units poorer. It is the
/// "fails before the fix" half of the regression pair — the v4 family is
/// additive, so the un-fixed path can only be shown as it still is.
#[test]
fun v3_sink_accepts_one_unit_for_a_large_extract_documenting_the_bug() {
    let mut scenario = ts::begin(PUBLISHER);
    let rid = start_v3_swap_fixture(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV3<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v3<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v3<SUI>(
        &mut v, &r, sui::balance::create_for_testing<SUI>(1), ticket, &c,
    );

    // Booked as a completed auto-swap, with 3_999 units gone.
    assert_eq!(vault::auto_swaps_total(&v), 1);
    assert_eq!(vault::balance_of<SUI>(&v), 6_001);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// The floor boundary

/// Floor 1/2 — one unit of Dest per two of Source. 4_000 in, 2_000 back
/// is the worst rate the owner declared, so it must be accepted.
#[test]
fun swap_exactly_at_the_floor_succeeds() {
    let mut scenario = ts::begin(PUBLISHER);
    let rid = start_v4_swap_fixture(&mut scenario, 1, 2);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v4<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v4<SUI>(
        &mut v, &r, sui::balance::create_for_testing<SUI>(2_000), ticket, &c,
    );

    assert_eq!(vault::auto_swaps_total(&v), 1);
    // 10_000 funded, 4_000 extracted, 2_000 returned.
    assert_eq!(vault::balance_of<SUI>(&v), 8_000);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

/// One unit below the same floor. The guard is `>=`, so 1_999 fails.
#[test, expected_failure(abort_code = vault::ESlippageExceeded)]
fun swap_one_unit_below_the_floor_aborts() {
    let mut scenario = ts::begin(PUBLISHER);
    let rid = start_v4_swap_fixture(&mut scenario, 1, 2);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v4<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v4<SUI>(
        &mut v, &r, sui::balance::create_for_testing<SUI>(1_999), ticket, &c,
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

/// The floor is still enforced on the deliver-to-owner sink, and it is
/// measured on the swap output rather than the balance flushed with it.
/// Without that distinction a stale bag balance would pay for the theft:
/// here the vault holds 6_000 leftover SUI, far more than the floor asks.
#[test, expected_failure(abort_code = vault::ESlippageExceeded)]
fun deposit_to_owner_v4_measures_the_output_not_the_flushed_bag() {
    let mut scenario = ts::begin(PUBLISHER);
    let rid = start_v4_swap_fixture(&mut scenario, 1, 1);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v4<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_to_owner_v4<SUI>(
        &mut v,
        &r,
        sui::balance::create_for_testing<SUI>(1),
        ticket,
        &c,
        ts::ctx(&mut scenario),
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Floor construction

#[test, expected_failure(abort_code = auto_swap::EInvalidRateFloor)]
fun enable_rejects_a_zero_rate_denominator() {
    let mut scenario = ts::begin(PUBLISHER);
    enable_v4_cap_with_floor(&mut scenario, 1, 0);
    ts::end(scenario);
}

/// A zero numerator is a floor of zero, which accepts any non-zero output
/// — exactly the v3 behaviour this generation removes. An unset client
/// field must not silently restore it.
#[test, expected_failure(abort_code = auto_swap::EInvalidRateFloor)]
fun enable_rejects_a_zero_rate_numerator() {
    let mut scenario = ts::begin(PUBLISHER);
    enable_v4_cap_with_floor(&mut scenario, 0, 1);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Floor updates

/// The cap is a shared object, so the worker can reference it. The owner
/// check is the only thing stopping the adversary lowering their own bar.
#[test, expected_failure(abort_code = auto_swap::ENotOwner)]
fun update_rate_floor_v4_rejects_a_non_owner() {
    let mut scenario = ts::begin(PUBLISHER);
    start_v4_swap_fixture(&mut scenario, 1, 1);

    ts::next_tx(&mut scenario, RANDO);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    auto_swap::update_rate_floor_v4<SUI>(&mut cap, 1, 1_000, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENoOpUpdate)]
fun update_rate_floor_v4_rejects_identical_values() {
    let mut scenario = ts::begin(PUBLISHER);
    start_v4_swap_fixture(&mut scenario, 1, 2);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    auto_swap::update_rate_floor_v4<SUI>(&mut cap, 1, 2, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}

/// A floor the owner raises is the floor the sink then enforces: 2_000
/// back on 4_000 out cleared the original 1/2, and is refused once the
/// owner moves to 1/1.
#[test, expected_failure(abort_code = vault::ESlippageExceeded)]
fun update_rate_floor_v4_tightens_what_the_sink_accepts() {
    let mut scenario = ts::begin(PUBLISHER);
    let rid = start_v4_swap_fixture(&mut scenario, 1, 2);

    ts::next_tx(&mut scenario, USER);
    let mut cap0 = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    auto_swap::update_rate_floor_v4<SUI>(&mut cap0, 1, 1, ts::ctx(&mut scenario));
    assert_eq!(auto_swap::cap_v4_min_rate_num(&cap0), 1);
    assert_eq!(auto_swap::cap_v4_min_rate_den(&cap0), 1);
    ts::return_shared(cap0);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV4<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v4<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v4<SUI>(
        &mut v, &r, sui::balance::create_for_testing<SUI>(2_000), ticket, &c,
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Known gap, recorded rather than asserted correct

/// DOCUMENTS EXISTING BEHAVIOUR — this is not a statement that the
/// behaviour is right.
///
/// `auto_swap_extract_v2` returns the v1 `SwapTicket` type, so the v1
/// `auto_swap_deposit` sink can close a v2-authorized extraction. That
/// sink never heard of the registry, so the destination allowlist is
/// skipped entirely: SUI is deliberately NOT allowlisted here, which
/// makes `auto_swap_deposit_v2` abort with `EDestNotAllowed`, and the
/// call below still succeeds. Nothing in this package closes that path —
/// the v1 bytecode is published and callable forever.
///
/// It is also the reason v3 and v4 each introduce a DISTINCT ticket type
/// rather than reusing the previous one: a type the old sinks cannot name
/// is the only durable way to stop an old sink closing a new swap.
#[test]
fun v2_extract_closes_through_the_v1_sink_documenting_h2() {
    let mut scenario = ts::begin(PUBLISHER);

    ts::next_tx(&mut scenario, PUBLISHER);
    auto_swap::test_bootstrap_v7(ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, USER);
    vault::create(ts::ctx(&mut scenario));

    ts::next_tx(&mut scenario, USER);
    let mut v0 = ts::take_shared<TaliseVault>(&scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(&mut scenario));
    vault::deposit<SUI>(&mut v0, funded, ts::ctx(&mut scenario));
    let c0 = new_clock_at(&mut scenario, 0);
    vault::enable_auto_swap_v2<SUI>(
        &v0, 5_000, 10_000, 0, &c0, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c0);
    ts::return_shared(v0);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v2<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    // The v1 sink takes the same ticket type and no registry at all.
    vault::auto_swap_deposit<SUI>(&mut v, extracted, ticket, &c);
    assert_eq!(vault::auto_swaps_total(&v), 1);
    assert_eq!(vault::balance_of<SUI>(&v), 10_000);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Fixtures

fun new_clock_at(scenario: &mut ts::Scenario, ts_ms: u64): Clock {
    let mut c = clock::create_for_testing(ts::ctx(scenario));
    clock::set_for_testing(&mut c, ts_ms);
    c
}

/// Publish v1 (which mints the one `AdminCap`), bootstrap a v8 registry
/// from it, and return its id.
fun bootstrap_v8_registry(scenario: &mut ts::Scenario): ID {
    ts::next_tx(scenario, PUBLISHER);
    auto_swap::test_init(ts::ctx(scenario));

    ts::next_tx(scenario, PUBLISHER);
    let admin_cap = ts::take_from_sender<AdminCap>(scenario);
    let rid = auto_swap::bootstrap_v8(&admin_cap, ts::ctx(scenario));
    ts::return_to_sender(scenario, admin_cap);
    rid
}

/// USER creates a vault and enables a v4 cap on it with the given floor.
/// Used on its own by the tests that only need to reach the constructor.
fun enable_v4_cap_with_floor(
    scenario: &mut ts::Scenario,
    min_rate_num: u64,
    min_rate_den: u64,
): ID {
    let rid = bootstrap_v8_registry(scenario);

    ts::next_tx(scenario, USER);
    vault::create(ts::ctx(scenario));

    ts::next_tx(scenario, USER);
    let v = ts::take_shared<TaliseVault>(scenario);
    let r = ts::take_shared_by_id<AutoSwapRegistryV2>(scenario, rid);
    let c = new_clock_at(scenario, 0);
    vault::enable_auto_swap_v4<SUI>(
        &v,
        &r,
        5_000, // max_per_swap
        10_000, // max_per_day
        0, // no expiry
        min_rate_num,
        min_rate_den,
        &c,
        ts::ctx(scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(r);
    ts::return_shared(v);
    rid
}

/// The full swap fixture: v8 registry with SUI allowlisted as a
/// destination, a USER vault holding 10_000 SUI, and a v4 cap carrying
/// the given floor. PUBLISHER is the registry's initial worker.
fun start_v4_swap_fixture(
    scenario: &mut ts::Scenario,
    min_rate_num: u64,
    min_rate_den: u64,
): ID {
    let rid = enable_v4_cap_with_floor(scenario, min_rate_num, min_rate_den);

    ts::next_tx(scenario, PUBLISHER);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(scenario, rid);
    auto_swap::add_allowed_dest<SUI>(&mut r, ts::ctx(scenario));
    ts::return_shared(r);

    ts::next_tx(scenario, USER);
    let mut v = ts::take_shared<TaliseVault>(scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(scenario));
    vault::deposit<SUI>(&mut v, funded, ts::ctx(scenario));
    ts::return_shared(v);

    rid
}

/// The same fixture one generation back: a v3 cap, which has no floor to
/// carry. Used only by the test that records the un-fixed behaviour.
fun start_v3_swap_fixture(scenario: &mut ts::Scenario): ID {
    let rid = bootstrap_v8_registry(scenario);

    ts::next_tx(scenario, PUBLISHER);
    let mut r0 = ts::take_shared_by_id<AutoSwapRegistryV2>(scenario, rid);
    auto_swap::add_allowed_dest<SUI>(&mut r0, ts::ctx(scenario));
    ts::return_shared(r0);

    ts::next_tx(scenario, USER);
    vault::create(ts::ctx(scenario));

    ts::next_tx(scenario, USER);
    let mut v = ts::take_shared<TaliseVault>(scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(scenario));
    vault::deposit<SUI>(&mut v, funded, ts::ctx(scenario));
    let r = ts::take_shared_by_id<AutoSwapRegistryV2>(scenario, rid);
    let c = new_clock_at(scenario, 0);
    vault::enable_auto_swap_v3<SUI>(
        &v, &r, 5_000, 10_000, 0, &c, ts::ctx(scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(r);
    ts::return_shared(v);

    rid
}
