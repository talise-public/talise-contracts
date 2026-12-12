/// Admin retirement of shared auto-swap caps (review 2026-11-10, H1 + L1).
///
/// A v2 cap records no registry, so a registry anyone mints (the still-callable
/// v7 `bootstrap_v7`) passes `validate_for_swap_v2`. `admin_retire_cap_v2`
/// sets `paused` and an expiry in the past, which every version's validator
/// reads, so the rogue-registry path stops at every package id.
#[test_only]
module talise::admin_retire_tests;

use std::unit_test::assert_eq;
use sui::{test_scenario as ts, clock::{Self, Clock}, sui::SUI};
use talise::{
    auto_swap::{Self, AdminCap, AutoSwapRegistryV2, AutoSwapCapV2},
    vault::{Self, TaliseVault},
};

const PUBLISHER: address = @0xA;
const USER: address = @0xB;
const ATTACKER: address = @0xC;

fun new_clock_at(scenario: &mut ts::Scenario, ts_ms: u64): Clock {
    let mut c = clock::create_for_testing(ts::ctx(scenario));
    clock::set_for_testing(&mut c, ts_ms);
    c
}

/// PUBLISHER holds the AdminCap; USER shares a no-expiry v2 cap on their
/// vault; ATTACKER mints their own registry (as v7 `bootstrap_v7` allows),
/// which makes them its only worker.
fun setup(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, PUBLISHER);
    auto_swap::test_init(ts::ctx(scenario));
    ts::next_tx(scenario, USER);
    vault::create(ts::ctx(scenario));
    ts::next_tx(scenario, USER);
    let v = ts::take_shared<TaliseVault>(scenario);
    let c = new_clock_at(scenario, 0);
    vault::enable_auto_swap_v2<SUI>(&v, 1_000, 5_000, 0, &c, ts::ctx(scenario));
    clock::destroy_for_testing(c);
    ts::return_shared(v);
    ts::next_tx(scenario, ATTACKER);
    auto_swap::test_bootstrap_v7(ts::ctx(scenario));
}

fun retire(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, PUBLISHER);
    let admin = ts::take_from_sender<AdminCap>(scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(scenario);
    auto_swap::admin_retire_cap_v2(&admin, &mut cap);
    assert_eq!(auto_swap::cap_v2_paused(&cap), true);
    assert_eq!(auto_swap::cap_v2_expires_at_ms(&cap), 1);
    ts::return_shared(cap);
    ts::return_to_sender(scenario, admin);
}

fun attacker_validates(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, ATTACKER);
    let mut rogue = ts::take_shared<AutoSwapRegistryV2>(scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(scenario);
    let c = new_clock_at(scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(&mut rogue, &mut cap, 500, &c, ts::ctx(scenario));
    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(rogue);
}

#[test]
/// The hole being closed: before retirement the attacker's own registry
/// authorises a swap from the user's vault.
fun a_rogue_registry_validates_a_live_v2_cap() {
    let mut scenario = ts::begin(PUBLISHER);
    setup(&mut scenario);
    attacker_validates(&mut scenario);
    ts::end(scenario);
}

#[test]
#[expected_failure(abort_code = 100, location = talise::auto_swap)] // ECapPaused
fun a_retired_v2_cap_refuses_the_rogue_registry() {
    let mut scenario = ts::begin(PUBLISHER);
    setup(&mut scenario);
    retire(&mut scenario);
    attacker_validates(&mut scenario);
    ts::end(scenario);
}

#[test]
#[expected_failure(abort_code = 106, location = talise::auto_swap)] // ENotOwner
fun the_admin_cannot_re_arm_a_retired_cap() {
    let mut scenario = ts::begin(PUBLISHER);
    setup(&mut scenario);
    retire(&mut scenario);
    // resume_v2 stays owner-only: the AdminCap holder can retire, never re-arm.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::resume_v2(&mut cap, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}
