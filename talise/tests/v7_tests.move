/// v7 security suite — covers AutoSwapRegistryV2 + AutoSwapCapV2 paths
/// added in the post-publish upgrade. Lives alongside the v1 tests so a
/// single `sui move test` exercises the full surface.
///
/// Scenarios:
///   * Bootstrap → admin set, publisher is initial worker.
///   * Role grant/revoke — admin-only, non-admin aborts.
///   * Admin rotation — 2-step with 48h delay; cancel; wrong-acceptor
///     and before-delay aborts.
///   * Pause/unpause — admin and oncall paths.
///   * Treasury cannot pause.
///   * Allowlist add/remove.
///   * validate_for_swap_v2 — happy path, paused-registry, non-worker,
///     paused-cap, expired-cap, amount-over-cap, daily-budget-exceeded,
///     day-rollover-resets-used_today.
///   * upgrade_cap_to_v2 — happy path, non-owner aborts.
///
/// v8 additions:
///   * bootstrap_v8 — AdminCap-gated; seats the cap holder as admin.
///   * validate_for_swap_v3 — rejects a foreign registry (the v7 hole), and
///     passes on the registry the cap was minted against.
///   * v3 extract/deposit round trip; zero-output rejection on the v1, v2 and
///     v3 sinks.
///   * v2 cap owner controls — pause/resume/update_bounds, no-op rejection,
///     non-owner rejection, and retiring a shared cap by expiry.
#[test_only]
module talise::v7_tests;

use std::unit_test::assert_eq;
use sui::{test_scenario as ts, clock::{Self, Clock}, sui::SUI};

use talise::{
    auto_swap::{
        Self,
        AdminCap,
        AutoSwapRegistryV2,
        AutoSwapCapV2,
        AutoSwapCapV3,
        AutoSwapCap,
    },
    vault::{Self, TaliseVault},
};

// Placeholder destination coin type for allowlist tests. Phantom-only,
// no Coin instances are minted of this type.
public struct USDSUI has drop {}

const PUBLISHER: address = @0xA;
const USER: address = @0xB;
const TREASURY: address = @0xD;
const ONCALL: address = @0xE;
const WORKER2: address = @0xF;
const RANDO: address = @0xC;

const DAY_MS: u64 = 86_400_000;
const DEFAULT_DELAY: u64 = 48 * 3600 * 1000;

fun setup_v7(scenario: &mut ts::Scenario) {
    // Bootstrap v7 registry from PUBLISHER.
    ts::next_tx(scenario, PUBLISHER);
    auto_swap::test_bootstrap_v7(ts::ctx(scenario));
}

fun setup_user_vault(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, USER);
    vault::create(ts::ctx(scenario));
}

fun new_clock_at(scenario: &mut ts::Scenario, ts_ms: u64): Clock {
    let mut c = clock::create_for_testing(ts::ctx(scenario));
    clock::set_for_testing(&mut c, ts_ms);
    c
}

// ───────────────────────────────────────────────────────────────────
// Bootstrap

#[test]
fun bootstrap_sets_admin_and_initial_worker() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    assert_eq!(auto_swap::v2_admin(&r), PUBLISHER);
    assert!(!auto_swap::v2_paused(&r));
    assert_eq!(auto_swap::v2_admin_transfer_delay_ms(&r), DEFAULT_DELAY);
    let workers = auto_swap::v2_workers(&r);
    let publisher = PUBLISHER;
    assert!(std::vector::contains(workers, &publisher));
    ts::return_shared(r);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Role grants

#[test]
fun grant_and_revoke_worker_oncall_treasury() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::grant_worker(&mut r, WORKER2, ts::ctx(&mut scenario));
    auto_swap::grant_oncall(&mut r, ONCALL, ts::ctx(&mut scenario));
    auto_swap::grant_treasury(&mut r, TREASURY, ts::ctx(&mut scenario));
    let worker2 = WORKER2;
    let oncall = ONCALL;
    let treasury = TREASURY;
    assert!(std::vector::contains(auto_swap::v2_workers(&r), &worker2));
    assert!(std::vector::contains(auto_swap::v2_oncalls(&r), &oncall));
    assert!(std::vector::contains(auto_swap::v2_treasuries(&r), &treasury));

    auto_swap::revoke_worker(&mut r, WORKER2, ts::ctx(&mut scenario));
    auto_swap::revoke_oncall(&mut r, ONCALL, ts::ctx(&mut scenario));
    auto_swap::revoke_treasury(&mut r, TREASURY, ts::ctx(&mut scenario));
    assert!(!std::vector::contains(auto_swap::v2_workers(&r), &worker2));
    assert!(!std::vector::contains(auto_swap::v2_oncalls(&r), &oncall));
    assert!(!std::vector::contains(auto_swap::v2_treasuries(&r), &treasury));

    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENotAdmin)]
fun rando_cannot_grant_worker() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, RANDO);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::grant_worker(&mut r, WORKER2, ts::ctx(&mut scenario));
    ts::return_shared(r);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Admin rotation

#[test]
fun admin_transfer_two_step_happy_path() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    // PUBLISHER begins transfer to USER at t=0.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let c0 = new_clock_at(&mut scenario, 0);
    auto_swap::begin_admin_transfer(&mut r, USER, &c0, ts::ctx(&mut scenario));
    assert!(auto_swap::v2_has_pending_admin_transfer(&r));
    clock::destroy_for_testing(c0);

    // USER tries to accept before delay elapses — should fail in
    // separate scenario; here we accept after delay.
    ts::next_tx(&mut scenario, USER);
    let c1 = new_clock_at(&mut scenario, DEFAULT_DELAY);
    auto_swap::accept_admin_transfer(&mut r, &c1, ts::ctx(&mut scenario));
    assert_eq!(auto_swap::v2_admin(&r), USER);
    assert!(!auto_swap::v2_has_pending_admin_transfer(&r));
    clock::destroy_for_testing(c1);

    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::EDelayNotElapsed)]
fun admin_transfer_accept_before_delay_aborts() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let c0 = new_clock_at(&mut scenario, 0);
    auto_swap::begin_admin_transfer(&mut r, USER, &c0, ts::ctx(&mut scenario));
    clock::destroy_for_testing(c0);

    // Only 1 second has passed.
    ts::next_tx(&mut scenario, USER);
    let c1 = new_clock_at(&mut scenario, 1000);
    auto_swap::accept_admin_transfer(&mut r, &c1, ts::ctx(&mut scenario));
    clock::destroy_for_testing(c1);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::EWrongPendingAcceptor)]
fun admin_transfer_wrong_acceptor_aborts() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let c0 = new_clock_at(&mut scenario, 0);
    auto_swap::begin_admin_transfer(&mut r, USER, &c0, ts::ctx(&mut scenario));
    clock::destroy_for_testing(c0);

    // RANDO tries to claim the role.
    ts::next_tx(&mut scenario, RANDO);
    let c1 = new_clock_at(&mut scenario, DEFAULT_DELAY);
    auto_swap::accept_admin_transfer(&mut r, &c1, ts::ctx(&mut scenario));
    clock::destroy_for_testing(c1);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test]
fun admin_transfer_cancel() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let c0 = new_clock_at(&mut scenario, 0);
    auto_swap::begin_admin_transfer(&mut r, USER, &c0, ts::ctx(&mut scenario));
    auto_swap::cancel_admin_transfer(&mut r, ts::ctx(&mut scenario));
    assert!(!auto_swap::v2_has_pending_admin_transfer(&r));
    assert_eq!(auto_swap::v2_admin(&r), PUBLISHER);
    clock::destroy_for_testing(c0);
    ts::return_shared(r);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Pause / unpause

#[test]
fun admin_can_pause_and_unpause() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::pause_registry(&mut r, ts::ctx(&mut scenario));
    assert!(auto_swap::v2_paused(&r));
    auto_swap::unpause_registry(&mut r, ts::ctx(&mut scenario));
    assert!(!auto_swap::v2_paused(&r));
    ts::return_shared(r);
    ts::end(scenario);
}

#[test]
fun oncall_can_pause() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::grant_oncall(&mut r, ONCALL, ts::ctx(&mut scenario));
    ts::return_shared(r);

    ts::next_tx(&mut scenario, ONCALL);
    let mut r2 = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::pause_registry(&mut r2, ts::ctx(&mut scenario));
    assert!(auto_swap::v2_paused(&r2));
    ts::return_shared(r2);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENotAdminOrOncall)]
fun treasury_cannot_pause() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::grant_treasury(&mut r, TREASURY, ts::ctx(&mut scenario));
    ts::return_shared(r);

    ts::next_tx(&mut scenario, TREASURY);
    let mut r2 = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::pause_registry(&mut r2, ts::ctx(&mut scenario));
    ts::return_shared(r2);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Allowlist

#[test]
fun add_and_remove_allowed_dest() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::add_allowed_dest<USDSUI>(&mut r, ts::ctx(&mut scenario));
    // Should succeed now.
    auto_swap::test_assert_dest_allowed<USDSUI>(&r);
    auto_swap::remove_allowed_dest<USDSUI>(&mut r, ts::ctx(&mut scenario));
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::EDestNotAllowed)]
fun assert_dest_allowed_rejects_unlisted() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    // USDSUI was never added.
    auto_swap::test_assert_dest_allowed<USDSUI>(&r);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test]
fun treasury_can_manage_dest_allowlist() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::grant_treasury(&mut r, TREASURY, ts::ctx(&mut scenario));
    ts::return_shared(r);

    ts::next_tx(&mut scenario, TREASURY);
    let mut r2 = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::add_allowed_dest<USDSUI>(&mut r2, ts::ctx(&mut scenario));
    auto_swap::test_assert_dest_allowed<USDSUI>(&r2);
    ts::return_shared(r2);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// validate_for_swap_v2

/// Helper: bootstrap v7, user creates vault, user enables v2 auto-swap.
/// Returns nothing; caller uses next_tx + take_shared.
fun setup_user_with_v2_cap(
    scenario: &mut ts::Scenario,
    max_per_swap: u64,
    max_per_day: u64,
    expires_at_ms: u64,
) {
    setup_v7(scenario);
    setup_user_vault(scenario);
    ts::next_tx(scenario, USER);
    let v = ts::take_shared<TaliseVault>(scenario);
    let c = new_clock_at(scenario, 0);
    vault::enable_auto_swap_v2<SUI>(
        &v,
        max_per_swap,
        max_per_day,
        expires_at_ms,
        &c,
        ts::ctx(scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(v);
}

#[test]
fun validate_v2_happy_path() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, PUBLISHER); // PUBLISHER == initial worker
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 300, &c, ts::ctx(&mut scenario),
    );
    assert_eq!(auto_swap::cap_v2_used_today(&cap), 300);
    assert_eq!(auto_swap::v2_total_validations(&r), 1);
    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ERegistryPaused)]
fun validate_v2_aborts_when_registry_paused() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    auto_swap::pause_registry(&mut r, ts::ctx(&mut scenario));
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 100, &c, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENotWorker)]
fun validate_v2_aborts_when_sender_not_worker() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, RANDO);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 100, &c, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::EAmountExceedsCap)]
fun validate_v2_aborts_when_amount_over_per_swap() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 100, 5_000, 0);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 1_000, &c, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::EDailyBudgetExceeded)]
fun validate_v2_aborts_when_daily_budget_exceeded() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 600, 1_000, 0);

    // First swap: 600 used, 400 budget remaining.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c1 = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 600, &c1, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c1);
    // Second swap: 600 again — only 400 left in the budget → abort.
    let c2 = new_clock_at(&mut scenario, 2_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 600, &c2, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c2);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test]
fun validate_v2_day_rollover_resets_used_today() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 1_000, 0);

    // Day-1 swap consumes the full budget.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c1 = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 1_000, &c1, ts::ctx(&mut scenario),
    );
    assert_eq!(auto_swap::cap_v2_used_today(&cap), 1_000);
    clock::destroy_for_testing(c1);
    // Skip 25h — day_reset_at_ms is set to (cap-mint clock=0) + DAY_MS
    // = DAY_MS. Now > DAY_MS, so rollover triggers.
    let c2 = new_clock_at(&mut scenario, DAY_MS + 3_600_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap, 500, &c2, ts::ctx(&mut scenario),
    );
    // Post-rollover, used_today reflects only the new swap.
    assert_eq!(auto_swap::cap_v2_used_today(&cap), 500);
    clock::destroy_for_testing(c2);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Cap upgrade v1 → v2

#[test]
fun upgrade_cap_to_v2_happy_path() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);
    // Need the v1 init to mint v1 caps via enable_auto_swap.
    ts::next_tx(&mut scenario, PUBLISHER);
    auto_swap::test_init(ts::ctx(&mut scenario));

    setup_user_vault(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let v = ts::take_shared<TaliseVault>(&scenario);
    vault::enable_auto_swap<SUI>(&v, 500, 0, ts::ctx(&mut scenario));
    ts::return_shared(v);

    // USER upgrades.
    ts::next_tx(&mut scenario, USER);
    let cap_v1 = ts::take_shared<AutoSwapCap<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 0);
    auto_swap::upgrade_cap_to_v2<SUI>(
        cap_v1,
        5_000, // max_per_day
        &c,
        ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);

    // The v1 cap is gone, a v2 cap is now shared.
    ts::next_tx(&mut scenario, USER);
    assert!(!ts::has_most_recent_shared<AutoSwapCap<SUI>>());
    let cap_v2 = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    assert_eq!(auto_swap::cap_v2_owner(&cap_v2), USER);
    assert_eq!(auto_swap::cap_v2_max_per_swap(&cap_v2), 500);
    assert_eq!(auto_swap::cap_v2_max_per_day(&cap_v2), 5_000);
    assert_eq!(auto_swap::cap_v2_used_today(&cap_v2), 0);
    ts::return_shared(cap_v2);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENotOwner)]
fun upgrade_cap_to_v2_non_owner_aborts() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v7(&mut scenario);
    ts::next_tx(&mut scenario, PUBLISHER);
    auto_swap::test_init(ts::ctx(&mut scenario));

    setup_user_vault(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let v = ts::take_shared<TaliseVault>(&scenario);
    vault::enable_auto_swap<SUI>(&v, 500, 0, ts::ctx(&mut scenario));
    ts::return_shared(v);

    // RANDO grabs the shared cap and tries to upgrade.
    ts::next_tx(&mut scenario, RANDO);
    let cap_v1 = ts::take_shared<AutoSwapCap<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 0);
    auto_swap::upgrade_cap_to_v2<SUI>(cap_v1, 5_000, &c, ts::ctx(&mut scenario));
    clock::destroy_for_testing(c);
    ts::end(scenario);
}

// ═══════════════════════════════════════════════════════════════════
// v8: capability-gated bootstrap, registry-bound caps, owner controls
// ═══════════════════════════════════════════════════════════════════

/// Publish v1 (which mints the one `AdminCap`) and bootstrap a v8 registry
/// from it. Returns the registry id so a test can hold two at once.
fun bootstrap_v8_as(scenario: &mut ts::Scenario, who: address): ID {
    ts::next_tx(scenario, who);
    let cap = ts::take_from_sender<AdminCap>(scenario);
    let id = auto_swap::bootstrap_v8(&cap, ts::ctx(scenario));
    ts::return_to_sender(scenario, cap);
    id
}

fun publish_v1(scenario: &mut ts::Scenario) {
    ts::next_tx(scenario, PUBLISHER);
    auto_swap::test_init(ts::ctx(scenario));
}

#[test]
fun bootstrap_v8_seats_the_cap_holder_as_admin() {
    let mut scenario = ts::begin(PUBLISHER);
    publish_v1(&mut scenario);
    let rid = bootstrap_v8_as(&mut scenario, PUBLISHER);

    ts::next_tx(&mut scenario, PUBLISHER);
    let r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    assert_eq!(auto_swap::v2_admin(&r), PUBLISHER);
    let publisher = PUBLISHER;
    assert!(auto_swap::v2_workers(&r).contains(&publisher));
    ts::return_shared(r);
    ts::end(scenario);
}

/// The v8 fix, stated as a test: a v3 cap names its registry, so a SECOND
/// registry — even one whose admin and worker set the caller controls — is
/// refused before any of its roles, pause flag or allowlists are consulted.
/// Under v2 this same shape succeeded, because `validate_for_swap_v2` treated
/// whichever registry it was handed as the authority.
#[test, expected_failure(abort_code = auto_swap::ECapRegistryMismatch)]
fun validate_v3_rejects_a_foreign_registry() {
    let mut scenario = ts::begin(PUBLISHER);
    publish_v1(&mut scenario);
    let real = bootstrap_v8_as(&mut scenario, PUBLISHER);
    let rogue = bootstrap_v8_as(&mut scenario, PUBLISHER);
    setup_user_vault(&mut scenario);

    // USER binds the cap to the REAL registry.
    ts::next_tx(&mut scenario, USER);
    let v = ts::take_shared<TaliseVault>(&scenario);
    let r_real = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, real);
    let c0 = new_clock_at(&mut scenario, 0);
    vault::enable_auto_swap_v3<SUI>(
        &v, &r_real, 1_000, 5_000, 0, &c0, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c0);
    ts::return_shared(r_real);
    ts::return_shared(v);

    // Worker presents the ROGUE registry alongside that cap.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r_rogue = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rogue);
    let mut cap = ts::take_shared<AutoSwapCapV3<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v3<SUI>(
        &mut r_rogue, &mut cap, 300, &c, ts::ctx(&mut scenario),
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r_rogue);
    ts::end(scenario);
}

#[test]
fun validate_v3_happy_path_on_the_bound_registry() {
    let mut scenario = ts::begin(PUBLISHER);
    publish_v1(&mut scenario);
    let rid = bootstrap_v8_as(&mut scenario, PUBLISHER);
    setup_user_vault(&mut scenario);

    ts::next_tx(&mut scenario, USER);
    let v = ts::take_shared<TaliseVault>(&scenario);
    let r0 = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let c0 = new_clock_at(&mut scenario, 0);
    vault::enable_auto_swap_v3<SUI>(
        &v, &r0, 1_000, 5_000, 0, &c0, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c0);
    ts::return_shared(r0);
    ts::return_shared(v);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV3<SUI>>(&scenario);
    assert_eq!(auto_swap::cap_v3_registry(&cap), rid);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v3<SUI>(
        &mut r, &mut cap, 300, &c, ts::ctx(&mut scenario),
    );
    assert_eq!(auto_swap::cap_v3_used_today(&cap), 300);
    assert_eq!(auto_swap::v2_total_validations(&r), 1);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::end(scenario);
}

/// End-to-end v3 swap through the vault: extract issues a `SwapTicketV2`
/// carrying the registry, and only the v3 sink can close it.
#[test]
fun v3_extract_and_deposit_round_trip() {
    let mut scenario = ts::begin(PUBLISHER);
    publish_v1(&mut scenario);
    let rid = bootstrap_v8_as(&mut scenario, PUBLISHER);

    // Allowlist SUI as a destination so the v3 sink accepts it.
    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r0 = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    auto_swap::add_allowed_dest<SUI>(&mut r0, ts::ctx(&mut scenario));
    ts::return_shared(r0);

    setup_user_vault(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(&mut scenario));
    vault::deposit<SUI>(&mut v, funded, ts::ctx(&mut scenario));
    let r1 = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let c0 = new_clock_at(&mut scenario, 0);
    vault::enable_auto_swap_v3<SUI>(
        &v, &r1, 5_000, 10_000, 0, &c0, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c0);
    ts::return_shared(r1);
    ts::return_shared(v);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v2 = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV3<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v3<SUI>(
        &mut v2, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    // Stand in for the DEX: the "swap output" is the same balance back.
    vault::auto_swap_deposit_v3<SUI>(&mut v2, &r, extracted, ticket, &c);
    assert_eq!(vault::auto_swaps_total(&v2), 1);
    assert_eq!(vault::balance_of<SUI>(&v2), 10_000);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v2);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = vault::EZeroSwapOutput)]
fun v3_deposit_rejects_zero_output() {
    let mut scenario = ts::begin(PUBLISHER);
    publish_v1(&mut scenario);
    let rid = bootstrap_v8_as(&mut scenario, PUBLISHER);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r0 = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    auto_swap::add_allowed_dest<SUI>(&mut r0, ts::ctx(&mut scenario));
    ts::return_shared(r0);

    setup_user_vault(&mut scenario);
    ts::next_tx(&mut scenario, USER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(&mut scenario));
    vault::deposit<SUI>(&mut v, funded, ts::ctx(&mut scenario));
    let r1 = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let c0 = new_clock_at(&mut scenario, 0);
    vault::enable_auto_swap_v3<SUI>(
        &v, &r1, 5_000, 10_000, 0, &c0, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c0);
    ts::return_shared(r1);
    ts::return_shared(v);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v2 = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared_by_id<AutoSwapRegistryV2>(&scenario, rid);
    let mut cap = ts::take_shared<AutoSwapCapV3<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v3<SUI>(
        &mut v2, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v3<SUI>(
        &mut v2, &r, sui::balance::zero<SUI>(), ticket, &c,
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v2);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// v2 cap owner controls — the revocation path v7 shipped without

#[test]
fun pause_v2_revokes_and_resume_v2_restores() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::pause_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    assert!(auto_swap::cap_v2_paused(&cap));
    auto_swap::resume_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    assert!(!auto_swap::cap_v2_paused(&cap));
    ts::return_shared(cap);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ECapPaused)]
fun pause_v2_blocks_worker_validation() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::pause_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    ts::return_shared(cap);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap2 = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap2, 100, &c, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(cap2);
    ts::return_shared(r);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENotOwner)]
fun pause_v2_rejects_non_owner() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    // The cap is a SHARED object, so anyone can reference it — the owner
    // check is what stops a stranger pausing someone else's cap.
    ts::next_tx(&mut scenario, RANDO);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::pause_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENoOpUpdate)]
fun pause_v2_twice_aborts() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::pause_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    auto_swap::pause_v2<SUI>(&mut cap, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = auto_swap::ENoOpUpdate)]
fun update_bounds_v2_rejects_identical_values() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::update_bounds_v2<SUI>(&mut cap, 1_000, 5_000, 0, ts::ctx(&mut scenario));
    ts::return_shared(cap);
    ts::end(scenario);
}

/// The permanent form of revocation for a shared v2 cap: it cannot be burned
/// (it is a shared object, so `disable` cannot take it by value), but the
/// owner can expire it.
#[test, expected_failure(abort_code = auto_swap::ECapExpired)]
fun update_bounds_v2_can_retire_a_cap_by_expiry() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_user_with_v2_cap(&mut scenario, 1_000, 5_000, 0);

    ts::next_tx(&mut scenario, USER);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    auto_swap::update_bounds_v2<SUI>(&mut cap, 1_000, 5_000, 500, ts::ctx(&mut scenario));
    assert_eq!(auto_swap::cap_v2_expires_at_ms(&cap), 500);
    ts::return_shared(cap);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap2 = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000); // past the new expiry
    auto_swap::test_validate_for_swap_v2<SUI>(
        &mut r, &mut cap2, 100, &c, ts::ctx(&mut scenario),
    );
    clock::destroy_for_testing(c);
    ts::return_shared(cap2);
    ts::return_shared(r);
    ts::end(scenario);
}

// ───────────────────────────────────────────────────────────────────
// Zero-output rejection on the v2 sinks

/// Bootstrap v7, allowlist SUI as a destination, give USER a funded vault and
/// a v2 cap. Leaves the registry, vault and cap shared.
fun setup_v2_swap_fixture(scenario: &mut ts::Scenario) {
    setup_user_with_v2_cap(scenario, 5_000, 10_000, 0);

    ts::next_tx(scenario, PUBLISHER);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(scenario);
    auto_swap::add_allowed_dest<SUI>(&mut r, ts::ctx(scenario));
    ts::return_shared(r);

    ts::next_tx(scenario, USER);
    let mut v = ts::take_shared<TaliseVault>(scenario);
    let funded = sui::coin::mint_for_testing<SUI>(10_000, ts::ctx(scenario));
    vault::deposit<SUI>(&mut v, funded, ts::ctx(scenario));
    ts::return_shared(v);
}

#[test, expected_failure(abort_code = vault::EZeroSwapOutput)]
fun v2_deposit_rejects_zero_output() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v2_swap_fixture(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    let (extracted, ticket) = vault::auto_swap_extract_v2<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_v2<SUI>(&mut v, &r, sui::balance::zero<SUI>(), ticket, &c);

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}

#[test, expected_failure(abort_code = vault::EZeroSwapOutput)]
fun v2_deposit_to_owner_rejects_zero_output() {
    let mut scenario = ts::begin(PUBLISHER);
    setup_v2_swap_fixture(&mut scenario);

    ts::next_tx(&mut scenario, PUBLISHER);
    let mut v = ts::take_shared<TaliseVault>(&scenario);
    let mut r = ts::take_shared<AutoSwapRegistryV2>(&scenario);
    let mut cap = ts::take_shared<AutoSwapCapV2<SUI>>(&scenario);
    let c = new_clock_at(&mut scenario, 1_000);

    // The vault still holds 6_000 SUI in the bag after the extract, so this
    // also proves the guard reads the output rather than the flushed total.
    let (extracted, ticket) = vault::auto_swap_extract_v2<SUI>(
        &mut v, &mut r, &mut cap, 4_000, &c, ts::ctx(&mut scenario),
    );
    sui::balance::destroy_for_testing(extracted);
    vault::auto_swap_deposit_to_owner_v2<SUI>(
        &mut v, &r, sui::balance::zero<SUI>(), ticket, &c, ts::ctx(&mut scenario),
    );

    clock::destroy_for_testing(c);
    ts::return_shared(cap);
    ts::return_shared(r);
    ts::return_shared(v);
    ts::end(scenario);
}
