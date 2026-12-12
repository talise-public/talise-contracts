/// Tests for talise_stream::stream.
///
/// What they pin down, in the order the module promises it:
///   * create: schedule stored as given, a past start means now, every bound
///     and its abort code, guard precedence, the registry kill switch.
///   * payouts: nothing before the start, one coin per claim however many
///     payments it covers, the last payment carries the remainder, a claim
///     with nothing due changes and emits nothing, strangers can only pay the
///     recipient.
///   * pause: the clock stops, payments due before the pause stay collectable,
///     resume shifts the schedule by the overlapping paused time only.
///   * cancel: the recipient is paid everything due first (through a pause
///     too), the sender gets exactly the rest, single-shot, and a fully-due
///     stream can't be cancelled.
///   * conservation over many schedules: recipient + sender refunds == total.
///   * edge sizes: 1000 payments settle in one call; clocks near u64::MAX
///     don't overflow.
#[test_only]
module talise_stream::stream_tests;

/// A regulated test coin, for the frozen-recipient cases. Named after the
/// module so the framework accepts it as a one-time witness.
public struct STREAM_TESTS has drop {}

use std::unit_test::{assert_eq, destroy};
use sui::{
    clock::{Self, Clock},
    coin::{Self, Coin},
    deny_list::{Self, DenyList},
    sui::SUI,
    test_scenario::{Self as ts, Scenario}
};
use talise_stream::stream::{Self, Stream, StreamAdminCap, StreamRegistry};

const PUBLISHER: address = @0xA;
const SENDER: address = @0xB;
const RECIPIENT: address = @0xC;
const RANDO: address = @0xE;

const START: u64 = 10_000;
const INTERVAL: u64 = 1_000;
const MAX_INTERVAL_MS: u64 = 31_622_400_000;
const MAX_START_DELAY_MS: u64 = 31_622_400_000;
const U64_MAX: u64 = 18_446_744_073_709_551_615;

// === Helpers ===

fun begin(): Scenario {
    // The DenyList is a system object: only @0x0 can create it.
    let mut scenario = ts::begin(@0x0);
    deny_list::create_for_testing(scenario.ctx());
    scenario.next_tx(PUBLISHER);
    stream::init_for_testing(scenario.ctx());
    scenario
}

fun clock_at(scenario: &mut Scenario, ms: u64): Clock {
    let mut c = clock::create_for_testing(scenario.ctx());
    c.set_for_testing(ms);
    c
}

/// SENDER opens a stream to RECIPIENT at clock time `now`.
fun open_at(
    scenario: &mut Scenario,
    total: u64,
    tranche: u64,
    num: u64,
    start: u64,
    interval: u64,
    now: u64,
): ID {
    open_to(scenario, RECIPIENT, total, tranche, num, start, interval, now)
}

fun open_to(
    scenario: &mut Scenario,
    recipient: address,
    total: u64,
    tranche: u64,
    num: u64,
    start: u64,
    interval: u64,
    now: u64,
): ID {
    scenario.next_tx(SENDER);
    let registry = scenario.take_shared<StreamRegistry>();
    let c = clock_at(scenario, now);
    let funds = coin::mint_for_testing<SUI>(total, scenario.ctx()).into_balance();
    let id = stream::create(
        &registry,
        funds,
        recipient,
        tranche,
        num,
        start,
        interval,
        &c,
        scenario.ctx(),
    );
    destroy(c);
    ts::return_shared(registry);
    id
}

/// The standard stream: 3 payments of 100 from START, one a second.
fun open_standard(scenario: &mut Scenario): ID {
    open_at(scenario, 300, 100, 3, START, INTERVAL, 0)
}

fun claim(scenario: &mut Scenario, who: address, id: ID, now: u64) {
    scenario.next_tx(who);
    let mut s = scenario.take_shared_by_id<Stream<SUI>>(id);
    let c = clock_at(scenario, now);
    stream::claim_accrued(&mut s, &c, scenario.ctx());
    destroy(c);
    ts::return_shared(s);
}

fun pause(scenario: &mut Scenario, who: address, id: ID, now: u64) {
    scenario.next_tx(who);
    let mut s = scenario.take_shared_by_id<Stream<SUI>>(id);
    let c = clock_at(scenario, now);
    stream::pause(&mut s, &c, scenario.ctx());
    destroy(c);
    ts::return_shared(s);
}

fun resume(scenario: &mut Scenario, who: address, id: ID, now: u64) {
    scenario.next_tx(who);
    let mut s = scenario.take_shared_by_id<Stream<SUI>>(id);
    let c = clock_at(scenario, now);
    stream::resume(&mut s, &c, scenario.ctx());
    destroy(c);
    ts::return_shared(s);
}

fun cancel(scenario: &mut Scenario, who: address, id: ID, now: u64) {
    cancel_typed<SUI>(scenario, who, id, now);
}

fun cancel_typed<T>(scenario: &mut Scenario, who: address, id: ID, now: u64) {
    scenario.next_tx(who);
    let mut s = scenario.take_shared_by_id<Stream<T>>(id);
    let deny_list = scenario.take_shared<DenyList>();
    let c = clock_at(scenario, now);
    stream::cancel(&mut s, &deny_list, &c, scenario.ctx());
    destroy(c);
    ts::return_shared(deny_list);
    ts::return_shared(s);
}

fun set_registry_paused(scenario: &mut Scenario, paused: bool) {
    scenario.next_tx(PUBLISHER);
    let cap = scenario.take_from_sender<StreamAdminCap>();
    let mut registry = scenario.take_shared<StreamRegistry>();
    stream::set_paused(&mut registry, &cap, paused);
    ts::return_shared(registry);
    scenario.return_to_sender(cap);
}

/// Sum and count of every Coin<SUI> `owner` holds, read in a fresh tx.
fun coins_of(scenario: &mut Scenario, owner: address): (u64, u64) {
    scenario.next_tx(owner);
    let ids = ts::ids_for_address<Coin<SUI>>(owner);
    let mut total = 0;
    ids.do_ref!(|id| {
        let c = scenario.take_from_address_by_id<Coin<SUI>>(owner, *id);
        total = total + c.value();
        ts::return_to_address(owner, c);
    });
    (total, ids.length())
}

fun balance_of(scenario: &mut Scenario, owner: address): u64 {
    let (total, _) = coins_of(scenario, owner);
    total
}

/// (tranches_done, released_amount, escrow, start_ms, paused, cancelled)
fun state(scenario: &mut Scenario, id: ID): (u64, u64, u64, u64, bool, bool) {
    scenario.next_tx(PUBLISHER);
    let s = scenario.take_shared_by_id<Stream<SUI>>(id);
    let (done, released, escrow) = (s.tranches_done(), s.released_amount(), s.escrow_value());
    let (start, paused, cancelled) = (s.start_ms(), s.is_paused(), s.is_cancelled());
    ts::return_shared(s);
    (done, released, escrow, start, paused, cancelled)
}

fun claimable_at(scenario: &mut Scenario, id: ID, now: u64): u64 {
    scenario.next_tx(PUBLISHER);
    let s = scenario.take_shared_by_id<Stream<SUI>>(id);
    let c = clock_at(scenario, now);
    let out = s.claimable(&c);
    destroy(c);
    ts::return_shared(s);
    out
}

// === Create ===

#[test]
fun create_stores_the_schedule_and_locks_the_funds() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);

    scenario.next_tx(PUBLISHER);
    let s = scenario.take_shared_by_id<Stream<SUI>>(id);
    assert_eq!(s.sender(), SENDER);
    assert_eq!(s.recipient(), RECIPIENT);
    assert_eq!(s.escrow_value(), 300);
    assert_eq!(s.released_amount(), 0);
    assert_eq!(s.tranches_done(), 0);
    assert_eq!(s.start_ms(), START);
    assert!(!s.is_paused());
    assert!(!s.is_cancelled());
    ts::return_shared(s);
    scenario.end();
}

#[test]
fun a_past_start_means_now() {
    let mut scenario = begin();
    let id = open_at(&mut scenario, 300, 100, 3, 0, INTERVAL, 50_000);
    let (_, _, _, start, _, _) = state(&mut scenario, id);
    assert_eq!(start, 50_000);
    // So nothing past the first payment is due at creation time.
    assert_eq!(claimable_at(&mut scenario, id, 50_000), 100);
    scenario.end();
}

#[test]
fun create_accepts_the_bounds_exactly() {
    let mut scenario = begin();
    // 1000 payments, the longest interval, the latest start.
    open_at(&mut scenario, 1000, 1, 1000, 5 + MAX_START_DELAY_MS, MAX_INTERVAL_MS, 5);
    // One payment of the whole amount; the tranche size is irrelevant then.
    open_at(&mut scenario, 7, 1_000_000, 1, START, INTERVAL, 0);
    scenario.end();
}

#[test, expected_failure(abort_code = stream::EZeroAmount)]
fun create_rejects_zero_funds() {
    let mut scenario = begin();
    open_at(&mut scenario, 0, 1, 1, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_zero_tranches() {
    let mut scenario = begin();
    open_at(&mut scenario, 300, 100, 0, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::ETooManyTranches)]
fun create_rejects_more_than_1000_tranches() {
    let mut scenario = begin();
    open_at(&mut scenario, 10_000, 1, 1001, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_a_zero_tranche() {
    let mut scenario = begin();
    open_at(&mut scenario, 300, 0, 3, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_a_zero_interval() {
    let mut scenario = begin();
    open_at(&mut scenario, 300, 100, 3, START, 0, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EIntervalTooLong)]
fun create_rejects_an_interval_over_366_days() {
    let mut scenario = begin();
    open_at(&mut scenario, 300, 100, 3, START, MAX_INTERVAL_MS + 1, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EStartTooFar)]
fun create_rejects_a_start_over_366_days_out() {
    let mut scenario = begin();
    open_at(&mut scenario, 300, 100, 3, 5 + MAX_START_DELAY_MS + 1, INTERVAL, 5);
    abort
}

#[test, expected_failure(abort_code = stream::EZeroRecipient)]
fun create_rejects_the_zero_address() {
    let mut scenario = begin();
    open_to(&mut scenario, @0x0, 300, 100, 3, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_payments_that_overrun_the_total() {
    let mut scenario = begin();
    // 3 x 101 > 300.
    open_at(&mut scenario, 300, 101, 4, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_a_zero_last_payment() {
    let mut scenario = begin();
    // 2 x 100 uses up 200 exactly, leaving a third payment of nothing.
    open_at(&mut scenario, 200, 100, 3, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EBadSchedule)]
fun create_rejects_overflowing_payments_without_overflowing() {
    let mut scenario = begin();
    // 999 x u64::MAX would overflow a multiply; the division form just says no.
    open_at(&mut scenario, 1000, U64_MAX, 1000, START, INTERVAL, 0);
    abort
}

#[test, expected_failure(abort_code = stream::ERegistryPaused)]
fun create_reports_the_pause_before_any_bad_input() {
    let mut scenario = begin();
    set_registry_paused(&mut scenario, true);
    // Zero funds, zero recipient and a zero interval all at once.
    open_to(&mut scenario, @0x0, 0, 0, 0, START, 0, 0);
    abort
}

#[test, expected_failure(abort_code = stream::EZeroRecipient)]
fun create_checks_the_recipient_before_the_schedule() {
    let mut scenario = begin();
    open_to(&mut scenario, @0x0, 0, 0, 0, START, 0, 0);
    abort
}

// === Registry kill switch ===

#[test]
fun the_kill_switch_stops_new_streams_and_nothing_else() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    set_registry_paused(&mut scenario, true);

    // Every existing-stream path still works while new streams are blocked.
    claim(&mut scenario, RECIPIENT, id, START);
    pause(&mut scenario, SENDER, id, START + 100);
    resume(&mut scenario, SENDER, id, START + 200);
    cancel(&mut scenario, SENDER, id, START + 1_300);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 200);
    assert_eq!(balance_of(&mut scenario, SENDER), 100);

    set_registry_paused(&mut scenario, false);
    open_standard(&mut scenario);
    scenario.end();
}

#[test, expected_failure(abort_code = stream::ERegistryPaused)]
fun a_paused_registry_refuses_create() {
    let mut scenario = begin();
    set_registry_paused(&mut scenario, true);
    open_standard(&mut scenario);
    abort
}

#[test, expected_failure(abort_code = stream::ENoOpTransition)]
fun set_paused_rejects_a_no_op() {
    let mut scenario = begin();
    set_registry_paused(&mut scenario, false);
    abort
}

#[test]
fun the_admin_cap_goes_to_the_publisher() {
    let mut scenario = begin();
    scenario.next_tx(PUBLISHER);
    assert!(ts::has_most_recent_for_sender<StreamAdminCap>(&scenario));
    let registry = scenario.take_shared<StreamRegistry>();
    assert!(!registry.registry_paused());
    ts::return_shared(registry);
    scenario.end();
}

// === Payouts ===

#[test]
fun nothing_is_due_before_the_start() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START - 1);
    let effects = scenario.next_tx(PUBLISHER);
    // No payout, no event.
    assert_eq!(effects.num_user_events(), 0);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 0);
    let (done, released, escrow, _, _, _) = state(&mut scenario, id);
    assert_eq!(done, 0);
    assert_eq!(released, 0);
    assert_eq!(escrow, 300);
    scenario.end();
}

#[test]
fun the_first_payment_is_due_at_the_start() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 100);
    let (done, released, escrow, _, _, _) = state(&mut scenario, id);
    assert_eq!(done, 1);
    assert_eq!(released, 100);
    assert_eq!(escrow, 200);
    scenario.end();
}

#[test]
fun a_backlog_is_paid_as_one_coin_with_the_remainder_last() {
    let mut scenario = begin();
    // 333 + 333 + 334.
    let id = open_at(&mut scenario, 1000, 333, 3, START, INTERVAL, 0);
    claim(&mut scenario, RANDO, id, START + 10 * INTERVAL);
    let effects = scenario.next_tx(PUBLISHER);
    assert_eq!(effects.num_user_events(), 1);
    let (total, count) = coins_of(&mut scenario, RECIPIENT);
    assert_eq!(total, 1000);
    assert_eq!(count, 1);
    let (done, released, escrow, _, _, _) = state(&mut scenario, id);
    assert_eq!(done, 3);
    assert_eq!(released, 1000);
    assert_eq!(escrow, 0);
    scenario.end();
}

#[test]
fun a_second_claim_in_the_same_interval_pays_nothing() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START + 500);
    claim(&mut scenario, SENDER, id, START + 900);
    let effects = scenario.next_tx(PUBLISHER);
    assert_eq!(effects.num_user_events(), 0);
    let (total, count) = coins_of(&mut scenario, RECIPIENT);
    assert_eq!(total, 100);
    assert_eq!(count, 1);
    scenario.end();
}

#[test]
fun a_stranger_can_only_pay_the_recipient() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RANDO, id, START + INTERVAL);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 200);
    assert_eq!(balance_of(&mut scenario, RANDO), 0);
    assert_eq!(balance_of(&mut scenario, SENDER), 0);
    scenario.end();
}

#[test]
fun claims_after_the_end_change_nothing() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START + 2 * INTERVAL);
    claim(&mut scenario, RECIPIENT, id, START + 50 * INTERVAL);
    let effects = scenario.next_tx(PUBLISHER);
    assert_eq!(effects.num_user_events(), 0);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 300);
    assert_eq!(claimable_at(&mut scenario, id, U64_MAX), 0);
    scenario.end();
}

#[test]
fun claimable_matches_what_a_claim_pays() {
    let mut scenario = begin();
    let id = open_at(&mut scenario, 1000, 333, 3, START, INTERVAL, 0);
    assert_eq!(claimable_at(&mut scenario, id, START - 1), 0);
    assert_eq!(claimable_at(&mut scenario, id, START), 333);
    assert_eq!(claimable_at(&mut scenario, id, START + INTERVAL), 666);
    assert_eq!(claimable_at(&mut scenario, id, START + 2 * INTERVAL), 1000);
    claim(&mut scenario, RECIPIENT, id, START + INTERVAL);
    assert_eq!(claimable_at(&mut scenario, id, START + INTERVAL), 0);
    assert_eq!(claimable_at(&mut scenario, id, START + 2 * INTERVAL), 334);
    scenario.end();
}

#[test]
fun one_thousand_payments_settle_in_one_call() {
    let mut scenario = begin();
    let id = open_at(&mut scenario, 1_000_000, 1000, 1000, START, INTERVAL, 0);
    claim(&mut scenario, RECIPIENT, id, START + 999 * INTERVAL);
    let (total, count) = coins_of(&mut scenario, RECIPIENT);
    assert_eq!(total, 1_000_000);
    assert_eq!(count, 1);
    scenario.end();
}

#[test]
fun a_clock_near_u64_max_does_not_overflow() {
    let mut scenario = begin();
    let id = open_at(&mut scenario, 1000, 1, 1000, START, MAX_INTERVAL_MS, 0);
    assert_eq!(claimable_at(&mut scenario, id, U64_MAX), 1000);
    claim(&mut scenario, RECIPIENT, id, U64_MAX);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 1000);
    scenario.end();
}

// === Pause and resume ===

#[test]
fun pause_stops_the_clock() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START);
    // Paused halfway into the second interval.
    pause(&mut scenario, SENDER, id, START + 500);
    // Long after the schedule would have ended, nothing more is due.
    claim(&mut scenario, RECIPIENT, id, START + 100 * INTERVAL);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 100);
    assert_eq!(claimable_at(&mut scenario, id, START + 100 * INTERVAL), 0);
    let (_, _, _, _, paused, _) = state(&mut scenario, id);
    assert!(paused);
    scenario.end();
}

#[test]
fun resume_shifts_the_rest_of_the_schedule_by_the_paused_time() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START);
    pause(&mut scenario, SENDER, id, START + 500);
    resume(&mut scenario, SENDER, id, START + 5_500);
    let (_, _, _, start, paused, _) = state(&mut scenario, id);
    assert_eq!(start, START + 5_000);
    assert!(!paused);
    // The interval that was half run when paused finishes 500ms after resume.
    assert_eq!(claimable_at(&mut scenario, id, START + 5_999), 0);
    assert_eq!(claimable_at(&mut scenario, id, START + 6_000), 100);
    claim(&mut scenario, RECIPIENT, id, START + 7_000);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 300);
    scenario.end();
}

#[test]
fun payments_due_before_a_pause_stay_collectable_while_paused() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    // Two payments come due, nobody claims, then the sender pauses.
    pause(&mut scenario, SENDER, id, START + INTERVAL + 1);
    claim(&mut scenario, RECIPIENT, id, START + 50 * INTERVAL);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 200);
    scenario.end();
}

#[test]
fun a_pause_that_ends_before_the_start_moves_nothing() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, 1_000);
    resume(&mut scenario, SENDER, id, 5_000);
    let (_, _, _, start, _, _) = state(&mut scenario, id);
    assert_eq!(start, START);
    scenario.end();
}

#[test]
fun a_pause_from_before_the_start_shifts_only_by_the_overlap() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, 1_000);
    resume(&mut scenario, SENDER, id, START + 2_500);
    let (_, _, _, start, _, _) = state(&mut scenario, id);
    assert_eq!(start, START + 2_500);
    scenario.end();
}

#[test, expected_failure(abort_code = stream::ENotSender)]
fun only_the_sender_can_pause() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, RECIPIENT, id, START);
    abort
}

#[test, expected_failure(abort_code = stream::ENotSender)]
fun only_the_sender_can_resume() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, START);
    resume(&mut scenario, RANDO, id, START + 1);
    abort
}

#[test, expected_failure(abort_code = stream::ENoOpTransition)]
fun pausing_twice_aborts() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, START);
    pause(&mut scenario, SENDER, id, START + 1);
    abort
}

#[test, expected_failure(abort_code = stream::ENoOpTransition)]
fun resuming_a_running_stream_aborts() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    resume(&mut scenario, SENDER, id, START);
    abort
}

#[test, expected_failure(abort_code = stream::EStreamComplete)]
fun a_fully_due_stream_cannot_be_paused() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, START + 2 * INTERVAL);
    abort
}

#[test, expected_failure(abort_code = stream::ECancelled)]
fun a_cancelled_stream_cannot_be_paused() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START);
    pause(&mut scenario, SENDER, id, START + 1);
    abort
}

#[test, expected_failure(abort_code = stream::ECancelled)]
fun a_cancelled_paused_stream_cannot_be_resumed() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, START);
    cancel(&mut scenario, SENDER, id, START + 1);
    resume(&mut scenario, SENDER, id, START + 2);
    abort
}

#[test, expected_failure(abort_code = stream::ECancelled)]
fun pause_checks_cancelled_before_the_caller() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START);
    pause(&mut scenario, RANDO, id, START + 1);
    abort
}

// === Cancel ===

#[test]
fun cancel_pays_what_is_due_then_refunds_the_rest() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, RECIPIENT, id, START);
    // The second payment is due but unclaimed when the sender cancels.
    cancel(&mut scenario, SENDER, id, START + INTERVAL + 1);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 200);
    assert_eq!(balance_of(&mut scenario, SENDER), 100);
    let (done, released, escrow, _, _, cancelled) = state(&mut scenario, id);
    assert_eq!(done, 2);
    assert_eq!(released, 200);
    assert_eq!(escrow, 0);
    assert!(cancelled);
    scenario.end();
}

#[test]
fun cancel_before_the_start_refunds_everything() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START - 1);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 0);
    assert_eq!(balance_of(&mut scenario, SENDER), 300);
    scenario.end();
}

/// The theft talise_pay's first `cancel_and_withdraw` allowed: pause, let
/// payments pile up, take them all back. Here the pause stops further
/// payments, and the cancel still pays everything due before it.
#[test]
fun pause_then_cancel_never_takes_back_a_due_payment() {
    let mut scenario = begin();
    let id = open_at(&mut scenario, 600, 100, 6, START, INTERVAL, 0);
    claim(&mut scenario, RECIPIENT, id, START);
    // Payment 2 and 3 come due; the sender pauses without anyone claiming.
    pause(&mut scenario, SENDER, id, START + 2 * INTERVAL + 1);
    cancel(&mut scenario, SENDER, id, START + 40 * INTERVAL);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 300);
    assert_eq!(balance_of(&mut scenario, SENDER), 300);
    scenario.end();
}

#[test, expected_failure(abort_code = stream::ENotSender)]
fun only_the_sender_can_cancel() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, RECIPIENT, id, START);
    abort
}

#[test, expected_failure(abort_code = stream::ECancelled)]
fun cancel_is_single_shot() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START);
    cancel(&mut scenario, SENDER, id, START + 1);
    abort
}

#[test]
fun a_cancel_stops_the_clock_for_good() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START);
    claim(&mut scenario, RECIPIENT, id, START + 5 * INTERVAL);
    let effects = scenario.next_tx(PUBLISHER);
    assert_eq!(effects.num_user_events(), 0);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 100);
    assert_eq!(balance_of(&mut scenario, SENDER), 200);
    assert_eq!(claimable_at(&mut scenario, id, U64_MAX), 0);
    scenario.end();
}

#[test]
fun a_paused_then_cancelled_stream_stays_stopped_at_the_pause() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    pause(&mut scenario, SENDER, id, START + 1);
    cancel(&mut scenario, SENDER, id, START + 10 * INTERVAL);
    let (_, _, _, _, paused, cancelled) = state(&mut scenario, id);
    assert!(paused);
    assert!(cancelled);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 100);
    assert_eq!(balance_of(&mut scenario, SENDER), 200);
    scenario.end();
}

// === Regulated coins: a frozen recipient never traps the sender ===

// The registry-based constructor needs the shared CoinRegistry; the v2
// constructor is the shortest way to a deny list in a unit test.
#[allow(deprecated_usage)]
/// Creates the regulated STREAM_TESTS coin, mints `total` to SENDER as a
/// stream to RECIPIENT, and returns (stream id, deny cap).
fun open_regulated(
    scenario: &mut Scenario,
    total: u64,
): (ID, coin::DenyCapV2<STREAM_TESTS>) {
    scenario.next_tx(PUBLISHER);
    let (mut treasury, deny_cap, metadata) = coin::create_regulated_currency_v2(
        STREAM_TESTS {},
        6,
        b"ST",
        b"Stream test",
        b"",
        option::none(),
        true,
        scenario.ctx(),
    );
    let funds = coin::mint(&mut treasury, total, scenario.ctx());
    transfer::public_freeze_object(metadata);
    transfer::public_freeze_object(treasury);
    transfer::public_transfer(funds, SENDER);

    scenario.next_tx(SENDER);
    let registry = scenario.take_shared<StreamRegistry>();
    let funds = scenario.take_from_sender<Coin<STREAM_TESTS>>();
    let c = clock_at(scenario, 0);
    let id = stream::create(
        &registry,
        funds.into_balance(),
        RECIPIENT,
        total / 3,
        3,
        START,
        INTERVAL,
        &c,
        scenario.ctx(),
    );
    destroy(c);
    ts::return_shared(registry);
    (id, deny_cap)
}

fun set_denied(
    scenario: &mut Scenario,
    deny_cap: &mut coin::DenyCapV2<STREAM_TESTS>,
    addr: address,
    denied: bool,
) {
    scenario.next_tx(PUBLISHER);
    let mut deny_list = scenario.take_shared<DenyList>();
    if (denied) coin::deny_list_v2_add(&mut deny_list, deny_cap, addr, scenario.ctx())
    else coin::deny_list_v2_remove(&mut deny_list, deny_cap, addr, scenario.ctx());
    ts::return_shared(deny_list);
    // A deny list change applies from the next epoch.
    scenario.next_epoch(PUBLISHER);
}

fun regulated_state(scenario: &mut Scenario, id: ID): (u64, u64, bool) {
    scenario.next_tx(PUBLISHER);
    let s = scenario.take_shared_by_id<Stream<STREAM_TESTS>>(id);
    let (released, escrow, cancelled) = (s.released_amount(), s.escrow_value(), s.is_cancelled());
    ts::return_shared(s);
    (released, escrow, cancelled)
}

#[test]
fun cancel_refunds_the_sender_while_the_recipient_is_frozen() {
    let mut scenario = begin();
    let (id, mut deny_cap) = open_regulated(&mut scenario, 300);
    set_denied(&mut scenario, &mut deny_cap, RECIPIENT, true);

    // One payment is earned; the recipient can't receive it right now.
    cancel_typed<STREAM_TESTS>(&mut scenario, SENDER, id, START + 1);
    scenario.next_tx(SENDER);
    let refund = scenario.take_from_sender<Coin<STREAM_TESTS>>();
    assert_eq!(refund.value(), 200);
    scenario.return_to_sender(refund);
    // The earned 100 waits in the stream, owed to the recipient.
    let (released, escrow, cancelled) = regulated_state(&mut scenario, id);
    assert_eq!(released, 0);
    assert_eq!(escrow, 100);
    assert!(cancelled);

    // Once unfrozen, a claim pays it, and only it.
    set_denied(&mut scenario, &mut deny_cap, RECIPIENT, false);
    scenario.next_tx(RANDO);
    {
        let mut s = scenario.take_shared_by_id<Stream<STREAM_TESTS>>(id);
        let c = clock_at(&mut scenario, START + 50 * INTERVAL);
        stream::claim_accrued(&mut s, &c, scenario.ctx());
        destroy(c);
        ts::return_shared(s);
    };
    scenario.next_tx(RECIPIENT);
    let paid = scenario.take_from_sender<Coin<STREAM_TESTS>>();
    assert_eq!(paid.value(), 100);
    scenario.return_to_sender(paid);
    let (released, escrow, _) = regulated_state(&mut scenario, id);
    assert_eq!(released, 100);
    assert_eq!(escrow, 0);

    destroy(deny_cap);
    scenario.end();
}

#[test]
fun cancel_pays_a_regulated_recipient_who_is_not_frozen() {
    let mut scenario = begin();
    let (id, mut deny_cap) = open_regulated(&mut scenario, 300);
    // Someone else is frozen; that changes nothing for this stream.
    set_denied(&mut scenario, &mut deny_cap, RANDO, true);
    cancel_typed<STREAM_TESTS>(&mut scenario, SENDER, id, START + 1);
    let (released, escrow, cancelled) = regulated_state(&mut scenario, id);
    assert_eq!(released, 100);
    assert_eq!(escrow, 0);
    assert!(cancelled);
    destroy(deny_cap);
    scenario.end();
}

#[test]
fun a_freeze_added_this_epoch_does_not_hold_the_payment_back_yet() {
    let mut scenario = begin();
    let (id, mut deny_cap) = open_regulated(&mut scenario, 300);
    // Added, but receiving is only blocked from the next epoch: pay now.
    scenario.next_tx(PUBLISHER);
    let mut deny_list = scenario.take_shared<DenyList>();
    coin::deny_list_v2_add(&mut deny_list, &mut deny_cap, RECIPIENT, scenario.ctx());
    ts::return_shared(deny_list);
    cancel_typed<STREAM_TESTS>(&mut scenario, SENDER, id, START + 1);
    let (released, escrow, _) = regulated_state(&mut scenario, id);
    assert_eq!(released, 100);
    assert_eq!(escrow, 0);
    destroy(deny_cap);
    scenario.end();
}

#[test, expected_failure(abort_code = stream::ECancelled)]
fun cancel_checks_cancelled_before_the_caller() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START);
    cancel(&mut scenario, RANDO, id, START + 1);
    abort
}

#[test, expected_failure(abort_code = stream::EStreamComplete)]
fun a_fully_due_stream_cannot_be_cancelled() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    // Every payment is due (none claimed): cancelling would refund nothing.
    cancel(&mut scenario, SENDER, id, START + 2 * INTERVAL);
    abort
}

#[test]
fun a_fully_due_stream_is_collected_with_a_claim_instead() {
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    claim(&mut scenario, SENDER, id, START + 2 * INTERVAL);
    assert_eq!(balance_of(&mut scenario, RECIPIENT), 300);
    scenario.end();
}

#[test]
fun cancel_emits_one_payout_and_one_cancel_event() {
    // (and none for the payout when the recipient is frozen; see above)
    let mut scenario = begin();
    let id = open_standard(&mut scenario);
    cancel(&mut scenario, SENDER, id, START + INTERVAL);
    let effects = scenario.next_tx(PUBLISHER);
    assert_eq!(effects.num_user_events(), 2);
    scenario.end();
}

// === Conservation ===

/// SENDER-independent create, for the conservation sweep.
fun open_between(
    scenario: &mut Scenario,
    sender: address,
    recipient: address,
    total: u64,
    tranche: u64,
    num: u64,
): ID {
    scenario.next_tx(sender);
    let registry = scenario.take_shared<StreamRegistry>();
    let c = clock_at(scenario, 0);
    let funds = coin::mint_for_testing<SUI>(total, scenario.ctx()).into_balance();
    let id = stream::create(
        &registry,
        funds,
        recipient,
        tranche,
        num,
        START,
        INTERVAL,
        &c,
        scenario.ctx(),
    );
    destroy(c);
    ts::return_shared(registry);
    id
}

/// For a spread of schedules and claim/pause/cancel timings, what the
/// recipient and the sender end up with adds up to exactly what was locked,
/// the recipient gets every payment that was due at the pause, and the escrow
/// ends empty. One scenario, fresh addresses per case (test_scenario does not
/// isolate inventories between scenarios in one test).
#[test]
fun money_is_conserved_across_schedules() {
    let totals = vector[1, 7, 999, 1_000_000, 123_456_789];
    let counts = vector[1, 2, 3, 7, 60, 1000];
    let mut scenario = begin();
    let mut seed = 17u64;
    let mut case = 0u256;
    totals.do_ref!(|total| {
        counts.do_ref!(|count| {
            let total = *total;
            let count = *count;
            // The tranche Talise's server picks: floor(total / count). Skip
            // schedules it would refuse (a zero payment).
            if (total / count > 0) {
                case = case + 1;
                let sender = sui::address::from_u256(0x1000 + 2 * case);
                let recipient = sui::address::from_u256(0x1001 + 2 * case);
                let id = open_between(&mut scenario, sender, recipient, total, total / count, count);

                // A few claims at pseudo-random increasing times.
                let mut now = START - 500;
                4u64.do!(|_| {
                    seed = (seed * 48271) % 2147483647;
                    now = now + seed % (count * INTERVAL / 3 + 1);
                    claim(&mut scenario, RANDO, id, now);
                });
                let end = START + (count - 1) * INTERVAL;
                if (now < end) {
                    // Pause, then cancel much later: what was due at the
                    // pause still reaches the recipient, nothing after it.
                    let paid = balance_of(&mut scenario, recipient);
                    pause(&mut scenario, sender, id, now);
                    let due_at_pause = paid + claimable_at(&mut scenario, id, now);
                    cancel(&mut scenario, sender, id, now + 10 * INTERVAL);
                    assert_eq!(balance_of(&mut scenario, recipient), due_at_pause);
                } else {
                    claim(&mut scenario, RANDO, id, end);
                    assert_eq!(balance_of(&mut scenario, recipient), total);
                };
                let to_recipient = balance_of(&mut scenario, recipient);
                let to_sender = balance_of(&mut scenario, sender);
                assert_eq!(to_recipient + to_sender, total);
                let (_, released, escrow, _, _, _) = state(&mut scenario, id);
                assert_eq!(released, to_recipient);
                assert_eq!(escrow, 0);
            };
        });
    });
    // Every (total, count) pair above except those with a zero payment.
    assert_eq!(case, 22);
    scenario.end();
}
