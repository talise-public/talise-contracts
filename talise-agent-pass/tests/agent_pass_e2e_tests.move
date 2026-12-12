#[test_only]
/// End to end on the real grant path (allowance::propose_for_app + issue), from the
/// 2026-11-09 security review: issue, spend, limits, expiry, pause, rotate, revoke.
module talise_agent_pass::agent_pass_e2e_tests;

use sui::allowance::{Self, Allowance, AllowanceCap};
use sui::balance::{Self, Balance};
use sui::clock::{Self, Clock};
use sui::test_scenario::{Self as ts, Scenario};
use talise_agent_pass::agent_pass::{Self, AdminCap, Config};

const ADMIN: address = @0xAD;
const SPENDER: address = @0x5E;
const NEW_SPENDER: address = @0x5F;
const FUNDER: address = @0xF0;
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;

public struct USD has store {}
public struct OTHER_COIN has store {}
public struct ForeignApp() has drop;

fun setup(): (Scenario, Clock) {
    let mut s = ts::begin(ADMIN);
    agent_pass::init_for_testing(s.ctx());
    let mut clock = clock::create_for_testing(s.ctx());
    clock.set_for_testing(NOW);
    balance::create_for_testing<USD>(10_000_000_000).send_funds(FUNDER);
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        config.set_coin<USD>(&cap);
        config.set_spender(&cap, SPENDER);
        config.set_paused(&cap, false);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    (s, clock)
}

/// The real grant path: propose_for_app (entry) is callable from a test module.
fun grant(s: &mut Scenario, clock: &Clock, limit: u256, expiry: u64, lifetime: Option<u256>) {
    s.next_tx(FUNDER);
    let config = s.take_shared<Config>();
    let proposal = allowance::propose_for_app<Balance<USD>, agent_pass::AgentPass>(
        b"pass".to_string(), SPENDER, lifetime, option::none(), option::some(expiry),
        option::some(allowance::periodic_rate_limit(DAY, limit)), s.ctx(),
    );
    config.issue<USD>(proposal, clock, s.ctx());
    ts::return_shared(config);
}

fun spend(s: &mut Scenario, clock: &Clock, who: address, amount: u64) {
    s.next_tx(who);
    let config = s.take_shared<Config>();
    let mut alw = s.take_shared<Allowance<Balance<USD>>>();
    let id = object::id(&alw);
    let permit = config.spend_permit(s.ctx());
    let b = alw.app_balance_spend(permit,
        allowance::new_withdrawal_for_testing(id, ts::withdraw_balance_from_address<USD>(FUNDER, amount)),
        clock, s.ctx());
    b.destroy_for_testing();
    ts::return_shared(alw);
    ts::return_shared(config);
}

fun set_paused(s: &mut Scenario, p: bool) {
    s.next_tx(ADMIN);
    let mut config = s.take_shared<Config>();
    let cap = s.take_from_sender<AdminCap>();
    config.set_paused(&cap, p);
    s.return_to_sender(cap);
    ts::return_shared(config);
}

#[test]
fun e2e_issue_spend_within_limit() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    spend(&mut s, &clock, SPENDER, 25_000_000);
    clock.destroy_for_testing();
    s.end();
}

#[test, expected_failure(abort_code = allowance::EExceedsRateLimit, location = sui::allowance)]
fun e2e_over_limit() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    spend(&mut s, &clock, SPENDER, 25_000_001);
    abort 99
}

#[test, expected_failure(abort_code = agent_pass::EPaused, location = talise_agent_pass::agent_pass)]
fun e2e_paused_spend() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    set_paused(&mut s, true);
    spend(&mut s, &clock, SPENDER, 1);
    abort 99
}

#[test]
fun e2e_revoke_while_paused() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    set_paused(&mut s, true);
    s.next_tx(FUNDER);
    let alw = s.take_shared<Allowance<Balance<USD>>>();
    let cap = s.take_from_sender<AllowanceCap<Balance<USD>>>();
    cap.revoke(alw);
    clock.destroy_for_testing();
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EPaused, location = talise_agent_pass::agent_pass)]
fun e2e_issue_while_paused() {
    let (mut s, clock) = setup();
    set_paused(&mut s, true);
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    abort 99
}

#[test]
fun e2e_rotate_then_new_spender_spends() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        let mut alw = s.take_shared<Allowance<Balance<USD>>>();
        config.set_paused(&cap, true);
        config.set_spender(&cap, NEW_SPENDER);
        config.rotate(&cap, &mut alw);
        config.set_paused(&cap, false);
        ts::return_shared(alw);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    spend(&mut s, &clock, NEW_SPENDER, 1);
    clock.destroy_for_testing();
    s.end();
}

/// After set_spender but BEFORE rotate the new key is refused by Sui.
#[test, expected_failure(abort_code = allowance::ENotSpender, location = sui::allowance)]
fun e2e_set_spender_without_rotate() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        config.set_spender(&cap, NEW_SPENDER);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    spend(&mut s, &clock, NEW_SPENDER, 1);
    abort 99
}

#[test, expected_failure(abort_code = agent_pass::EWrongCoin, location = talise_agent_pass::agent_pass)]
fun e2e_wrong_coin() {
    let (mut s, clock) = setup();
    s.next_tx(FUNDER);
    let config = s.take_shared<Config>();
    let proposal = allowance::propose_for_app<Balance<OTHER_COIN>, agent_pass::AgentPass>(
        b"pass".to_string(), SPENDER, option::none(), option::none(), option::some(NOW + DAY),
        option::some(allowance::periodic_rate_limit(DAY, 1)), s.ctx(),
    );
    config.issue<OTHER_COIN>(proposal, &clock, s.ctx());
    abort 99
}

/// A lifetime cap is accepted (it only tightens).
#[test]
fun e2e_lifetime_cap_allowed() {
    let (mut s, clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::some(1));
    clock.destroy_for_testing();
    s.end();
}

/// Expiry exactly at the 90-day ceiling is accepted; a spend AT expiry is refused (exclusive).
#[test, expected_failure(abort_code = allowance::EExpired, location = sui::allowance)]
fun e2e_expiry_boundary() {
    let (mut s, mut clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 90 * DAY, option::none());
    clock.set_for_testing(NOW + 90 * DAY);
    spend(&mut s, &clock, SPENDER, 1);
    abort 99
}

/// Fixed windows: two full daily limits 1 ms apart across a window boundary.
#[test]
fun e2e_window_boundary_double_spend() {
    let (mut s, mut clock) = setup();
    grant(&mut s, &clock, 25_000_000, NOW + 30 * DAY, option::none());
    spend(&mut s, &clock, SPENDER, 1); // anchors at NOW
    clock.set_for_testing(NOW + DAY - 1);
    spend(&mut s, &clock, SPENDER, 24_999_999);
    clock.set_for_testing(NOW + DAY);
    spend(&mut s, &clock, SPENDER, 25_000_000);
    clock.destroy_for_testing();
    s.end();
}

/// Our AdminCap cannot rotate an allowance bound to another app.
#[test, expected_failure(abort_code = allowance::EWrongApp, location = sui::allowance)]
fun e2e_rotate_foreign_app() {
    let (mut s, _clock) = setup();
    s.next_tx(FUNDER);
    let proposal = allowance::propose_for_app<Balance<USD>, ForeignApp>(
        b"x".to_string(), @0x1, option::none(), option::none(), option::some(NOW + DAY),
        option::some(allowance::periodic_rate_limit(DAY, 1)), s.ctx(),
    );
    allowance::issue(proposal, allowance::settings_permit(std::internal::permit<ForeignApp>()), s.ctx());
    s.next_tx(ADMIN);
    let config = s.take_shared<Config>();
    let cap = s.take_from_sender<AdminCap>();
    let mut alw = s.take_shared<Allowance<Balance<USD>>>();
    config.rotate(&cap, &mut alw);
    abort 99
}

/// A proposal for a foreign app cannot be pushed through our issue.
#[test, expected_failure(abort_code = allowance::EWrongApp, location = sui::allowance)]
fun e2e_issue_foreign_proposal() {
    let (mut s, clock) = setup();
    s.next_tx(FUNDER);
    let config = s.take_shared<Config>();
    let proposal = allowance::propose_for_app<Balance<USD>, ForeignApp>(
        b"x".to_string(), SPENDER, option::none(), option::none(), option::some(NOW + DAY),
        option::some(allowance::periodic_rate_limit(DAY, 1)), s.ctx(),
    );
    config.issue<USD>(proposal, &clock, s.ctx());
    abort 99
}
