#[test_only]
module talise_agent_pass::agent_pass_tests;

use sui::allowance;
use sui::test_scenario::{Self as ts, Scenario};
use talise_agent_pass::agent_pass::{Self, AdminCap, Config};

const ADMIN: address = @0xAD;
const SPENDER: address = @0x5E;
const OTHER: address = @0xBAD;
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;
const DOLLARS: u256 = 1_000_000;

public struct USD has drop {}

fun setup(): Scenario {
    let mut s = ts::begin(ADMIN);
    agent_pass::init_for_testing(s.ctx());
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
    s
}

macro fun with_config($s: &mut Scenario, $who: address, $f: |&mut Config, &mut Scenario|) {
    let s = $s;
    s.next_tx($who);
    let mut config = s.take_shared<Config>();
    $f(&mut config, s);
    ts::return_shared(config);
}

fun daily(limit: u256): Option<allowance::RateLimit> { option::some(allowance::periodic_rate_limit(DAY, limit)) }

// === The kill switch ===

#[test, expected_failure(abort_code = agent_pass::EPaused)]
fun born_paused() {
    let mut s = ts::begin(ADMIN);
    agent_pass::init_for_testing(s.ctx());
    with_config!(&mut s, ADMIN, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test]
fun the_spender_gets_a_permit() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::ENotSpender)]
fun nobody_else_gets_a_permit() {
    let mut s = setup();
    with_config!(&mut s, OTHER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EPaused)]
fun pausing_stops_the_spender() {
    let mut s = setup();
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        config.set_paused(&cap, true);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    with_config!(&mut s, SPENDER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::ENotSpender)]
fun a_new_spender_locks_the_old_key_out() {
    let mut s = setup();
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        config.set_spender(&cap, OTHER);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    with_config!(&mut s, SPENDER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadSetting)]
fun limits_must_be_positive() {
    let mut s = setup();
    s.next_tx(ADMIN);
    let mut config = s.take_shared<Config>();
    let cap = s.take_from_sender<AdminCap>();
    config.set_limits(&cap, 0, DAY);
    abort 99
}

// === What a pass must be ===

#[test]
fun a_good_pass_passes() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        let (limit, expiry) = config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + 30 * DAY), daily(25 * DOLLARS), NOW);
        assert!(limit == 25 * DOLLARS);
        assert!(expiry == NOW + 30 * DAY);
        // The longest and the largest allowed.
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + 90 * DAY), daily(1_000 * DOLLARS), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::ENoExpiry)]
fun a_pass_must_expire() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::none(), option::none(), daily(25 * DOLLARS), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadExpiry)]
fun a_pass_cannot_outlast_90_days() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + 90 * DAY + 1), daily(25 * DOLLARS), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadExpiry)]
fun a_pass_cannot_be_born_expired() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW), daily(25 * DOLLARS), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EWrongSpender)]
fun a_pass_must_name_our_spender() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(OTHER), option::none(), option::some(NOW + DAY), daily(25 * DOLLARS), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::ELimitTooHigh)]
fun a_pass_cannot_exceed_the_daily_ceiling() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + DAY), daily(1_000 * DOLLARS + 1), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadRateLimit)]
fun a_pass_needs_a_24_hour_window() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        let hourly = option::some(allowance::periodic_rate_limit(DAY / 24, 25 * DOLLARS));
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + DAY), hourly, NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadRateLimit)]
fun a_monthly_window_is_refused() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        let monthly = option::some(allowance::monthly_rate_limit(25 * DOLLARS));
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + DAY), monthly, NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EBadRateLimit)]
fun a_pass_needs_a_limit() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::none(), option::some(NOW + DAY), option::none(), NOW);
    });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::EDelayedStart)]
fun a_pass_starts_when_issued() {
    let mut s = setup();
    with_config!(&mut s, SPENDER, |config, _| {
        config.check_terms(option::some(SPENDER), option::some(NOW + DAY), option::some(NOW + 2 * DAY), daily(25 * DOLLARS), NOW);
    });
    s.end();
}

// === The guardian (v2): pause, and nothing else ===

fun issue_guardian_to(s: &mut Scenario, to: address) {
    s.next_tx(ADMIN);
    let mut config = s.take_shared<Config>();
    let cap = s.take_from_sender<AdminCap>();
    config.issue_guardian(&cap, to, s.ctx());
    s.return_to_sender(cap);
    ts::return_shared(config);
}

const GUARDIAN: address = @0x6A;

#[test, expected_failure(abort_code = agent_pass::EPaused)]
fun the_guardian_pauses_every_pass() {
    let mut s = setup();
    issue_guardian_to(&mut s, GUARDIAN);
    s.next_tx(GUARDIAN);
    {
        let mut config = s.take_shared<Config>();
        let g = s.take_from_sender<agent_pass::GuardianCap>();
        config.guardian_pause(&g);
        assert!(config.paused());
        s.return_to_sender(g);
        ts::return_shared(config);
    };
    with_config!(&mut s, SPENDER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test]
fun only_the_admin_resumes_after_a_guardian_pause() {
    let mut s = setup();
    issue_guardian_to(&mut s, GUARDIAN);
    s.next_tx(GUARDIAN);
    {
        let mut config = s.take_shared<Config>();
        let g = s.take_from_sender<agent_pass::GuardianCap>();
        config.guardian_pause(&g);
        s.return_to_sender(g);
        ts::return_shared(config);
    };
    s.next_tx(ADMIN);
    {
        let mut config = s.take_shared<Config>();
        let cap = s.take_from_sender<AdminCap>();
        config.set_paused(&cap, false);
        s.return_to_sender(cap);
        ts::return_shared(config);
    };
    with_config!(&mut s, SPENDER, |config, s| { let _ = config.spend_permit(s.ctx()); });
    s.end();
}

#[test, expected_failure(abort_code = agent_pass::ENotGuardian)]
fun a_replaced_guardian_cannot_pause() {
    let mut s = setup();
    issue_guardian_to(&mut s, GUARDIAN);
    issue_guardian_to(&mut s, OTHER);
    s.next_tx(GUARDIAN);
    let mut config = s.take_shared<Config>();
    let g = s.take_from_sender<agent_pass::GuardianCap>();
    config.guardian_pause(&g);
    abort 99
}
