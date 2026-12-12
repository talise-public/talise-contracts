/// Talise Agent Passes: daily spending limits an AI assistant can draw on,
/// built as app-bound `sui::allowance` allowances so Talise can stop them.
///
/// A plain allowance names one spender key, and only the user can revoke it.
/// If that key leaked, nothing could stop it short of every user revoking one
/// by one. Binding every pass to `AgentPass` puts this module in the path of
/// every spend and every change of spender:
///   - `spend_permit` refuses while the `Config` is paused, or when the
///     sender isn't the configured spender. Pausing is one transaction.
///   - `rotate` moves a pass to the configured spender, `set_spender` changes
///     it; neither needs the user.
///   - `issue` only accepts passes that expire within `max_duration_ms`, with
///     a 24-hour window, a daily limit up to `max_daily_limit` and our spender.
///
/// Sui still enforces the limit, the window and the expiry on every spend, and
/// the user still revokes with `allowance::revoke`. The `AdminCap` belongs off
/// the server that holds the spender key: one leak must never both spend and
/// block the fix.
///
/// Since v2, a `GuardianCap` can pause and do nothing else: Talise's server
/// holds it (a key of its own, not the spender's) so its leaked-key watcher
/// can stop every pass within minutes, without waiting for a person. A leaked
/// guardian can only pause; the admin unpauses, and issuing a new guardian
/// retires the old one.
module talise_agent_pass::agent_pass;

use std::internal;
use std::type_name::{Self, TypeName};
use sui::allowance::{Self, Allowance, AllowanceProposal, RateLimit, SpendPermit};
use sui::balance::Balance;
use sui::clock::Clock;
use sui::dynamic_field as df;
use sui::event;

const VERSION: u64 = 1;
const DAY_MS: u64 = 86_400_000;

#[error(code = 0)]
const EPaused: vector<u8> = b"Agent Passes are paused";
#[error(code = 1)]
const EWrongVersion: vector<u8> = b"This package version is not the live one";
#[error(code = 2)]
const ENotSpender: vector<u8> = b"Only the configured spender can spend";
#[error(code = 3)]
const EWrongCoin: vector<u8> = b"Passes are for the configured coin only";
#[error(code = 4)]
const EWrongSpender: vector<u8> = b"A pass must name the configured spender";
#[error(code = 5)]
const ENoExpiry: vector<u8> = b"A pass must expire";
#[error(code = 6)]
const EBadExpiry: vector<u8> = b"A pass must expire in the future, within the longest allowed duration";
#[error(code = 7)]
const EBadRateLimit: vector<u8> = b"A pass must have a 24-hour limit";
#[error(code = 8)]
const ELimitTooHigh: vector<u8> = b"The daily limit is above the allowed maximum";
#[error(code = 9)]
const EDelayedStart: vector<u8> = b"A pass starts when it is issued";
#[error(code = 10)]
const EBadSetting: vector<u8> = b"Limits must be positive";
#[error(code = 11)]
const ENotUpgrade: vector<u8> = b"Already on this version";
#[error(code = 12)]
const ENotGuardian: vector<u8> = b"This guardian has been replaced";

/// The app every Talise Agent Pass is bound to. Only this module can mint its
/// `internal::Permit`, so only this module can authorize spends and changes.
public struct AgentPass() has drop;

/// Pause, change the spender, rotate passes, change limits. Keep it off the server.
public struct AdminCap has key, store { id: UID }

public struct Config has key {
    id: UID,
    version: u64,
    /// The coin passes are for (USDsui); none until configured.
    coin: Option<TypeName>,
    /// The key that signs assistant payments.
    spender: address,
    paused: bool,
    /// The highest daily limit a pass may carry, in the coin's base units.
    max_daily_limit: u64,
    /// The longest a pass may last from the moment it is issued.
    max_duration_ms: u64,
}

/// Pause, and nothing else (v2). Only the newest one issued works.
public struct GuardianCap has key { id: UID }

/// Config's dynamic field holding the ID of the one live GuardianCap.
public struct GuardianKey() has copy, drop, store;

public struct PassIssued has copy, drop { funder: address, daily_limit: u256, expires_at_ms: u64 }
public struct PausedSet has copy, drop { paused: bool }
public struct SpenderSet has copy, drop { spender: address }
public struct PassRotated has copy, drop { allowance: ID, spender: address }
public struct LimitsSet has copy, drop { max_daily_limit: u64, max_duration_ms: u64 }
public struct GuardianIssued has copy, drop { guardian: ID, to: address }
public struct GuardianPaused has copy, drop { guardian: ID }

/// Born paused, with a $1,000.00-a-day (6-decimal coin) and 90-day ceiling:
/// nothing can be issued or spent until the admin sets the coin and spender
/// and unpauses.
fun init(ctx: &mut TxContext) {
    transfer::transfer(AdminCap { id: object::new(ctx) }, ctx.sender());
    transfer::share_object(Config {
        id: object::new(ctx),
        version: VERSION,
        coin: option::none(),
        spender: ctx.sender(),
        paused: true,
        max_daily_limit: 1_000_000_000,
        max_duration_ms: 90 * DAY_MS,
    });
}

// === Passes ===

/// Accept a pass the user proposed with
/// `allowance::propose_for_app<Balance<C>, AgentPass>` in the same transaction.
public fun issue<C>(
    config: &Config,
    proposal: AllowanceProposal<Balance<C>>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    config.assert_live();
    assert!(config.coin == option::some(type_name::with_defining_ids<C>()), EWrongCoin);
    let settings = proposal.settings();
    let funder = settings.funder();
    let (daily_limit, expires_at_ms) = config.check_terms(
        settings.spender(),
        settings.start_timestamp_ms(),
        settings.expiration_timestamp_ms(),
        settings.rate_limit(),
        clock.timestamp_ms(),
    );
    allowance::issue(proposal, allowance::settings_permit(internal::permit<AgentPass>()), ctx);
    event::emit(PassIssued { funder, daily_limit, expires_at_ms });
}

/// What a spend needs besides the allowance itself: refused while paused, or
/// to anyone but the configured spender. Used as
/// `allowance::app_balance_spend<C, AgentPass>(allowance, permit, withdrawal, clock)`.
public fun spend_permit(config: &Config, ctx: &TxContext): SpendPermit<AgentPass> {
    config.assert_live();
    assert!(ctx.sender() == config.spender, ENotSpender);
    allowance::spend_permit(internal::permit<AgentPass>())
}

/// The rules every pass must meet. Returns its daily limit and expiry.
public fun check_terms(
    config: &Config,
    spender: Option<address>,
    start_timestamp_ms: Option<u64>,
    expiration_timestamp_ms: Option<u64>,
    rate_limit: Option<RateLimit>,
    now_ms: u64,
): (u256, u64) {
    assert!(spender == option::some(config.spender), EWrongSpender);
    assert!(start_timestamp_ms.is_none(), EDelayedStart);
    assert!(expiration_timestamp_ms.is_some(), ENoExpiry);
    let expiry = expiration_timestamp_ms.destroy_some();
    assert!(expiry > now_ms && expiry - now_ms <= config.max_duration_ms, EBadExpiry);
    assert!(rate_limit.is_some(), EBadRateLimit);
    let rate = rate_limit.destroy_some();
    let limit = rate.limit();
    assert!(limit <= (config.max_daily_limit as u256), ELimitTooHigh);
    assert!(rate == allowance::periodic_rate_limit(DAY_MS, limit), EBadRateLimit);
    (limit, expiry)
}

// === Admin ===

/// The kill switch: while paused no pass can spend and none can be issued.
public fun set_paused(config: &mut Config, _: &AdminCap, paused: bool) {
    assert!(config.version == VERSION, EWrongVersion);
    config.paused = paused;
    event::emit(PausedSet { paused });
}

/// The key that may spend. Live passes follow with `rotate`.
public fun set_spender(config: &mut Config, _: &AdminCap, spender: address) {
    assert!(config.version == VERSION, EWrongVersion);
    config.spender = spender;
    event::emit(SpenderSet { spender });
}

/// Point a live pass at the configured spender, without its owner. Works while paused.
public fun rotate<T>(config: &Config, _: &AdminCap, pass: &mut Allowance<T>) {
    assert!(config.version == VERSION, EWrongVersion);
    allowance::rotate_spender(pass, allowance::settings_permit(internal::permit<AgentPass>()), config.spender);
    event::emit(PassRotated { allowance: object::id(pass), spender: config.spender });
}

/// Give `to` the power to pause (only). Any earlier guardian stops working.
public fun issue_guardian(config: &mut Config, _: &AdminCap, to: address, ctx: &mut TxContext) {
    assert!(config.version == VERSION, EWrongVersion);
    let cap = GuardianCap { id: object::new(ctx) };
    let guardian = object::id(&cap);
    if (df::exists(&config.id, GuardianKey())) {
        *df::borrow_mut<GuardianKey, ID>(&mut config.id, GuardianKey()) = guardian;
    } else {
        df::add(&mut config.id, GuardianKey(), guardian);
    };
    transfer::transfer(cap, to);
    event::emit(GuardianIssued { guardian, to });
}

/// The watcher's emergency stop. There is no guardian unpause: only the admin resumes.
public fun guardian_pause(config: &mut Config, cap: &GuardianCap) {
    assert!(config.version == VERSION, EWrongVersion);
    assert!(
        df::exists(&config.id, GuardianKey())
            && *df::borrow<GuardianKey, ID>(&config.id, GuardianKey()) == object::id(cap),
        ENotGuardian,
    );
    config.paused = true;
    event::emit(GuardianPaused { guardian: object::id(cap) });
}

public fun set_coin<C>(config: &mut Config, _: &AdminCap) {
    assert!(config.version == VERSION, EWrongVersion);
    config.coin = option::some(type_name::with_defining_ids<C>());
}

public fun set_limits(config: &mut Config, _: &AdminCap, max_daily_limit: u64, max_duration_ms: u64) {
    assert!(config.version == VERSION, EWrongVersion);
    assert!(max_daily_limit > 0 && max_duration_ms > 0, EBadSetting);
    config.max_daily_limit = max_daily_limit;
    config.max_duration_ms = max_duration_ms;
    event::emit(LimitsSet { max_daily_limit, max_duration_ms });
}

/// After an upgrade: move the config to this version (older versions stop working).
public fun migrate(config: &mut Config, _: &AdminCap) {
    assert!(config.version < VERSION, ENotUpgrade);
    config.version = VERSION;
}

// === Reads ===

public fun spender(config: &Config): address { config.spender }
public fun paused(config: &Config): bool { config.paused }
public fun max_daily_limit(config: &Config): u64 { config.max_daily_limit }
public fun max_duration_ms(config: &Config): u64 { config.max_duration_ms }

fun assert_live(config: &Config) {
    assert!(config.version == VERSION, EWrongVersion);
    assert!(!config.paused, EPaused);
}

// === Tests ===

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) { init(ctx) }
