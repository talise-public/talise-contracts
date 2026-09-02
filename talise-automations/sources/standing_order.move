/// Talise automations — an on-chain, NON-CUSTODIAL standing order ("rule").
///
/// A "rule" like *"pay rent $1,200 on the 1st"* or *"send mum $50 every week"*
/// is a `StandingOrder<T>`: a shared object that custodies the rule's pot as a
/// `Balance<T>` and the schedule. `execute_due` is PERMISSIONLESS — ANYONE may
/// call it once an interval comes due (the owner's own app, the recipient, a
/// public keeper). It releases exactly `amount_per` to the **hardwired**
/// `recipient` (set by the owner at creation) and advances the cursor. The
/// caller can NEVER send elsewhere, never more than the schedule allows, never
/// before `next_due_ms`, and never touch funds the owner hasn't deposited — the
/// contract itself is the guarantee, so no privileged scheduler key exists.
///
/// The owner keeps full control: `pause` / `resume`, `top_up` (add funds), and
/// `cancel` (stop + refund the entire remaining pot). When the pot can't cover
/// the next release the order simply idles until topped up or cancelled — funds
/// are never stranded (cancel always refunds the remainder).
///
/// Release is Clock-gated on `next_due_ms` and generalized from a fixed tranche
/// count to an open-ended schedule. The registry keeps only a global admin pause
/// (a circuit-breaker); `execute_due` needs no allowlist because the caller has
/// zero discretion over destination or amount.
///
/// READ THIS BEFORE TRUSTING `add_worker`: the registry's worker list is
/// VESTIGIAL. It survives only because a published struct's layout is frozen,
/// and `execute_due` has never consulted it. Releases are NOT allowlisted.
/// An operator who assumes a worker gate exists will mis-model this package.
///
/// A missed schedule is SKIPPED, never banked: see the clamp in `execute_due`.
///
/// GENERIC over `T` (USDsui in production) — the coin type is a phantom param,
/// so this package carries no dependency on the coin's defining package.
module talise_automations::standing_order;

use sui::{
    balance::{Self, Balance},
    clock::Clock,
    coin::{Self, Coin},
    event,
};

// ───────────────────────────────────────────────────────────────────
// Errors

const ERegistryPaused: u64 = 401;
const ENotOwner: u64 = 402;
const EPaused: u64 = 403;
const ECancelled: u64 = 404;
const EBadSchedule: u64 = 405;
const ENotDue: u64 = 406;
const EInsufficientPot: u64 = 407;
const EZeroAmount: u64 = 408;
const EWorkerExists: u64 = 409;
const EWorkerMissing: u64 = 410;
const ESelfPay: u64 = 411;
// Appended after the mainnet publish. The codes above are a published interface:
// APPEND ONLY, never renumber, never repurpose a retired meaning.
const EIntervalOutOfRange: u64 = 412;
const EFirstDueInPast: u64 = 413;
const EFirstDueTooFar: u64 = 414;
const ENoOpPause: u64 = 415;

// ───────────────────────────────────────────────────────────────────
// Schedule bounds
//
// `interval_ms` was only ever checked `> 0`. That admits a 1ms cadence — a pot
// emptied in one block by a caller that simply keeps calling `execute_due` —
// and, at the other end, an interval so large that advancing the cursor
// overflows u64 and aborts every future release, bricking an order that still
// holds the owner's money. The window below is what the app can actually
// express: `web/lib/money-rules.ts` floors a schedule at one minute and its
// longest cadence is monthly.

/// Shortest cadence a rule may run at (mirrors off-chain `MIN_INTERVAL_MINUTES`).
const MIN_INTERVAL_MS: u64 = 60_000;
/// Longest cadence a rule may run at — one leap year, well clear of monthly.
const MAX_INTERVAL_MS: u64 = 366 * 24 * 3_600_000;
/// How far past `now` a first release may be scheduled. A cursor further out
/// than this is a units mistake (seconds passed as ms, a stray digit), not a
/// schedule, and would silently park the pot for longer than the product exists.
const MAX_FIRST_DUE_HORIZON_MS: u64 = 10 * 366 * 24 * 3_600_000;
/// Saturation ceiling for the due cursor, so advancing it can never abort.
const U64_MAX: u64 = 18_446_744_073_709_551_615;

// ───────────────────────────────────────────────────────────────────
// Objects

/// Singleton shared registry — the global admin pause (a circuit-breaker).
///
/// SECURITY INVARIANT: `init` is the ONLY constructor, so exactly one registry
/// exists and `execute_due`'s `!registry.paused` check is a real global gate.
/// The check binds to whichever registry the caller passes, and `StandingOrder`
/// cannot record which one it belongs to (its layout is published and frozen).
/// Any future upgrade that shares a SECOND `AutomationRegistry` therefore hands
/// every caller an unpaused registry and disables the circuit-breaker for every
/// order at once. Do not add such a function; see `execute_due`.
public struct AutomationRegistry has key {
    id: UID,
    /// VESTIGIAL — set at `init` and read by nothing. Governance is the
    /// `AutomationAdminCap`, not this address. Kept because a published
    /// struct's layout is frozen under the `compatible` upgrade policy.
    admin: address,
    /// VESTIGIAL — written by `add_worker`/`remove_worker` and read by nothing.
    /// `execute_due` is permissionless BY DESIGN and never consults this list,
    /// so registering or removing a worker changes no authorization outcome.
    /// Kept only because the struct layout is frozen. See the module header.
    worker_addresses: vector<address>,
    paused: bool,
    orders_total: u64,
}

/// AdminCap minted to the publisher at bootstrap (governance).
public struct AutomationAdminCap has key, store { id: UID }

/// One shared object per rule. Holds the rule's undistributed pot as a
/// `Balance<T>`. `next_due_ms` is the cursor `execute_due` checks the Clock
/// against — the ONLY thing rate-limiting a permissionless caller, which is why
/// how it advances (`next_cursor_ms`) is load-bearing rather than bookkeeping.
public struct StandingOrder<phantom T> has key {
    id: UID,
    owner: address,
    recipient: address,
    pot: Balance<T>,
    amount_per: u64,
    interval_ms: u64,
    next_due_ms: u64,
    released_total: u64,
    releases_done: u64,
    paused: bool,
    cancelled: bool,
}

// ───────────────────────────────────────────────────────────────────
// Events

public struct OrderCreated has copy, drop {
    order_id: ID,
    owner: address,
    recipient: address,
    amount_per: u64,
    interval_ms: u64,
    first_due_ms: u64,
    funded: u64,
}
public struct OrderExecuted has copy, drop {
    order_id: ID,
    recipient: address,
    amount: u64,
    release_index: u64,
    ts_ms: u64,
}
public struct OrderToppedUp has copy, drop { order_id: ID, added: u64, pot: u64 }
public struct OrderPaused has copy, drop { order_id: ID }
public struct OrderResumed has copy, drop { order_id: ID }
public struct OrderCancelled has copy, drop { order_id: ID, refunded: u64, released_total: u64 }
public struct WorkerAdded has copy, drop { worker: address }
public struct WorkerRemoved has copy, drop { worker: address }
/// The global circuit-breaker moved. Emitted so an indexer can tell a quiet
/// day from an admin having stopped every user's automations — previously
/// `set_paused` left no on-chain record at all, and the only observable was
/// that releases silently stopped succeeding.
public struct RegistryPauseSet has copy, drop { paused: bool }

// ───────────────────────────────────────────────────────────────────
// Bootstrap

fun init(ctx: &mut TxContext) {
    let registry = AutomationRegistry {
        id: object::new(ctx),
        admin: ctx.sender(),
        worker_addresses: vector[],
        paused: false,
        orders_total: 0,
    };
    transfer::share_object(registry);
    transfer::public_transfer(AutomationAdminCap { id: object::new(ctx) }, ctx.sender());
}

// ───────────────────────────────────────────────────────────────────
// Admin (cap-gated)

/// VESTIGIAL, kept callable only because a published `public fun` cannot be
/// removed. Registering a worker grants NOTHING: `execute_due` is permissionless
/// and never reads `worker_addresses`. Do not treat this as an authorization.
public fun add_worker(registry: &mut AutomationRegistry, _cap: &AutomationAdminCap, worker: address) {
    assert!(!registry.worker_addresses.contains(&worker), EWorkerExists);
    registry.worker_addresses.push_back(worker);
    event::emit(WorkerAdded { worker });
}

/// VESTIGIAL — see `add_worker`. Removing a worker revokes nothing.
public fun remove_worker(registry: &mut AutomationRegistry, _cap: &AutomationAdminCap, worker: address) {
    let (found, i) = registry.worker_addresses.index_of(&worker);
    assert!(found, EWorkerMissing);
    registry.worker_addresses.remove(i);
    event::emit(WorkerRemoved { worker });
}

/// Flip the global circuit-breaker. This is the single most consequential
/// action in the package — it halts every user's automations at once — so it
/// must leave a record. A repeat write is REJECTED rather than absorbed, so
/// every emitted event is a real transition and an indexer can reconstruct the
/// exact windows in which releases were disabled.
public fun set_paused(registry: &mut AutomationRegistry, _cap: &AutomationAdminCap, paused: bool) {
    assert!(registry.paused != paused, ENoOpPause);

    registry.paused = paused;

    event::emit(RegistryPauseSet { paused });
}

// ───────────────────────────────────────────────────────────────────
// Create (owner-signed)

/// Create + fund a standing order and share it. `funds` is the initial pot
/// (may hold several releases' worth). The first release is due at
/// `first_due_ms` (the funding tx's sender becomes the immutable `owner`).
/// Returns the new order id; the server parses it from the tx's object changes.
///
/// SUPERSEDED BY `create_v2`. This entrypoint takes no `Clock`, so it cannot
/// tell a first-due cursor in the future from one in the past: `first_due_ms`
/// of 0 makes the pot due the instant the order is shared, and every client
/// call site should pass a clock instead. Kept callable because a published
/// `public fun` cannot be removed, and now bounded on `interval_ms` — the one
/// check it can still make without knowing the time.
public fun create<T>(
    registry: &mut AutomationRegistry,
    funds: Balance<T>,
    recipient: address,
    amount_per: u64,
    interval_ms: u64,
    first_due_ms: u64,
    ctx: &mut TxContext,
): ID {
    new_shared(registry, funds, recipient, amount_per, interval_ms, first_due_ms, ctx)
}

/// Create + fund a standing order against the Clock. Identical to `create`
/// except that the schedule is checked against real time: the first release
/// may not already be due when the order is shared, and may not sit further
/// out than `MAX_FIRST_DUE_HORIZON_MS`. Both bounds exist because the cursor is
/// the ONLY thing standing between a permissionless `execute_due` and the pot.
public fun create_v2<T>(
    registry: &mut AutomationRegistry,
    funds: Balance<T>,
    recipient: address,
    amount_per: u64,
    interval_ms: u64,
    first_due_ms: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    let now = clock.timestamp_ms();
    assert!(first_due_ms >= now, EFirstDueInPast);
    assert!(first_due_ms - now <= MAX_FIRST_DUE_HORIZON_MS, EFirstDueTooFar);

    new_shared(registry, funds, recipient, amount_per, interval_ms, first_due_ms, ctx)
}

// ───────────────────────────────────────────────────────────────────
// Execute (PERMISSIONLESS, Clock-gated)

/// Release one due payment. Callable by ANYONE — gated only on: registry not
/// paused, order active, now >= next_due_ms, and the pot can cover `amount_per`.
/// The ONLY destination is the hardwired `recipient` and the ONLY amount is the
/// owner-set `amount_per`, so the caller has zero discretion: triggering a due
/// release just executes what the owner already authorized. No scheduler key.
///
/// Advances the cursor one interval, clamped so a backlog can never be claimed
/// in a burst — see `next_cursor_ms`. At most ONE payment is releasable per
/// interval no matter how long the order sat paused or unattended.
///
/// The `registry` argument is trusted to be THE registry, because `init` is the
/// only constructor. If a future upgrade ever shares a second one, this pause
/// check becomes decorative for every order — see `AutomationRegistry`.
public fun execute_due<T>(
    registry: &AutomationRegistry,
    order: &mut StandingOrder<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(!registry.paused, ERegistryPaused);
    assert!(!order.cancelled, ECancelled);
    assert!(!order.paused, EPaused);
    let now = clock.timestamp_ms();
    assert!(now >= order.next_due_ms, ENotDue);
    assert!(balance::value(&order.pot) >= order.amount_per, EInsufficientPot);

    let amount = order.amount_per;
    let out = balance::split(&mut order.pot, amount);
    order.released_total = order.released_total + amount;
    order.releases_done = order.releases_done + 1;
    order.next_due_ms = next_cursor_ms(order.next_due_ms, order.interval_ms, now);

    transfer::public_transfer(coin::from_balance(out, ctx), order.recipient);
    event::emit(OrderExecuted {
        order_id: object::id(order),
        recipient: order.recipient,
        amount,
        release_index: order.releases_done,
        ts_ms: now,
    });
}

// ───────────────────────────────────────────────────────────────────
// Schedule math

/// Where the due cursor lands after a release at `now_ms`.
///
/// One interval on from the cursor, EXCEPT that a cursor still in the past is
/// re-armed to a full interval from `now_ms`. Missed periods are skipped, never
/// banked. `resume` does not re-arm the cursor, so a rule paused for twelve
/// weeks comes back with twelve intervals already elapsed — and `execute_due`
/// is permissionless, so without this clamp a single PTB could stack one call
/// per missed interval and empty the pot to the recipient in one block while
/// the app still shows "next payment in 7 days". `web/lib/money-rules.ts`
/// already re-arms on resume for exactly this reason; the guard belongs on this
/// side of the trust boundary, where nothing can route around it.
///
/// Saturating, not wrapping or aborting: an order carrying a pathological
/// `interval_ms` from before the schedule bounds existed must still be pausable
/// and cancellable rather than aborting on u64 overflow forever.
fun next_cursor_ms(cursor_ms: u64, interval_ms: u64, now_ms: u64): u64 {
    let advanced = saturating_add(cursor_ms, interval_ms);
    if (advanced <= now_ms) saturating_add(now_ms, interval_ms) else advanced
}

fun saturating_add(a: u64, b: u64): u64 {
    if (a > U64_MAX - b) U64_MAX else a + b
}

/// Shared by `create` and `create_v2`: everything that can be validated without
/// knowing the time. `first_due_ms` is trusted here — only `create_v2` can
/// check it, which is why `create` is superseded.
fun new_shared<T>(
    registry: &mut AutomationRegistry,
    funds: Balance<T>,
    recipient: address,
    amount_per: u64,
    interval_ms: u64,
    first_due_ms: u64,
    ctx: &mut TxContext,
): ID {
    assert!(amount_per > 0, EZeroAmount);
    // The zero case keeps its published code; the range is a new, appended one,
    // so an existing caller's abort for an existing bad input does not change.
    assert!(interval_ms > 0, EBadSchedule);
    assert!(
        interval_ms >= MIN_INTERVAL_MS && interval_ms <= MAX_INTERVAL_MS,
        EIntervalOutOfRange,
    );
    assert!(recipient != ctx.sender(), ESelfPay);
    // Must fund at least one release so the order can ever fire.
    assert!(balance::value(&funds) >= amount_per, EInsufficientPot);

    let funded = balance::value(&funds);
    let order = StandingOrder<T> {
        id: object::new(ctx),
        owner: ctx.sender(),
        recipient,
        pot: funds,
        amount_per,
        interval_ms,
        next_due_ms: first_due_ms,
        released_total: 0,
        releases_done: 0,
        paused: false,
        cancelled: false,
    };
    let oid = order.id.to_inner();
    registry.orders_total = registry.orders_total + 1;

    event::emit(OrderCreated {
        order_id: oid,
        owner: order.owner,
        recipient,
        amount_per,
        interval_ms,
        first_due_ms,
        funded,
    });
    transfer::share_object(order);

    oid
}

// ───────────────────────────────────────────────────────────────────
// Owner controls (owner-signed)

/// Add funds to the pot (keep the rule running).
public fun top_up<T>(order: &mut StandingOrder<T>, funds: Balance<T>, ctx: &TxContext) {
    assert!(ctx.sender() == order.owner, ENotOwner);
    assert!(!order.cancelled, ECancelled);
    let added = balance::value(&funds);
    balance::join(&mut order.pot, funds);
    event::emit(OrderToppedUp { order_id: object::id(order), added, pot: balance::value(&order.pot) });
}

public fun pause<T>(order: &mut StandingOrder<T>, ctx: &TxContext) {
    assert!(ctx.sender() == order.owner, ENotOwner);
    order.paused = true;
    event::emit(OrderPaused { order_id: object::id(order) });
}

/// Resume a paused rule. Deliberately does NOT re-arm `next_due_ms`: the
/// cursor stays where the pause left it, and `execute_due`'s clamp collapses
/// however many intervals elapsed into a single releasable payment. Re-arming
/// here would fix nothing on its own — the pre-clamp bytecode of this function
/// stays callable against the same shared orders forever.
public fun resume<T>(order: &mut StandingOrder<T>, ctx: &TxContext) {
    assert!(ctx.sender() == order.owner, ENotOwner);
    order.paused = false;
    event::emit(OrderResumed { order_id: object::id(order) });
}

/// Cancel the rule and refund the ENTIRE remaining pot to the owner. Returns the
/// refund coin (the caller routes it; the owner-gating means only the owner can
/// trigger this). Idempotent-safe: a cancelled order can't be cancelled again.
public fun cancel<T>(order: &mut StandingOrder<T>, ctx: &mut TxContext): Coin<T> {
    assert!(ctx.sender() == order.owner, ENotOwner);
    assert!(!order.cancelled, ECancelled);
    order.cancelled = true;
    let refunded = balance::value(&order.pot);
    let out = balance::withdraw_all(&mut order.pot);
    event::emit(OrderCancelled {
        order_id: object::id(order),
        refunded,
        released_total: order.released_total,
    });
    coin::from_balance(out, ctx)
}

// ───────────────────────────────────────────────────────────────────
// Read accessors

public fun owner<T>(o: &StandingOrder<T>): address { o.owner }
public fun recipient<T>(o: &StandingOrder<T>): address { o.recipient }
public fun pot_value<T>(o: &StandingOrder<T>): u64 { balance::value(&o.pot) }
public fun amount_per<T>(o: &StandingOrder<T>): u64 { o.amount_per }
public fun next_due_ms<T>(o: &StandingOrder<T>): u64 { o.next_due_ms }
public fun releases_done<T>(o: &StandingOrder<T>): u64 { o.releases_done }
public fun is_paused<T>(o: &StandingOrder<T>): bool { o.paused }
public fun is_cancelled<T>(o: &StandingOrder<T>): bool { o.cancelled }

// ───────────────────────────────────────────────────────────────────
// Test-only helpers

#[test_only]
use sui::{clock, sui::SUI, test_scenario as ts};

/// Every fixture runs on the shortest cadence the schedule bounds allow, so a
/// test that accidentally relies on a sub-minute interval fails loudly.
#[test_only]
const INTERVAL: u64 = 60_000;

#[test_only]
fun mint<T>(amount: u64): Balance<T> { balance::create_for_testing<T>(amount) }

/// Bootstrap the registry and share one order: `amount_per` 100, pot `funded`,
/// first release due one interval in.
#[test_only]
fun begin_with_order(owner: address, recipient: address, funded: u64): ts::Scenario {
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(owner);
    {
        let mut reg = sc.take_shared<AutomationRegistry>();
        create<SUI>(&mut reg, mint<SUI>(funded), recipient, 100, INTERVAL, INTERVAL, sc.ctx());
        ts::return_shared(reg);
    };
    sc
}

// ───────────────────────────────────────────────────────────────────
// Tests

#[test]
fun create_execute_topup_cancel() {
    let owner = @0x0;          // ts default sender for the funding tx
    let recipient = @0xBEEF;

    // owner creates + funds an order: 100/interval, fund 250 (2 releases + change)
    let mut sc = begin_with_order(owner, recipient, 250);

    // a STRANGER (not owner, not a worker) executes the first due release at the
    // first due instant — execute_due is permissionless; the contract still pays
    // only the hardwired recipient the hardwired amount.
    sc.next_tx(@0xCAFE);
    {
        let reg = sc.take_shared<AutomationRegistry>();
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, INTERVAL);
        execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
        assert!(releases_done(&order) == 1);
        assert!(pot_value(&order) == 150);
        // released exactly on time, so the cadence is preserved, not re-armed
        assert!(next_due_ms(&order) == 2 * INTERVAL);
        ts::return_shared(reg);
        ts::return_shared(order);
        clock::destroy_for_testing(clk);
    };
    // owner tops up, then cancels → refund the whole remaining pot
    sc.next_tx(owner);
    {
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        top_up<SUI>(&mut order, mint<SUI>(50), sc.ctx());
        let refund = cancel<SUI>(&mut order, sc.ctx());
        assert!(refund.value() == 200);
        assert!(is_cancelled(&order));
        transfer::public_transfer(refund, owner);
        ts::return_shared(order);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ENotDue)]
fun cannot_execute_before_due() {
    let mut sc = begin_with_order(@0x0, @0xBEEF, 250);

    // anyone tries half an interval early → ENotDue (the Clock gate holds even
    // though execute_due is permissionless)
    sc.next_tx(@0xCAFE);
    let reg = sc.take_shared<AutomationRegistry>();
    let mut order = sc.take_shared<StandingOrder<SUI>>();
    let mut clk = clock::create_for_testing(sc.ctx());
    clock::set_for_testing(&mut clk, INTERVAL / 2);
    execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
    abort
}

#[test]
fun anyone_can_execute_when_due() {
    let recipient = @0xBEEF;
    let mut sc = begin_with_order(@0x0, recipient, 250);

    // @0xBAD is neither owner nor a registered worker, yet CAN trigger a due
    // release — the contract pays the hardwired recipient the hardwired amount.
    sc.next_tx(@0xBAD);
    {
        let reg = sc.take_shared<AutomationRegistry>();
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 2 * INTERVAL);
        execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
        assert!(releases_done(&order) == 1);
        assert!(pot_value(&order) == 150);
        assert!(recipient<SUI>(&order) == recipient);
        ts::return_shared(reg);
        ts::return_shared(order);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ENotOwner)]
fun stranger_cannot_cancel() {
    let mut sc = begin_with_order(@0x0, @0xBEEF, 250);

    sc.next_tx(@0xBAD);
    let mut order = sc.take_shared<StandingOrder<SUI>>();
    let refund = cancel<SUI>(&mut order, sc.ctx());
    transfer::public_transfer(refund, @0xBAD);
    abort
}

/// THE BACKLOG CLAMP. A rule paused across twelve intervals and then resumed
/// must release ONE payment, not twelve. `execute_due` is permissionless and
/// PTB-composable, so before the clamp a caller could stack one call per missed
/// interval and empty the pot to the recipient inside a single block while the
/// app still showed "next payment in 7 days". The pot here is funded for all
/// twelve releases, so only the clamp — never `EInsufficientPot` — can stop it.
#[test, expected_failure(abort_code = ENotDue)]
fun resumed_order_releases_one_payment_not_the_backlog() {
    let owner = @0x0;
    let mut sc = begin_with_order(owner, @0xBEEF, 1_200);

    sc.next_tx(owner);
    {
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        pause<SUI>(&mut order, sc.ctx());
        resume<SUI>(&mut order, sc.ctx());
        // resume leaves the cursor at the FIRST missed interval, by design
        assert!(next_due_ms(&order) == INTERVAL);
        assert!(!is_paused(&order));
        ts::return_shared(order);
    };

    // twelve intervals of wall clock have gone by while the rule was paused
    sc.next_tx(@0xCAFE);
    let reg = sc.take_shared<AutomationRegistry>();
    let mut order = sc.take_shared<StandingOrder<SUI>>();
    let mut clk = clock::create_for_testing(sc.ctx());
    clock::set_for_testing(&mut clk, 12 * INTERVAL);

    execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
    assert!(releases_done(&order) == 1);
    assert!(pot_value(&order) == 1_100);
    // the eleven missed periods are skipped, not banked
    assert!(next_due_ms(&order) == 13 * INTERVAL);

    // the second call in the SAME block: pre-clamp this passed the due check,
    // and so did the eleven after it
    execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
    abort
}

/// The clamp must not re-arm a rule that is merely running slightly late, or
/// every release would silently push the schedule further out.
#[test]
fun a_late_release_keeps_its_cadence() {
    let mut sc = begin_with_order(@0x0, @0xBEEF, 250);

    sc.next_tx(@0xCAFE);
    {
        let reg = sc.take_shared<AutomationRegistry>();
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, INTERVAL + (INTERVAL / 2));
        execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
        assert!(next_due_ms(&order) == 2 * INTERVAL);
        ts::return_shared(reg);
        ts::return_shared(order);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

#[test]
fun create_v2_accepts_a_future_cursor_and_the_order_runs() {
    let owner = @0x0;
    let recipient = @0xBEEF;
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(owner);
    {
        let mut reg = sc.take_shared<AutomationRegistry>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, INTERVAL);
        create_v2<SUI>(&mut reg, mint<SUI>(250), recipient, 100, INTERVAL, 2 * INTERVAL, &clk, sc.ctx());
        ts::return_shared(reg);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(@0xCAFE);
    {
        let reg = sc.take_shared<AutomationRegistry>();
        let mut order = sc.take_shared<StandingOrder<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 2 * INTERVAL);
        execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
        assert!(releases_done(&order) == 1);
        ts::return_shared(reg);
        ts::return_shared(order);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

/// `first_due_ms = 0` is what makes the whole pot drainable the instant the
/// order is shared. `create` cannot see it; `create_v2` can.
#[test, expected_failure(abort_code = EFirstDueInPast)]
fun create_v2_rejects_a_cursor_already_due() {
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(@0x0);
    let mut reg = sc.take_shared<AutomationRegistry>();
    let mut clk = clock::create_for_testing(sc.ctx());
    clock::set_for_testing(&mut clk, INTERVAL);
    create_v2<SUI>(&mut reg, mint<SUI>(250), @0xBEEF, 100, INTERVAL, 0, &clk, sc.ctx());
    abort
}

#[test, expected_failure(abort_code = EFirstDueTooFar)]
fun create_v2_rejects_a_cursor_beyond_the_horizon() {
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(@0x0);
    let mut reg = sc.take_shared<AutomationRegistry>();
    let mut clk = clock::create_for_testing(sc.ctx());
    clock::set_for_testing(&mut clk, INTERVAL);
    let too_far = INTERVAL + MAX_FIRST_DUE_HORIZON_MS + 1;
    create_v2<SUI>(&mut reg, mint<SUI>(250), @0xBEEF, 100, INTERVAL, too_far, &clk, sc.ctx());
    abort
}

/// A 1ms cadence is a pot emptied in one block by a caller that keeps calling.
#[test, expected_failure(abort_code = EIntervalOutOfRange)]
fun create_rejects_a_sub_minute_cadence() {
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(@0x0);
    let mut reg = sc.take_shared<AutomationRegistry>();
    create<SUI>(&mut reg, mint<SUI>(250), @0xBEEF, 100, 1, INTERVAL, sc.ctx());
    abort
}

/// An interval this large used to overflow the cursor on the first release and
/// abort every release after it, bricking an order that still held funds.
#[test, expected_failure(abort_code = EIntervalOutOfRange)]
fun create_rejects_an_interval_that_would_overflow_the_cursor() {
    let mut sc = ts::begin(@0xA);
    { init(sc.ctx()); };

    sc.next_tx(@0x0);
    let mut reg = sc.take_shared<AutomationRegistry>();
    create<SUI>(&mut reg, mint<SUI>(250), @0xBEEF, 100, U64_MAX, INTERVAL, sc.ctx());
    abort
}

/// An order created before the bounds existed can still carry a cursor that
/// cannot advance. It must saturate, not abort, so the owner can still cancel
/// and get the pot back.
#[test]
fun the_cursor_saturates_instead_of_overflowing() {
    assert!(next_cursor_ms(U64_MAX - 1, 10, 0) == U64_MAX);
    assert!(next_cursor_ms(0, U64_MAX, U64_MAX) == U64_MAX);
}

/// The global circuit-breaker must be observable and must actually stop
/// releases. It takes precedence over every other guard in `execute_due`.
#[test, expected_failure(abort_code = ERegistryPaused)]
fun a_paused_registry_stops_every_release() {
    let admin = @0xA;
    let mut sc = begin_with_order(@0x0, @0xBEEF, 250);

    sc.next_tx(admin);
    {
        let mut reg = sc.take_shared<AutomationRegistry>();
        let cap = sc.take_from_sender<AutomationAdminCap>();
        set_paused(&mut reg, &cap, true);
        sc.return_to_sender(cap);
        ts::return_shared(reg);
    };
    sc.next_tx(@0xCAFE);
    let reg = sc.take_shared<AutomationRegistry>();
    let mut order = sc.take_shared<StandingOrder<SUI>>();
    let mut clk = clock::create_for_testing(sc.ctx());
    clock::set_for_testing(&mut clk, INTERVAL);
    execute_due<SUI>(&reg, &mut order, &clk, sc.ctx());
    abort
}

/// A repeat write would emit an event describing a transition that never
/// happened, so it is rejected outright.
#[test, expected_failure(abort_code = ENoOpPause)]
fun set_paused_rejects_a_no_op_write() {
    let admin = @0xA;
    let mut sc = ts::begin(admin);
    { init(sc.ctx()); };

    sc.next_tx(admin);
    let mut reg = sc.take_shared<AutomationRegistry>();
    let cap = sc.take_from_sender<AutomationAdminCap>();
    set_paused(&mut reg, &cap, false);   // already false at bootstrap
    abort
}
