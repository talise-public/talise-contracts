/// Streams: pay someone over time.
///
/// A sender locks the whole amount in a shared `Stream<T>`. The schedule is
/// `num_tranches` payments, one every `interval_ms`, the first due at
/// `start_ms`; the last payment carries the remainder so the payments add up
/// to exactly what was locked. The Sui `Clock` decides how many payments are
/// due. Nothing has to sign for a payment: `claim_accrued` is permissionless
/// and can only send what is due to the stream's fixed recipient.
///
/// What each party can rely on:
///   * Recipient: every payment that has come due is theirs. The sender can
///     stop future payments (pause, cancel) but can never take back a payment
///     that is already due, and can never stop the recipient collecting one.
///   * Sender: money that is not yet due can only go back to them, through
///     `cancel`, and `cancel` works whatever happens to the recipient. If the
///     coin's issuer has frozen the recipient (USDsui is a regulated coin), the
///     sender is still refunded and the recipient's earned part waits in the
///     stream until they can receive it.
///   * Talise: holds no key over any stream. The `StreamAdminCap` can only stop
///     NEW streams from being created; it cannot touch existing ones.
///
/// Pause stops the clock for that stream. Time spent paused earns the
/// recipient nothing; on resume the remaining schedule shifts later by the
/// paused time. Payments due before the pause stay collectable while paused.
/// Cancel stops the clock for good.
///
/// Not covered: while the issuer has a global pause on the coin, nobody can
/// receive it, so payouts and cancels abort until the pause lifts. Nothing is
/// lost; it all waits in the stream.
///
/// Generic over the coin type `T`; Talise uses USDsui. Fresh lineage, see
/// Move.toml for why this is not an upgrade of talise_pay.
module talise_stream::stream;

use sui::{balance::Balance, clock::Clock, coin, deny_list::DenyList, event};

// === Errors ===
// Numbering carries over from talise_pay::stream where the meaning is the
// same, so client error maps stay correct. 202, 204, 207, 209 and 210 belong
// to that package's worker and old pause paths and are not reused.

const EZeroAmount: u64 = 200;
const EBadSchedule: u64 = 201;
const ERegistryPaused: u64 = 203;
const ECancelled: u64 = 205;
const EStreamComplete: u64 = 206;
const ENotSender: u64 = 208;
const ETooManyTranches: u64 = 212;
const EZeroRecipient: u64 = 213;
const ENoOpTransition: u64 = 214;
const EStartTooFar: u64 = 215;
const EIntervalTooLong: u64 = 216;

// === Bounds ===

/// Most payments one stream can have. Payout cost no longer depends on it
/// (a claim is constant work), but it keeps schedules within what any client
/// shows and keeps every due-time far inside u64.
const MAX_TRANCHES: u64 = 1000;
/// Longest gap between two payments: 366 days.
const MAX_INTERVAL_MS: u64 = 31_622_400_000;
/// Latest a stream may start: 366 days after it is created.
const MAX_START_DELAY_MS: u64 = 31_622_400_000;

// === Objects ===

/// One shared registry, created at publish. Its only job is the kill switch
/// for new streams.
public struct StreamRegistry has key {
    id: UID,
    paused: bool,
}

/// Can pause and unpause the creation of new streams. Nothing else.
public struct StreamAdminCap has key, store { id: UID }

/// One shared object per stream. `escrow` holds whatever has not been paid out
/// or refunded. Invariant: `released_amount == paid_through(tranches_done)` and
/// `total_amount == released_amount + escrow + refunded`. Refunded is nonzero
/// only after `cancel`, which leaves in the escrow exactly the recipient's
/// earned-but-unpaid part (normally zero, see `cancel`).
public struct Stream<phantom T> has key {
    id: UID,
    sender: address,
    recipient: address,
    escrow: Balance<T>,
    total_amount: u64,
    released_amount: u64,
    tranche_amount: u64,
    num_tranches: u64,
    tranches_done: u64,
    /// When the first payment is due. Moves later by the paused time on resume.
    start_ms: u64,
    interval_ms: u64,
    paused: bool,
    /// Clock time the stream was paused or cancelled; 0 while it runs. The
    /// schedule reads its clock as stopped here.
    stopped_at_ms: u64,
    cancelled: bool,
}

// === Events ===

public struct StreamCreated has copy, drop {
    stream_id: ID,
    sender: address,
    recipient: address,
    total: u64,
    tranche_amount: u64,
    num_tranches: u64,
    start_ms: u64,
    interval_ms: u64,
}

/// One per payout, however many payments it covers: payments
/// `from_tranche + 1 ..= tranches_done` went to `recipient` as one coin.
public struct TranchesReleased has copy, drop {
    stream_id: ID,
    recipient: address,
    amount: u64,
    from_tranche: u64,
    tranches_done: u64,
    released_amount: u64,
    ts_ms: u64,
}

public struct StreamPaused has copy, drop {
    stream_id: ID,
    paused_at_ms: u64,
}

/// `start_ms` is the new first-payment time, `shift_ms` how far it moved.
public struct StreamResumed has copy, drop {
    stream_id: ID,
    shift_ms: u64,
    start_ms: u64,
}

/// `settled` went to the recipient in the cancel itself, `refunded` to the
/// sender, `released` is everything the recipient has had in total, and
/// `reserved` is earned money the recipient could not receive yet; it stays in
/// the stream for `claim_accrued`.
public struct StreamCancelled has copy, drop {
    stream_id: ID,
    settled: u64,
    refunded: u64,
    released: u64,
    reserved: u64,
}

public struct RegistryPauseChanged has copy, drop { paused: bool }

// === Publish ===

fun init(ctx: &mut TxContext) {
    transfer::share_object(StreamRegistry { id: object::new(ctx), paused: false });
    transfer::public_transfer(StreamAdminCap { id: object::new(ctx) }, ctx.sender());
}

// === Admin ===

/// Stop or allow new streams. Existing streams are unaffected either way:
/// claims, pauses, resumes and cancels never look at this flag, so it can
/// never trap money that is already locked.
public fun set_paused(registry: &mut StreamRegistry, _: &StreamAdminCap, paused: bool) {
    assert!(paused != registry.paused, ENoOpTransition);

    registry.paused = paused;

    event::emit(RegistryPauseChanged { paused });
}

// === Create ===

/// Lock `funds` and start a stream to `recipient`. The caller is the sender.
///
/// A `start_ms` in the past means "now": the schedule can never be backdated,
/// so a stream can't be created already finished, and the time it takes to
/// sign the transaction never makes it fail. The first payment is due at the
/// start; the last pays whatever `tranche_amount` payments leave over.
///
/// Takes the registry read-only, so creates never queue behind each other.
public fun create<T>(
    registry: &StreamRegistry,
    funds: Balance<T>,
    recipient: address,
    tranche_amount: u64,
    num_tranches: u64,
    start_ms: u64,
    interval_ms: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    assert!(!registry.paused, ERegistryPaused);
    // Nothing can ever sign for @0x0: a stream there burns money one payment
    // at a time.
    assert!(recipient != @0x0, EZeroRecipient);
    assert!(num_tranches > 0, EBadSchedule);
    assert!(num_tranches <= MAX_TRANCHES, ETooManyTranches);
    assert!(tranche_amount > 0, EBadSchedule);
    assert!(interval_ms > 0, EBadSchedule);
    assert!(interval_ms <= MAX_INTERVAL_MS, EIntervalTooLong);
    let now = clock.timestamp_ms();
    assert!(start_ms <= now + MAX_START_DELAY_MS, EStartTooFar);

    let total = funds.value();
    assert!(total > 0, EZeroAmount);
    // The first (num_tranches - 1) payments are `tranche_amount` each and must
    // leave a non-zero last payment: (n - 1) * t < total. Dividing instead of
    // multiplying keeps it overflow-free: (n - 1) * t <= total - 1  <=>
    // (n - 1) <= (total - 1) / t, for t > 0 and total > 0. With every payment
    // non-zero, each payout and each cancel refund moves real money.
    assert!(num_tranches - 1 <= (total - 1) / tranche_amount, EBadSchedule);

    let start_ms = start_ms.max(now);
    let sender = ctx.sender();
    let stream = Stream<T> {
        id: object::new(ctx),
        sender,
        recipient,
        escrow: funds,
        total_amount: total,
        released_amount: 0,
        tranche_amount,
        num_tranches,
        tranches_done: 0,
        start_ms,
        interval_ms,
        paused: false,
        stopped_at_ms: 0,
        cancelled: false,
    };
    let stream_id = object::id(&stream);

    event::emit(StreamCreated {
        stream_id,
        sender,
        recipient,
        total,
        tranche_amount,
        num_tranches,
        start_ms,
        interval_ms,
    });

    transfer::share_object(stream);
    stream_id
}

// === Payouts ===

/// Pay the recipient every payment that is due and not yet paid, as one coin.
/// Anyone may call it; the money can only go to `stream.recipient`. Paused
/// streams pay what came due before the pause, cancelled ones what was earned
/// before the cancel and not yet paid. A call with nothing due changes nothing
/// and emits nothing, so either party's app can fire it freely.
public fun claim_accrued<T>(stream: &mut Stream<T>, clock: &Clock, ctx: &mut TxContext) {
    stream.settle(clock.timestamp_ms(), ctx);
}

// === Sender controls ===

/// Stop the clock. Payments already due stay collectable.
public fun pause<T>(stream: &mut Stream<T>, clock: &Clock, ctx: &mut TxContext) {
    assert!(!stream.cancelled, ECancelled);
    assert!(ctx.sender() == stream.sender, ENotSender);
    assert!(!stream.paused, ENoOpTransition);
    let now = clock.timestamp_ms();
    // Every payment is already due: there is nothing left to hold back.
    assert!(stream.due_tranches(now) < stream.num_tranches, EStreamComplete);

    stream.paused = true;
    stream.stopped_at_ms = now;

    event::emit(StreamPaused { stream_id: object::id(stream), paused_at_ms: now });
}

/// Restart the clock. The rest of the schedule moves later by the paused time
/// that overlapped it, so the recipient is paid for running time only. A pause
/// that ended before the start moves nothing.
public fun resume<T>(stream: &mut Stream<T>, clock: &Clock, ctx: &mut TxContext) {
    assert!(!stream.cancelled, ECancelled);
    assert!(ctx.sender() == stream.sender, ENotSender);
    assert!(stream.paused, ENoOpTransition);
    let now = clock.timestamp_ms();
    let stopped_from = stream.stopped_at_ms.max(stream.start_ms);
    // The Clock never runs backwards on chain; the floor also covers a pause
    // that ended before the schedule began.
    let shift_ms = if (now > stopped_from) { now - stopped_from } else { 0 };
    let start_ms = stream.start_ms + shift_ms;

    stream.start_ms = start_ms;
    stream.paused = false;
    stream.stopped_at_ms = 0;

    event::emit(StreamResumed { stream_id: object::id(stream), shift_ms, start_ms });
}

/// End the stream early. The clock stops for good at the cancel (or at the
/// pause, if paused). Everything not yet earned goes back to the sender. What
/// the recipient has earned and not been paid goes to them in the same step
/// when they can receive the coin; if the issuer has frozen them, it stays in
/// the stream for a later `claim_accrued`, so the sender's refund never
/// depends on the recipient. `deny_list` is the shared `0x403`.
///
/// A stream whose every payment is already due cannot be cancelled, since
/// nothing would come back; collect it with `claim_accrued`.
public fun cancel<T>(
    stream: &mut Stream<T>,
    deny_list: &DenyList,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(!stream.cancelled, ECancelled);
    assert!(ctx.sender() == stream.sender, ENotSender);
    let now = clock.timestamp_ms();
    let due = stream.due_tranches(now);
    assert!(due < stream.num_tranches, EStreamComplete);

    // Not every payment is due and every payment is non-zero, so the refund
    // is non-zero too.
    let refunded = stream.total_amount - stream.paid_through(due);
    let pay_recipient = can_receive<T>(deny_list, stream.recipient, ctx);

    if (!stream.paused) stream.stopped_at_ms = now;
    stream.cancelled = true;
    let refund = stream.escrow.split(refunded);
    let settled = if (pay_recipient) stream.settle(now, ctx) else 0;
    transfer::public_transfer(coin::from_balance(refund, ctx), stream.sender);

    event::emit(StreamCancelled {
        stream_id: object::id(stream),
        settled,
        refunded,
        released: stream.released_amount,
        reserved: stream.escrow.value(),
    });
}

// === Views ===

/// What a `claim_accrued` now would pay.
public fun claimable<T>(stream: &Stream<T>, clock: &Clock): u64 {
    let due = stream.due_tranches(clock.timestamp_ms());
    if (due <= stream.tranches_done) return 0;
    stream.paid_through(due) - stream.released_amount
}

public fun sender<T>(stream: &Stream<T>): address { stream.sender }

public fun recipient<T>(stream: &Stream<T>): address { stream.recipient }

public fun tranches_done<T>(stream: &Stream<T>): u64 { stream.tranches_done }

public fun released_amount<T>(stream: &Stream<T>): u64 { stream.released_amount }

public fun escrow_value<T>(stream: &Stream<T>): u64 { stream.escrow.value() }

public fun start_ms<T>(stream: &Stream<T>): u64 { stream.start_ms }

public fun is_paused<T>(stream: &Stream<T>): bool { stream.paused }

public fun is_cancelled<T>(stream: &Stream<T>): bool { stream.cancelled }

public fun registry_paused(registry: &StreamRegistry): bool { registry.paused }

// === Internals ===

/// Pay out everything due at `now` (the stopped clock when paused). Returns the
/// amount paid; zero changes nothing. Constant work: no loop over payments.
fun settle<T>(stream: &mut Stream<T>, now: u64, ctx: &mut TxContext): u64 {
    let due = stream.due_tranches(now);
    let from_tranche = stream.tranches_done;
    if (due <= from_tranche) return 0;

    let released_amount = stream.paid_through(due);
    // Every payment is non-zero (`create`), so `amount > 0` here.
    let amount = released_amount - stream.released_amount;

    stream.tranches_done = due;
    stream.released_amount = released_amount;
    let payout = stream.escrow.split(amount);
    transfer::public_transfer(coin::from_balance(payout, ctx), stream.recipient);

    event::emit(TranchesReleased {
        stream_id: object::id(stream),
        recipient: stream.recipient,
        amount,
        from_tranche,
        tranches_done: due,
        released_amount,
        ts_ms: now,
    });
    amount
}

/// How many payments are due by `now`. A paused or cancelled stream reads its
/// clock as stopped at `stopped_at_ms`. The first payment is due at `start_ms`.
fun due_tranches<T>(stream: &Stream<T>, now: u64): u64 {
    let at = if (stream.paused || stream.cancelled) { stream.stopped_at_ms } else { now };
    if (at < stream.start_ms) return 0;
    let intervals_passed = (at - stream.start_ms) / stream.interval_ms;
    // Compare before adding one so a huge gap can't overflow.
    if (intervals_passed >= stream.num_tranches) stream.num_tranches
    else intervals_passed + 1
}

/// Total paid once `tranches` payments are out. The last payment carries the
/// remainder, so all of them add up to exactly `total_amount`. `create`
/// guarantees `(num_tranches - 1) * tranche_amount <= total_amount`, so the
/// product here never overflows.
fun paid_through<T>(stream: &Stream<T>, tranches: u64): u64 {
    if (tranches >= stream.num_tranches) stream.total_amount
    else tranches * stream.tranche_amount
}

/// Whether a coin sent to `addr` now would land. Always true for coins with
/// no deny list.
fun can_receive<T>(deny_list: &DenyList, addr: address, ctx: &TxContext): bool {
    !coin::deny_list_v2_is_global_pause_enabled_current_epoch<T>(deny_list, ctx)
        && !coin::deny_list_v2_contains_current_epoch<T>(deny_list, addr, ctx)
}

// === Test-only ===

#[test_only]
public fun init_for_testing(ctx: &mut TxContext) { init(ctx) }
