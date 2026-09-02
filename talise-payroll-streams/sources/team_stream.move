/// Talise team payroll streams — an on-chain, NON-CUSTODIAL payroll stream.
///
/// "Pay these 5 people an equal share every week for 12 weeks" is a
/// `TeamStream<T>`: a shared object that custodies the WHOLE pot as a
/// `Balance<T>` plus a schedule fixed at funding time (roster, per-member share,
/// interval, tranche count). `release_due_tranche` is PERMISSIONLESS — ANYONE may
/// call it once an interval comes due (the creator's own app, a member, a public
/// keeper). It pays exactly `per_member` to each of the **hardwired** members and
/// advances the cursor by one interval. The caller can NEVER change the roster,
/// never pay more than the schedule allows, never fire before `next_due_ms`, and
/// never release more tranches than were funded — the contract itself is the
/// guarantee, so no privileged scheduler key and no cron exist.
///
/// Idempotent BY CONSTRUCTION: releasing tranche N advances both `tranches_done`
/// and `next_due_ms`, so a second call for the same tranche aborts (`ENotDue`,
/// or `EExhausted` past the last one). That replaces the server-side atomic DB
/// claim the escrow model needed.
///
/// VESTING. Because releasing is permissionless it is also VOLUNTARY — a tranche
/// can sit due for days with no volunteer — so "unreleased" must never mean
/// "unearned". `cancel_v2` settles against the Clock: it refunds only the
/// tranches that have not come due and leaves the vested ones in the pot, still
/// payable by anyone. `cancel` (v1, no `Clock`) cannot make that distinction and
/// takes both; it is retained for compatibility only.
///
/// SPLIT + DUST. At funding: `tranche = funded / num_tranches`, then
/// `per_member = tranche / member_count`, and each release moves exactly
/// `tranche_total = per_member * member_count` out of the pot. Both divisions
/// truncate, so `dust = funded - tranche_total * num_tranches` is never promised
/// to anyone: it simply stays in the pot and the creator reclaims it with
/// `cancel` / `cancel_v2` (which double as the post-completion sweep).
/// The two truncations leave `dust = (funded % num_tranches) + r * num_tranches`
/// where `r < member_count` is the second remainder, so the hard bound is
/// `num_tranches * member_count - 1` — up to 18_249 micro-units at the 365x50
/// maximum, NOT "a few". It is still bounded, still unpromised, and still
/// reclaimable, but it is real money and the creator should be shown it.
/// A member is never paid a rounded-up share, and the pot can never be over-drawn.
///
/// The roster is resolved + compliance-screened by Talise's server prepare BEFORE
/// the creator signs `create`; from then on the addresses are immutable, which is
/// precisely why the release can safely be permissionless. Deliberately dependency
/// free (no cross-package screening at release time — a later-denylisted member
/// must not be able to brick a funded payroll; the creator can always cancel).
///
/// GENERIC over `T` (USDsui in production) — the coin type is a phantom param, so
/// this package carries no dependency on the coin's defining package.
module talise_payroll_streams::team_stream;

use sui::{
    balance::{Self, Balance},
    clock::Clock,
    coin::{Self, Coin},
    event,
};

// ───────────────────────────────────────────────────────────────────
// Errors (870-block: talise::batch_pay owns 760, talise_payroll 800,
// talise_automations 400)

const ERegistryPaused: u64 = 870;
const ENotCreator: u64 = 871;
const ECancelled: u64 = 872;
const EBadSchedule: u64 = 873;
const ENotDue: u64 = 874;
const EExhausted: u64 = 875;
const EInsufficientPot: u64 = 876;
const ENoMembers: u64 = 877;
const ETooManyMembers: u64 = 878;
const EShareTooSmall: u64 = 879;
const EDuplicateMember: u64 = 880;
const ESelfMember: u64 = 881;
// Appended after the mainnet publish of v1 (0xcff874…). Numbers are never
// reused and never renumbered — an indexer that has already seen 870..881 keeps
// reading them with the same meaning.
const EZeroMember: u64 = 882;
const EFirstDueInPast: u64 = 883;
const EIntervalOutOfRange: u64 = 884;
const ENoOpPause: u64 = 885;
const ENotTerminal: u64 = 886;

/// One release pays every member in a single transaction, so the roster is
/// bounded by the per-tx object limit. 50 matches the server-side cap.
const MAX_MEMBERS: u64 = 50;
/// A year of daily payouts. Bounds the schedule so `tranche` can't be dust.
const MAX_TRANCHES: u64 = 365;
/// Floor on `interval_ms` in `create_v2`. No payroll cadence is sub-hourly, and
/// the floor is what catches a seconds-for-milliseconds slip in the prepare
/// service: a weekly schedule mis-sent as `604_800` would otherwise be a
/// ten-minute cadence and pay out a year of tranches in an afternoon.
const MIN_INTERVAL_MS: u64 = 3_600_000;
/// Ceiling on `interval_ms` in `create_v2` — one year. Beyond the sanity bound
/// this is what makes `next_due_ms + interval_ms` (release) provably
/// non-wrapping: `MAX_TRANCHES * MAX_INTERVAL_MS` is ~1.15e13 ms, so even from a
/// far-future `first_due_ms` the cursor stays ~six orders of magnitude below
/// `u64::MAX`. A wrapped cursor would strand every remaining tranche forever.
const MAX_INTERVAL_MS: u64 = 31_536_000_000;

// ───────────────────────────────────────────────────────────────────
// Objects

/// Singleton shared registry — a global pause (circuit-breaker) plus a counter.
/// It holds NO worker allowlist: `release_due_tranche` needs none, because the
/// caller has zero discretion over destination or amount.
public struct TeamStreamRegistry has key {
    id: UID,
    /// VESTIGIAL — written once at bootstrap, read by nothing. Authority over the
    /// circuit-breaker is the transferable `TeamStreamAdminCap` and ONLY that cap,
    /// so this address is not "who controls the pause": it is merely whoever
    /// published the package. Do not treat it as an access-control record. It
    /// cannot be removed (a published struct's fields are frozen under the
    /// `compatible` upgrade policy); the cap's live holder is discoverable from
    /// the object's current owner in native object data.
    admin: address,
    paused: bool,
    streams_total: u64,
}

/// AdminCap minted to the publisher at bootstrap (governance).
public struct TeamStreamAdminCap has key, store { id: UID }

/// One shared object per payroll stream. Holds the entire undistributed pot as a
/// `Balance<T>`; `next_due_ms` is the cursor the permissionless release checks
/// against the Clock. `key` only (no `store`): a stream can't be wrapped away.
public struct TeamStream<phantom T> has key {
    id: UID,
    creator: address,
    /// Immutable roster, fixed at funding. Deduped, never the creator.
    members: vector<address>,
    pot: Balance<T>,
    /// Exactly what each member receives per tranche.
    per_member: u64,
    /// Exactly what leaves the pot per tranche (`per_member * |members|`).
    tranche_total: u64,
    num_tranches: u64,
    tranches_done: u64,
    interval_ms: u64,
    next_due_ms: u64,
    released_total: u64,
    cancelled: bool,
}

// ───────────────────────────────────────────────────────────────────
// Events

public struct StreamCreated has copy, drop {
    stream_id: ID,
    creator: address,
    members: vector<address>,
    per_member: u64,
    tranche_total: u64,
    num_tranches: u64,
    interval_ms: u64,
    first_due_ms: u64,
    funded: u64,
    /// `funded - tranche_total * num_tranches` — the creator's reclaimable rounding
    /// remainder. Never payable to a member.
    dust: u64,
}

public struct TrancheReleased has copy, drop {
    stream_id: ID,
    /// 0-based; the Nth release can only ever happen once.
    tranche_index: u64,
    per_member: u64,
    total: u64,
    member_count: u64,
    /// Whoever fired it — the release is permissionless, this is for indexing only.
    caller: address,
    next_due_ms: u64,
    ts_ms: u64,
}

public struct StreamCancelled has copy, drop {
    stream_id: ID,
    refunded: u64,
    released_total: u64,
    tranches_done: u64,
}

/// The registry circuit-breaker flipped. Appended after v1 — the pause was the
/// package's ONLY privileged mutation and it emitted nothing, so the single most
/// consequential admin action was invisible to the event stream.
///
/// No registry id: `init` runs exactly once, so the registry is a typed
/// singleton and the payload type alone partitions the stream. No old value
/// either: `set_paused` now rejects no-ops, so `old == !paused` always. The
/// acting admin is the transaction sender in native event metadata.
public struct PauseSet has copy, drop {
    paused: bool,
}

/// A `cancel_v2` settlement. Appended after v1, because v1's `StreamCancelled`
/// cannot express the state this transition produces: the stream may still be
/// LIVE, holding exactly the already-vested tranches, with a schedule truncated
/// to `num_tranches`. Consumers of `StreamCancelled` must also index this type
/// or they will read a settled stream as untouched.
///
/// `reserved` is what stayed in the pot for the members; `refunded` is what went
/// back to the creator. `reserved + refunded` is the pre-call pot, so the split
/// is verifiable without reading object state, and `num_tranches` is the
/// post-transition schedule length (it only ever shrinks here).
public struct StreamSettled has copy, drop {
    stream_id: ID,
    refunded: u64,
    reserved: u64,
    /// Tranches already due at settlement time and still payable afterwards.
    due_tranches: u64,
    num_tranches: u64,
    tranches_done: u64,
    released_total: u64,
    cancelled: bool,
    ts_ms: u64,
}

// ───────────────────────────────────────────────────────────────────
// Bootstrap

fun init(ctx: &mut TxContext) {
    transfer::share_object(TeamStreamRegistry {
        id: object::new(ctx),
        admin: ctx.sender(),
        paused: false,
        streams_total: 0,
    });
    transfer::public_transfer(TeamStreamAdminCap { id: object::new(ctx) }, ctx.sender());
}

// ───────────────────────────────────────────────────────────────────
// Admin (cap-gated)

/// Global circuit-breaker. Blocks new streams AND new releases; it can never
/// touch a funded pot, and cancel stays open so a creator's refund is never held
/// hostage by a paused registry.
///
/// Pausing is SAFE FOR MEMBERS ONLY VIA `cancel_v2`: a pause suspends releases,
/// but `cancel_v2` refunds strictly the unvested remainder, so a pause can delay
/// vested pay and never confiscate it. (v1's `cancel` has no such settlement —
/// see its doc comment.)
///
/// Rejects a no-op write, so every `PauseSet` in the stream is a real transition
/// and an operator can never mistake a re-assert for a fresh incident.
public fun set_paused(registry: &mut TeamStreamRegistry, _cap: &TeamStreamAdminCap, paused: bool) {
    assert!(registry.paused != paused, ENoOpPause);
    registry.paused = paused;
    event::emit(PauseSet { paused });
}

// ───────────────────────────────────────────────────────────────────
// Create (creator-signed, Onara-sponsored)

/// Create + fund a team stream and share it. `funds` is the WHOLE pot: every
/// tranche the schedule promises is fully funded up front, so a release can only
/// ever fail on the Clock, never on solvency.
///
/// Asserts the roster is non-empty, within `MAX_MEMBERS`, deduped, free of the
/// zero address, and excludes the creator; the schedule is within bounds; and
/// each member's share is at least one micro-unit. Returns the new stream id (the
/// server parses it from the transaction's object changes).
///
/// UNVALIDATED SCHEDULE — prefer `create_v2`. This entry point takes no `Clock`,
/// so it cannot tell a `first_due_ms` in the future from one in 1970, and it
/// bounds `interval_ms` only at `> 0`. A seconds-for-milliseconds slip upstream
/// therefore produces a stream whose whole schedule is due immediately and can be
/// drained by one PTB. Kept callable for compatibility only.
public fun create<T>(
    registry: &mut TeamStreamRegistry,
    funds: Balance<T>,
    members: vector<address>,
    num_tranches: u64,
    interval_ms: u64,
    first_due_ms: u64,
    ctx: &mut TxContext,
): ID {
    assert!(interval_ms > 0, EBadSchedule);
    new_stream(registry, funds, members, num_tranches, interval_ms, first_due_ms, ctx)
}

/// Create + fund a team stream with a schedule validated against chain time.
///
/// Identical to `create` except that it takes the `Clock` and refuses a schedule
/// that could not have been meant: `first_due_ms` must not already be in the
/// past, and `interval_ms` must sit inside `[MIN_INTERVAL_MS, MAX_INTERVAL_MS]`.
/// Those three checks are what stand between a unit slip in the prepare service
/// and a year of payroll leaving the pot in a single transaction — and the upper
/// interval bound is also what keeps `next_due_ms + interval_ms` from wrapping
/// `u64` and stranding the rest of the schedule forever.
public fun create_v2<T>(
    registry: &mut TeamStreamRegistry,
    funds: Balance<T>,
    members: vector<address>,
    num_tranches: u64,
    interval_ms: u64,
    first_due_ms: u64,
    clock: &Clock,
    ctx: &mut TxContext,
): ID {
    // A schedule whose first tranche is already due is indistinguishable from a
    // unit slip, and it removes the one thing a creator can still act on: time.
    assert!(first_due_ms >= clock.timestamp_ms(), EFirstDueInPast);
    assert!(interval_ms >= MIN_INTERVAL_MS, EIntervalOutOfRange);
    assert!(interval_ms <= MAX_INTERVAL_MS, EIntervalOutOfRange);
    new_stream(registry, funds, members, num_tranches, interval_ms, first_due_ms, ctx)
}

/// Shared body of `create` and `create_v2`: roster hygiene, split arithmetic,
/// share, emit. Every schedule check that needs the `Clock` lives in the caller.
fun new_stream<T>(
    registry: &mut TeamStreamRegistry,
    funds: Balance<T>,
    members: vector<address>,
    num_tranches: u64,
    interval_ms: u64,
    first_due_ms: u64,
    ctx: &mut TxContext,
): ID {
    assert!(!registry.paused, ERegistryPaused);
    let n = members.length();
    assert!(n > 0, ENoMembers);
    assert!(n <= MAX_MEMBERS, ETooManyMembers);
    assert!(num_tranches > 0, EBadSchedule);
    assert!(num_tranches <= MAX_TRANCHES, EBadSchedule);

    // Roster hygiene: the zero address is a black hole — an unresolved handle
    // that defaults to @0x0 would burn `per_member` on EVERY tranche, with no
    // roster-repair path on an immutable roster and no way to recover the coins.
    // Paying the same address twice would silently double their share, and a
    // creator paying themselves is a no-op round trip.
    let creator = ctx.sender();
    let mut i = 0;
    while (i < n) {
        let a = members[i];
        assert!(a != @0x0, EZeroMember);
        assert!(a != creator, ESelfMember);
        let mut j = i + 1;
        while (j < n) {
            assert!(members[j] != a, EDuplicateMember);
            j = j + 1;
        };
        i = i + 1;
    };

    // Split arithmetic, both divisions truncating. `dust` is what neither the
    // schedule nor any member can claim; it stays in the pot for the creator.
    let funded = funds.value();
    let per_member = (funded / num_tranches) / n;
    assert!(per_member > 0, EShareTooSmall);
    let tranche_total = per_member * n;
    let obligation = tranche_total * num_tranches;
    // Holds by construction (floor(floor(F/k)/n)*n*k <= F); asserted anyway, so a
    // future edit to this arithmetic can never ship an under-funded stream.
    assert!(funded >= obligation, EInsufficientPot);

    let stream = TeamStream<T> {
        id: object::new(ctx),
        creator,
        members,
        pot: funds,
        per_member,
        tranche_total,
        num_tranches,
        tranches_done: 0,
        interval_ms,
        next_due_ms: first_due_ms,
        released_total: 0,
        cancelled: false,
    };
    let sid = object::id(&stream);
    registry.streams_total = registry.streams_total + 1;
    event::emit(StreamCreated {
        stream_id: sid,
        creator,
        members: stream.members,
        per_member,
        tranche_total,
        num_tranches,
        interval_ms,
        first_due_ms,
        funded,
        dust: funded - obligation,
    });
    transfer::share_object(stream);
    sid
}

// ───────────────────────────────────────────────────────────────────
// Release (PERMISSIONLESS, Clock-gated)

/// Release ONE due tranche: pays exactly `per_member` to every member, atomically.
/// Callable by ANYONE — gated only on: registry not paused, stream live, tranches
/// remaining, `now >= next_due_ms`, and a pot that covers the tranche. Advances
/// the cursor by exactly one interval so cadence never drifts.
///
/// Double-release is impossible: after this returns, tranche `index` is behind
/// both the counter and the Clock cursor, so calling again at the same timestamp
/// aborts `ENotDue` (and `EExhausted` once the last tranche is out). A backlog is
/// caught up by calling this repeatedly — each call releases exactly one tranche,
/// in order, never more than one interval's worth per call.
public fun release_due_tranche<T>(
    registry: &TeamStreamRegistry,
    stream: &mut TeamStream<T>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(!registry.paused, ERegistryPaused);
    assert!(!stream.cancelled, ECancelled);
    assert!(stream.tranches_done < stream.num_tranches, EExhausted);
    let now = clock.timestamp_ms();
    assert!(now >= stream.next_due_ms, ENotDue);
    assert!(stream.pot.value() >= stream.tranche_total, EInsufficientPot);

    // Advance the cursor BEFORE paying: any later abort rolls the whole
    // transaction back, and no path below can leave the cursor unadvanced.
    let index = stream.tranches_done;
    stream.tranches_done = index + 1;
    stream.next_due_ms = stream.next_due_ms + stream.interval_ms;
    stream.released_total = stream.released_total + stream.tranche_total;

    let per_member = stream.per_member;
    let n = stream.members.length();
    n.do!(|i| {
        let member = stream.members[i];
        let part = stream.pot.split(per_member);
        transfer::public_transfer(coin::from_balance(part, ctx), member);
    });

    event::emit(TrancheReleased {
        stream_id: object::id(stream),
        tranche_index: index,
        per_member,
        total: stream.tranche_total,
        member_count: n,
        caller: ctx.sender(),
        next_due_ms: stream.next_due_ms,
        ts_ms: now,
    });
}

// ───────────────────────────────────────────────────────────────────
// Creator controls (creator-signed)

/// Stop the stream and reclaim the ENTIRE remaining pot (unreleased tranches +
/// the rounding dust). Returns the refund coin, which the caller routes back to
/// the creator in the same PTB. Creator-only and once-only; after the final
/// tranche this is also the dust sweep, so nothing is ever stranded on chain.
///
/// CLAWS BACK VESTED PAY — use `cancel_v2` instead. This function takes no
/// `Clock`, so it cannot tell an unvested tranche from one whose due time has
/// already passed, and it withdraws both. Releases are permissionless, which
/// means they are also VOLUNTARY: nobody is obliged to fire one, so an employer
/// does not even have to win a race — they simply cancel before a volunteer
/// appears and keep money the schedule already owed. Combined with the registry
/// pause (which stops releases but never this call) it is a total loss for every
/// payee. Retained only because a published entry point cannot be withdrawn.
public fun cancel<T>(stream: &mut TeamStream<T>, ctx: &mut TxContext): Coin<T> {
    assert!(ctx.sender() == stream.creator, ENotCreator);
    assert!(!stream.cancelled, ECancelled);
    stream.cancelled = true;
    let refunded = stream.pot.value();
    let out = stream.pot.withdraw_all();
    event::emit(StreamCancelled {
        stream_id: object::id(stream),
        refunded,
        released_total: stream.released_total,
        tranches_done: stream.tranches_done,
    });
    coin::from_balance(out, ctx)
}

/// Stop the stream WITH VESTING SETTLEMENT: refund only the genuinely unvested
/// remainder and leave every already-due tranche behind, still payable.
///
/// Concretely, with `due = due_tranches(clock)`:
///   • `reserved  = tranche_total * due` stays in the pot;
///   • `refunded  = pot - reserved` (future tranches + the rounding dust) is
///     returned to the creator as a coin, exactly as `cancel` does;
///   • the schedule is TRUNCATED to `tranches_done + due`, which leaves
///     `remaining_obligation() == reserved == pot` — the conservation invariant
///     `pot >= tranche_total * (num_tranches - tranches_done)` holds with
///     equality, so the reserved tranches are provably still funded;
///   • the stream is marked `cancelled` ONLY when nothing was due (`due == 0`).
///     Otherwise it stays live so the ordinary permissionless
///     `release_due_tranche` can pay those tranches out; once they drain, the
///     creator calls this again (or `cancel`) to flip the flag and sweep the
///     zero remainder, then `destroy`.
///
/// Creator-only, and idempotent: calling it twice reserves the same tranches and
/// refunds 0 the second time. Deliberately NOT gated on the registry pause — a
/// pause must not hold a creator's unvested funds hostage, and it cannot cost a
/// member anything here, because what a pause suspends (releases) is exactly
/// what this call preserves.
public fun cancel_v2<T>(
    stream: &mut TeamStream<T>,
    clock: &Clock,
    ctx: &mut TxContext,
): Coin<T> {
    assert!(ctx.sender() == stream.creator, ENotCreator);
    assert!(!stream.cancelled, ECancelled);

    let due = stream.due_tranches(clock);
    let reserved = stream.tranche_total * due;
    // Holds by the funding invariant (the pot always covers every unreleased
    // tranche, and `due` is a subset of those); asserted so the subtraction below
    // can never underflow even if a future edit weakens the invariant.
    let pot = stream.pot.value();
    assert!(pot >= reserved, EInsufficientPot);
    let refunded = pot - reserved;

    if (due == 0) {
        stream.cancelled = true;
    } else {
        // Keep the stream releasable for exactly the vested tranches by shortening
        // the schedule to them. `tranches_done` is untouched, so `release_due_tranche`
        // keeps paying in order and stops of its own accord (`EExhausted`).
        stream.num_tranches = stream.tranches_done + due;
    };

    let out = stream.pot.split(refunded);
    event::emit(StreamSettled {
        stream_id: stream.id.to_inner(),
        refunded,
        reserved,
        due_tranches: due,
        num_tranches: stream.num_tranches,
        tranches_done: stream.tranches_done,
        released_total: stream.released_total,
        cancelled: stream.cancelled,
        ts_ms: clock.timestamp_ms(),
    });
    // Deliberate redundancy: a v1 consumer that only knows `StreamCancelled` still
    // sees the terminal transition on the one call that actually flips the flag.
    if (stream.cancelled) {
        event::emit(StreamCancelled {
            stream_id: stream.id.to_inner(),
            refunded,
            released_total: stream.released_total,
            tranches_done: stream.tranches_done,
        });
    };
    coin::from_balance(out, ctx)
}

/// Delete a finished stream and release its storage deposit. Creator-only (the
/// rebate follows the deleting transaction's gas payer, so this is the creator's
/// money, not a bounty for whoever notices first).
///
/// Only a genuinely terminal stream can be destroyed: `cancelled` is set and the
/// pot is empty, so no obligation and no balance can be deleted with it. Without
/// this, every completed payroll stayed on chain forever as a zero-value shared
/// object whose deposit nobody could recover.
///
/// No event: object deletion is already in the transaction's native effects, and
/// the stream's final accounting was published by `StreamCancelled`/`StreamSettled`.
public fun destroy<T>(stream: TeamStream<T>, ctx: &TxContext) {
    assert!(ctx.sender() == stream.creator, ENotCreator);
    assert!(stream.cancelled, ENotTerminal);
    assert!(stream.pot.value() == 0, ENotTerminal);

    let TeamStream {
        id,
        creator: _,
        members: _,
        pot,
        per_member: _,
        tranche_total: _,
        num_tranches: _,
        tranches_done: _,
        interval_ms: _,
        next_due_ms: _,
        released_total: _,
        cancelled: _,
    } = stream;
    pot.destroy_zero();
    id.delete();
}

// ───────────────────────────────────────────────────────────────────
// Read accessors

public fun creator<T>(s: &TeamStream<T>): address { s.creator }
public fun member_count<T>(s: &TeamStream<T>): u64 { s.members.length() }
public fun member_at<T>(s: &TeamStream<T>, i: u64): address { s.members[i] }
public fun per_member<T>(s: &TeamStream<T>): u64 { s.per_member }
public fun tranche_total<T>(s: &TeamStream<T>): u64 { s.tranche_total }
public fun num_tranches<T>(s: &TeamStream<T>): u64 { s.num_tranches }
public fun tranches_done<T>(s: &TeamStream<T>): u64 { s.tranches_done }
public fun interval_ms<T>(s: &TeamStream<T>): u64 { s.interval_ms }
public fun next_due_ms<T>(s: &TeamStream<T>): u64 { s.next_due_ms }
public fun pot_value<T>(s: &TeamStream<T>): u64 { s.pot.value() }
public fun released_total<T>(s: &TeamStream<T>): u64 { s.released_total }
public fun is_cancelled<T>(s: &TeamStream<T>): bool { s.cancelled }
public fun is_paused(registry: &TeamStreamRegistry): bool { registry.paused }
public fun streams_total(registry: &TeamStreamRegistry): u64 { registry.streams_total }

/// What the remaining schedule still owes the roster.
public fun remaining_obligation<T>(s: &TeamStream<T>): u64 {
    s.tranche_total * (s.num_tranches - s.tranches_done)
}

/// The creator's reclaimable remainder — pot minus what the schedule still owes.
/// Constant across releases (each release moves exactly `tranche_total`).
public fun reclaimable_dust<T>(s: &TeamStream<T>): u64 {
    let pot = s.pot.value();
    let owed = s.remaining_obligation();
    if (pot > owed) pot - owed else 0
}

/// How many funded tranches are already VESTED — due by the Clock, still
/// unreleased, and still inside the schedule. This is the quantity a cancel may
/// not take back; `cancel_v2` reserves exactly `tranche_total * due_tranches`.
///
/// Zero once the stream is cancelled or exhausted. The `+ 1` is folded into the
/// clamp rather than added to the quotient so the count cannot overflow on an
/// absurd `now - next_due_ms`.
public fun due_tranches<T>(s: &TeamStream<T>, clock: &Clock): u64 {
    let remaining = s.num_tranches - s.tranches_done;
    if (s.cancelled || remaining == 0) return 0;
    let now = clock.timestamp_ms();
    if (now < s.next_due_ms) return 0;

    let elapsed = (now - s.next_due_ms) / s.interval_ms;
    if (elapsed >= remaining - 1) remaining else elapsed + 1
}

/// True when a permissionless release would be accepted right now.
public fun is_due<T>(s: &TeamStream<T>, clock: &Clock): bool {
    !s.cancelled
        && s.tranches_done < s.num_tranches
        && clock.timestamp_ms() >= s.next_due_ms
        && s.pot.value() >= s.tranche_total
}

// ───────────────────────────────────────────────────────────────────
#[test_only]
use sui::{test_scenario as ts, sui::SUI, clock};

#[test_only]
/// Sender of the funding tx. Deliberately NOT `@0x0`: the roster now rejects the
/// zero address, and a zero creator would make `creator_cannot_be_a_member`
/// abort on the wrong guard.
const CREATOR: address = @0xC7EA702;
#[test_only]
const ALICE: address = @0xA11CE;
#[test_only]
const BOB: address = @0xB0B;
#[test_only]
const CAROL: address = @0xCE01;
#[test_only]
const STRANGER: address = @0xBAD;

#[test_only]
fun mint<T>(amount: u64): Balance<T> { balance::create_for_testing<T>(amount) }

#[test_only]
/// Bootstrap + fund a stream in one helper. Returns nothing; the shared objects
/// are taken back out of the scenario by each test.
fun setup(sc: &mut ts::Scenario, funded: u64, num_tranches: u64, interval_ms: u64, first_due_ms: u64) {
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        create<SUI>(
            &mut reg,
            mint<SUI>(funded),
            vector[ALICE, BOB, CAROL],
            num_tranches,
            interval_ms,
            first_due_ms,
            sc.ctx(),
        );
        ts::return_shared(reg);
    };
}

#[test_only]
const HOUR_MS: u64 = 3_600_000;

#[test_only]
/// Bootstrap + fund through `create_v2`, which validates the schedule against
/// chain time. `now_ms` is the funding-time Clock reading.
fun setup_v2(
    sc: &mut ts::Scenario,
    funded: u64,
    num_tranches: u64,
    interval_ms: u64,
    first_due_ms: u64,
    now_ms: u64,
) {
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, now_ms);
        create_v2<SUI>(
            &mut reg,
            mint<SUI>(funded),
            vector[ALICE, BOB, CAROL],
            num_tranches,
            interval_ms,
            first_due_ms,
            &clk,
            sc.ctx(),
        );
        clock::destroy_for_testing(clk);
        ts::return_shared(reg);
    };
}

#[test_only]
/// Flip the circuit-breaker as ALICE, who published (so ALICE holds the cap).
fun set_pause_as_admin(sc: &mut ts::Scenario, paused: bool) {
    sc.next_tx(ALICE);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        let cap = sc.take_from_sender<TeamStreamAdminCap>();
        set_paused(&mut reg, &cap, paused);
        sc.return_to_sender(cap);
        ts::return_shared(reg);
    };
}

#[test_only]
/// Assert `who` was paid exactly `amount` by the last release, and burn the coin.
fun assert_paid(sc: &ts::Scenario, who: address, amount: u64) {
    let c = ts::take_from_address<Coin<SUI>>(sc, who);
    assert!(c.value() == amount, 99);
    coin::burn_for_testing(c);
}

#[test]
/// Happy path with an EVEN split: 300 over 3 tranches to 3 members
/// → tranche 100, per member 33 (100/3), tranche_total 99, dust 300-297 = 3.
/// Proves: each member is paid the exact truncated share, the pot drops by
/// exactly `tranche_total`, and the cursor advances one interval.
fun release_pays_equal_shares() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);

    sc.next_tx(CREATOR);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);

        assert!(per_member(&s) == 33, 0);
        assert!(tranche_total(&s) == 99, 1);
        assert!(reclaimable_dust(&s) == 3, 2);
        assert!(is_due(&s, &clk), 3);

        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());

        assert!(tranches_done(&s) == 1, 4);
        assert!(pot_value(&s) == 201, 5);          // 300 - 99
        assert!(released_total(&s) == 99, 6);
        assert!(next_due_ms(&s) == 2_000, 7);
        assert!(remaining_obligation(&s) == 198, 8);
        assert!(reclaimable_dust(&s) == 3, 9);     // dust is invariant across releases
        assert!(!is_due(&s, &clk), 10);            // not due again at the same instant

        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    // Each member holds exactly one 33-unit coin.
    sc.next_tx(CREATOR);
    {
        assert_paid(&sc, ALICE, 33);
        assert_paid(&sc, BOB, 33);
        assert_paid(&sc, CAROL, 33);
    };
    sc.end();
}

#[test]
/// UNEVEN split + where the dust goes. 100 over 1 tranche to 3 members
/// → per member 33, tranche_total 99, dust 1. After the only tranche the pot
/// still holds exactly that 1 unit, and `cancel` returns it to the CREATOR.
/// The dust is never paid to a member and is never stranded on chain.
fun uneven_split_dust_goes_back_to_creator() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 100, 1, 1_000, 1_000);

    sc.next_tx(STRANGER); // permissionless: a stranger fires the payroll
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        assert!(per_member(&s) == 33, 0);
        assert!(tranche_total(&s) == 99, 1);
        assert!(reclaimable_dust(&s) == 1, 2);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(pot_value(&s) == 1, 3);            // exactly the dust
        assert!(remaining_obligation(&s) == 0, 4);
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(CREATOR);
    {
        assert_paid(&sc, ALICE, 33);
        assert_paid(&sc, BOB, 33);
        assert_paid(&sc, CAROL, 33);
        // The creator sweeps the 1-unit remainder — cancel doubles as the
        // post-completion dust sweep.
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let refund = cancel<SUI>(&mut s, sc.ctx());
        assert!(refund.value() == 1, 5);
        assert!(is_cancelled(&s), 6);
        assert!(pot_value(&s) == 0, 7);
        coin::burn_for_testing(refund);
        ts::return_shared(s);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ENotDue)]
/// Releasing the SAME tranche twice aborts — the contract-level replacement for
/// the old server-side atomic DB claim. Both calls sit in one transaction at one
/// timestamp; the second sees the advanced cursor and aborts.
fun double_release_of_same_tranche_aborts() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx()); // tranche 0
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx()); // ← aborts ENotDue
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test, expected_failure(abort_code = EExhausted)]
/// The tranche COUNT is a hard cap: once every funded tranche is out, no amount
/// of waiting lets another release through (the pot's dust can never be paid out).
fun release_past_last_tranche_aborts() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 100, 1, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        clock::set_for_testing(&mut clk, 99_000); // long past the next interval
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx()); // ← EExhausted
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test, expected_failure(abort_code = ENotDue)]
/// The Clock gate holds even though the release is permissionless.
fun cannot_release_before_due() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 5_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 4_999);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test]
/// A backlog is caught up one tranche per call, in order, never more than the
/// schedule: two calls after two intervals release tranches 0 and 1, and a third
/// call at the same instant aborts (asserted via `is_due`).
fun backlog_catches_up_one_tranche_per_call() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 2_500); // tranches due at 1_000 and 2_000
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(is_due(&s, &clk), 0);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(tranches_done(&s) == 2, 1);
        assert!(released_total(&s) == 198, 2);
        assert!(next_due_ms(&s) == 3_000, 3);
        assert!(!is_due(&s, &clk), 4); // the third tranche is still in the future
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

#[test]
/// Cancel mid-schedule refunds the ENTIRE remainder (unreleased tranches + dust)
/// and stops the stream dead — a later release attempt would abort ECancelled.
fun creator_cancels_and_reclaims_remainder() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let refund = cancel<SUI>(&mut s, sc.ctx());
        assert!(refund.value() == 201, 0); // 2 unreleased tranches (198) + dust (3)
        assert!(is_cancelled(&s), 1);
        coin::burn_for_testing(refund);
        ts::return_shared(s);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ECancelled)]
fun cancelled_stream_cannot_release() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let refund = cancel<SUI>(&mut s, sc.ctx());
        coin::burn_for_testing(refund);
        ts::return_shared(s);
    };
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 9_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test, expected_failure(abort_code = ENotCreator)]
/// Only the creator can stop a stream and take the money back. A member or a
/// keeper can fire releases but can never touch the pot.
fun stranger_cannot_cancel() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let refund = cancel<SUI>(&mut s, sc.ctx());
        coin::burn_for_testing(refund);
        ts::return_shared(s);
    };
    abort
}

#[test, expected_failure(abort_code = ECancelled)]
fun cannot_cancel_twice() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let a = cancel<SUI>(&mut s, sc.ctx());
        let b = cancel<SUI>(&mut s, sc.ctx());
        coin::burn_for_testing(a);
        coin::burn_for_testing(b);
        ts::return_shared(s);
    };
    abort
}

#[test, expected_failure(abort_code = EShareTooSmall)]
/// A schedule whose per-member share truncates to zero is rejected at funding
/// rather than creating a stream that pays nothing forever.
fun share_that_rounds_to_zero_is_rejected() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 2, 1, 1_000, 1_000); // 2 / 1 / 3 members → 0 each
    abort
}

#[test, expected_failure(abort_code = EDuplicateMember)]
fun duplicate_member_is_rejected() {
    let mut sc = ts::begin(ALICE);
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        create<SUI>(&mut reg, mint<SUI>(300), vector[ALICE, BOB, ALICE], 3, 1_000, 1_000, sc.ctx());
        ts::return_shared(reg);
    };
    abort
}

#[test, expected_failure(abort_code = ESelfMember)]
fun creator_cannot_be_a_member() {
    let mut sc = ts::begin(ALICE);
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        create<SUI>(&mut reg, mint<SUI>(300), vector[ALICE, CREATOR], 3, 1_000, 1_000, sc.ctx());
        ts::return_shared(reg);
    };
    abort
}

#[test, expected_failure(abort_code = ENoMembers)]
fun empty_roster_is_rejected() {
    let mut sc = ts::begin(ALICE);
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        create<SUI>(&mut reg, mint<SUI>(300), vector[], 3, 1_000, 1_000, sc.ctx());
        ts::return_shared(reg);
    };
    abort
}

#[test, expected_failure(abort_code = EBadSchedule)]
fun zero_tranches_is_rejected() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 0, 1_000, 1_000);
    abort
}

#[test, expected_failure(abort_code = ERegistryPaused)]
/// The admin circuit-breaker stops releases (it can never move a pot, and the
/// creator's `cancel` refund stays available while paused).
fun admin_pause_blocks_release() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(ALICE); // ALICE published, so ALICE holds the AdminCap
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        let cap = sc.take_from_sender<TeamStreamAdminCap>();
        set_paused(&mut reg, &cap, true);
        sc.return_to_sender(cap);
        ts::return_shared(reg);
    };
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test]
/// A funded stream can always pay every tranche it promised: release all three
/// and the pot is left holding exactly the dust.
fun full_schedule_is_always_solvent() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        clock::set_for_testing(&mut clk, 2_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        clock::set_for_testing(&mut clk, 3_000);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(tranches_done(&s) == 3, 0);
        assert!(released_total(&s) == 297, 1);
        assert!(pot_value(&s) == 3, 2);
        assert!(reclaimable_dust(&s) == 3, 3);
        assert!(!is_due(&s, &clk), 4);
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

// ───────────────────────────────────────────────────────────────────
// Vesting settlement (`cancel_v2`)

#[test]
/// THE clawback regression. Tranche 0 comes due and NOBODY releases it — the
/// release is permissionless, which also makes it VOLUNTARY, so this state
/// arrives without any race being lost. v1 `cancel` would hand the creator all
/// 300 here; `cancel_v2` hands back only the 201 that never vested and leaves
/// the vested tranche in the pot, still collectable by the members afterwards.
/// (`creator_cancels_and_reclaims_remainder` releases first and so cannot see
/// this: it is the same call on a stream with nothing outstanding.)
fun cancel_v2_cannot_claw_back_an_already_due_tranche() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);

    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500); // past tranche 0, before tranche 1
        assert!(due_tranches(&s, &clk) == 1, 0);

        let refund = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(refund.value() == 201, 1);         // 2 unvested tranches (198) + dust (3)
        assert!(pot_value(&s) == 99, 2);           // the vested tranche stays put
        assert!(!is_cancelled(&s), 3);             // still live so the members can collect
        assert!(num_tranches(&s) == 1, 4);         // schedule truncated to what vested
        assert!(remaining_obligation(&s) == 99, 5);
        assert!(reclaimable_dust(&s) == 0, 6);     // nothing left over to reclaim
        assert!(is_due(&s, &clk), 7);

        coin::burn_for_testing(refund);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };

    sc.next_tx(STRANGER); // still permissionless
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(pot_value(&s) == 0, 8);
        assert!(released_total(&s) == 99, 9);
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };

    sc.next_tx(CREATOR);
    {
        assert_paid(&sc, ALICE, 33);
        assert_paid(&sc, BOB, 33);
        assert_paid(&sc, CAROL, 33);

        // Drained: settling again flips the flag, sweeps nothing, and the empty
        // stream can finally be deleted instead of lingering forever.
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 9_000);
        let sweep = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(sweep.value() == 0, 10);
        assert!(is_cancelled(&s), 11);
        coin::burn_for_testing(sweep);
        clock::destroy_for_testing(clk);
        destroy<SUI>(s, sc.ctx());
    };
    sc.end();
}

#[test]
/// A whole unreleased BACKLOG vests, not just the first tranche: two due
/// tranches are reserved and only the third (plus dust) is refunded.
fun cancel_v2_reserves_a_whole_backlog() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 2_500); // tranches due at 1_000 and 2_000
        assert!(due_tranches(&s, &clk) == 2, 0);

        let refund = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(refund.value() == 102, 1);          // 1 unvested tranche (99) + dust (3)
        assert!(pot_value(&s) == 198, 2);
        assert!(num_tranches(&s) == 2, 3);
        assert!(remaining_obligation(&s) == 198, 4); // invariant holds with equality
        coin::burn_for_testing(refund);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 2_500);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(tranches_done(&s) == 2, 5);
        assert!(pot_value(&s) == 0, 6);
        assert!(!is_due(&s, &clk), 7); // the truncated schedule stops here
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

#[test]
/// Nothing vested yet ⇒ `cancel_v2` behaves exactly like `cancel`: the whole pot
/// comes back and the stream is terminal immediately. Cancelling early is still
/// the creator's right; only the already-earned part is protected.
fun cancel_v2_before_anything_is_due_refunds_the_whole_pot() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 5_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 4_999);
        assert!(due_tranches(&s, &clk) == 0, 0);
        let refund = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(refund.value() == 300, 1);
        assert!(is_cancelled(&s), 2);
        assert!(pot_value(&s) == 0, 3);
        coin::burn_for_testing(refund);
        clock::destroy_for_testing(clk);
        destroy<SUI>(s, sc.ctx());
    };
    sc.end();
}

#[test]
/// Settling twice is idempotent, not a second withdrawal.
fun cancel_v2_twice_refunds_nothing_the_second_time() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500);
        let first = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        let second = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(first.value() == 201, 0);
        assert!(second.value() == 0, 1);
        assert!(pot_value(&s) == 99, 2);
        coin::burn_for_testing(first);
        coin::burn_for_testing(second);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ENotCreator)]
fun stranger_cannot_settle() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500);
        let refund = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        coin::burn_for_testing(refund);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    abort
}

#[test]
/// PAUSE SYMMETRY. The breaker suspends releases but not settlement, and that is
/// safe precisely because `cancel_v2` cannot take a vested tranche: a pause can
/// delay the members' money, never confiscate it. The same sequence against v1
/// `cancel` is a total loss for all three payees.
fun pause_cannot_strand_vested_pay() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    set_pause_as_admin(&mut sc, true);

    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500);
        let refund = cancel_v2<SUI>(&mut s, &clk, sc.ctx());
        assert!(refund.value() == 201, 0); // refund is never held hostage
        assert!(pot_value(&s) == 99, 1);   // and neither is the vested tranche
        coin::burn_for_testing(refund);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };

    set_pause_as_admin(&mut sc, false);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());
        clock::set_for_testing(&mut clk, 1_500);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(released_total(&s) == 99, 2);
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(CREATOR);
    {
        assert_paid(&sc, ALICE, 33);
        assert_paid(&sc, BOB, 33);
        assert_paid(&sc, CAROL, 33);
    };
    sc.end();
}

// ───────────────────────────────────────────────────────────────────
// Schedule validation (`create_v2`)

#[test]
/// A well-formed `create_v2` schedule funds and pays exactly like `create`.
fun create_v2_funds_a_valid_schedule() {
    let mut sc = ts::begin(ALICE);
    setup_v2(&mut sc, 3_000, 3, HOUR_MS, 10_000_000, 1_000);
    sc.next_tx(STRANGER);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let mut clk = clock::create_for_testing(sc.ctx());

        clock::set_for_testing(&mut clk, 9_999_999);
        assert!(due_tranches(&s, &clk) == 0, 0); // not due one ms early

        clock::set_for_testing(&mut clk, 10_000_000);
        assert!(per_member(&s) == 333, 1);
        assert!(tranche_total(&s) == 999, 2);
        release_due_tranche<SUI>(&reg, &mut s, &clk, sc.ctx());
        assert!(next_due_ms(&s) == 10_000_000 + HOUR_MS, 3);
        ts::return_shared(reg);
        ts::return_shared(s);
        clock::destroy_for_testing(clk);
    };
    sc.next_tx(CREATOR);
    {
        assert_paid(&sc, ALICE, 333);
        assert_paid(&sc, BOB, 333);
        assert_paid(&sc, CAROL, 333);
    };
    sc.end();
}

#[test, expected_failure(abort_code = EFirstDueInPast)]
/// The 1970 case: a `first_due_ms` that reads as seconds lands decades in the
/// past, making every tranche due at once. `create` cannot see this; `create_v2`
/// refuses to fund it.
fun create_v2_rejects_a_first_due_already_in_the_past() {
    let mut sc = ts::begin(ALICE);
    setup_v2(&mut sc, 3_000, 3, HOUR_MS, 1_756_600, 1_756_600_000);
    abort
}

#[test, expected_failure(abort_code = EIntervalOutOfRange)]
/// A weekly cadence sent as 604_800 SECONDS is a ten-minute cadence in
/// milliseconds — a year of payroll inside an afternoon. The floor rejects it.
fun create_v2_rejects_a_seconds_for_milliseconds_interval() {
    let mut sc = ts::begin(ALICE);
    setup_v2(&mut sc, 3_000, 3, 604_800, 10_000_000, 1_000);
    abort
}

#[test, expected_failure(abort_code = EIntervalOutOfRange)]
/// The ceiling is what keeps `next_due_ms + interval_ms` from wrapping u64 and
/// stranding every remaining tranche.
fun create_v2_rejects_an_interval_beyond_a_year() {
    let mut sc = ts::begin(ALICE);
    setup_v2(&mut sc, 3_000, 3, MAX_INTERVAL_MS + 1, 10_000_000, 1_000);
    abort
}

// ───────────────────────────────────────────────────────────────────
// Roster hygiene, admin visibility, terminal cleanup

#[test, expected_failure(abort_code = EZeroMember)]
/// An unresolved handle defaulting to @0x0 would burn `per_member` on every
/// tranche, forever, with an immutable roster and no repair path.
fun zero_address_member_is_rejected() {
    let mut sc = ts::begin(ALICE);
    { init(sc.ctx()); };
    sc.next_tx(CREATOR);
    {
        let mut reg = sc.take_shared<TeamStreamRegistry>();
        create<SUI>(&mut reg, mint<SUI>(300), vector[ALICE, @0x0], 3, 1_000, 1_000, sc.ctx());
        ts::return_shared(reg);
    };
    abort
}

#[test]
/// The breaker round-trips, and each flip is a real transition (a re-assert
/// aborts — see `set_paused_rejects_a_no_op`).
fun pause_round_trips() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    set_pause_as_admin(&mut sc, true);
    sc.next_tx(ALICE);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        assert!(is_paused(&reg), 0);
        ts::return_shared(reg);
    };
    set_pause_as_admin(&mut sc, false);
    sc.next_tx(ALICE);
    {
        let reg = sc.take_shared<TeamStreamRegistry>();
        assert!(!is_paused(&reg), 1);
        assert!(streams_total(&reg) == 1, 2);
        ts::return_shared(reg);
    };
    sc.end();
}

#[test, expected_failure(abort_code = ENoOpPause)]
/// Re-asserting the current value is not an incident. Rejecting it keeps every
/// `PauseSet` in the event stream a genuine old→new transition.
fun set_paused_rejects_a_no_op() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    set_pause_as_admin(&mut sc, false); // already unpaused
    abort
}

#[test, expected_failure(abort_code = ENotTerminal)]
/// A live stream — obligations outstanding, pot funded — can never be deleted.
fun destroy_rejects_a_live_stream() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let s = sc.take_shared<TeamStream<SUI>>();
        destroy<SUI>(s, sc.ctx());
    };
    abort
}

#[test, expected_failure(abort_code = ENotCreator)]
/// The storage rebate follows the deleting transaction's gas payer, so deletion
/// is the creator's to claim, not a bounty for whoever notices first.
fun stranger_cannot_destroy() {
    let mut sc = ts::begin(ALICE);
    setup(&mut sc, 300, 3, 1_000, 1_000);
    sc.next_tx(CREATOR);
    {
        let mut s = sc.take_shared<TeamStream<SUI>>();
        let refund = cancel<SUI>(&mut s, sc.ctx());
        coin::burn_for_testing(refund);
        ts::return_shared(s);
    };
    sc.next_tx(STRANGER);
    {
        let s = sc.take_shared<TeamStream<SUI>>();
        destroy<SUI>(s, sc.ctx());
    };
    abort
}
