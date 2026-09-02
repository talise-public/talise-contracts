/// Talise Yield Router — autonomous, capped, non-custodial rotation across
/// the safest Sui USDC venues (Suilend, NAVI, AlphaLend, Scallop).
///
/// On-chain anchor for the Phase-2 "mint an object that routes through the
/// best venue and rotates" engine (see docs/strategy/YIELD-ROUTER.md). Mirrors
/// the ALREADY-AUDITED trust model of `talise::vault` + `talise::auto_swap`:
///
///   • `YieldPositionV2` — a shared object the user MINTS (one per user). It
///     custodies each venue's RECEIPT (Suilend `Obligation`, NAVI `AccountCap`,
///     Scallop `sUSDC` coin, AlphaLend position) under a dynamic OBJECT field
///     keyed by venue id. The money therefore always lives inside the audited
///     venue protocol — never as raw cash Talise controls. `basis_usdc` tracks
///     cost basis so earned = value − basis is honest + churn-proof. The
///     CAPPED rebalance authority (per-rotation + decaying-window limits,
///     expiry, owner pause) lives INLINE on the position, and is BOUND at arm
///     time to one specific `RebalanceRegistryV2`.
///
///   • `RebalanceRegistryV2` — admin-owned set of authorized keeper addresses,
///     a global rotation kill switch, and a per-venue circuit breaker. Admin is
///     rotatable via a delayed two-step handoff, so a lost key does not freeze
///     the breaker forever.
///
///   • `RotationTicketV2` + `VenueDeposit` — a hot-potato pair that brackets
///     every rotation. `begin_rotation_v2` hands out the source receipt + the
///     ticket; `end_rotation_v2` consumes the ticket and stores the new receipt
///     back under the SAME position, and REQUIRES a `VenueDeposit` attestation
///     that only an in-package venue adapter can construct.
///
/// STATUS: LIVE ON SUI MAINNET since 2026-06-16 as package
/// `0xa58f2dee1dd01ac655ef2d9180a96228ab4667219049cfc1286752b3923ad730`
/// (v1), upgradeable under the `compatible` policy. Everything named `*_v2`
/// below is the post-audit surface; the v1 surface is kept only because
/// published bytecode can never be removed.
///
/// AUDIT REMEDIATION (2026-08-31). Four defects made the v1 rotation path
/// unsound; none were exploited because no client ever called
/// `enable_rebalance`, so no v1 position was ever armed:
///
///   1. `begin_rotation` accepted ANY `&RebalanceRegistry`, so an attacker
///      could mint their own registry, name themselves a worker, and bypass
///      the real keeper allowlist and circuit breaker entirely. The v2
///      position now records the registry `ID` at arm time and
///      `begin_rotation_v2` rejects any other registry as its FIRST check.
///   2. `end_rotation` accepted any `R2: key + store` as the replacement
///      receipt, so a keeper could withdraw the real funds, transfer them out,
///      and close the potato with a worthless struct from their own package.
///      `end_rotation_v2` additionally requires a `VenueDeposit` — a sealed,
///      ability-less attestation that only a `public(package)` venue adapter
///      inside THIS package can construct — carrying the USDC-equivalent value
///      actually deposited at the destination, checked against the rotated
///      notional less a compiled slippage floor.
///   3. No keeper revocation: `remove_worker` / `remove_worker_v2` now exist,
///      the worker vector is bounded by `MAX_WORKERS`, and
///      `set_rotation_paused` is a global stop checked before anything else.
///   4. `take_receipt` silently clamped `basis_usdc` to zero on underflow,
///      permanently corrupting "earned = value − basis". It now aborts.
///
/// WHAT THIS UPGRADE CANNOT FIX. Published bytecode stays callable at the old
/// package id forever, and `YieldPosition` (v1) cannot gain the `registry_id`
/// field that makes binding possible. So the v1 rotation trio is DISABLED in
/// this bytecode — `enable_rebalance`, `begin_rotation` and `end_rotation`
/// abort with `EDeprecatedUnsafePath` — and owners must move to
/// `YieldPositionV2` (owner-signed `take_receipt` → `deposit_receipt_v2`).
/// Calling the retired v1 package id directly still reaches the old, unsound
/// code; that residual risk is bounded by the fact that only the position's
/// own owner can arm it, and it is the reason the arming call is dead here.
///
/// HONEST LIMITS OF THE ROTATION FIX. The router cannot read the balance of a
/// foreign venue receipt (`Obligation`, `AccountCap`, …) from Move, so value
/// conservation is delegated to a per-venue adapter module that must live in
/// THIS package and mint the `VenueDeposit` attestation after reading the real
/// destination value. No such adapter is published yet, so `VenueDeposit` is
/// unconstructible outside the package and keeper rotation is therefore FAIL
/// CLOSED: `begin_rotation_v2` can start, but the transaction cannot complete
/// and so moves nothing. That is deliberate. Until an audited adapter lands,
/// the only working money path is the owner-signed
/// `deposit_receipt_v2` / `take_receipt_v2` pair.
///
/// TRUST MODEL (identical to auto_swap, stated plainly for the audit): the
/// keeper key is Talise's; the per-rotation + decaying-window caps bound the
/// worst case; the owner can `set_rebalance_paused_v2` / `disable_rebalance_v2`
/// at any time; the venue allowlist, the global stop and the circuit breaker
/// live in the registry the owner bound at arm time. A compromised keeper can
/// still rotate into an allowlisted venue sub-optimally; the caps bound that.
module talise_yield::yield_router;

use sui::{dynamic_object_field as dof, dynamic_field as df, clock::Clock, event};

// ───────────────────────────────────────────────────────────────────
// Errors
//
// APPEND ONLY. These numbers are published API: an indexer or an SDK that
// maps 404 to "over the per-rotation cap" must keep working across upgrades,
// so a retired code is never reused and a live code never changes meaning.
const ENotOwner: u64 = 400;
const EWrongPosition: u64 = 401;
const ERebalancePaused: u64 = 402;
const ERebalanceExpired: u64 = 403;
const EAmountExceedsCap: u64 = 404;
const EDailyCapExceeded: u64 = 405;
const EWrongWorker: u64 = 406;
const EVenueNotAllowed: u64 = 407;
const EVenuePaused: u64 = 408;
const ENoReceipt: u64 = 409;
const ESameVenue: u64 = 410;
const EZeroAmount: u64 = 411;
const ERebalanceDisabled: u64 = 412;
// ── Appended by the 2026-08-31 audit remediation ──
/// A v1 rotation entry point that this bytecode refuses to run at all.
const EDeprecatedUnsafePath: u64 = 413;
/// `basis_removed` exceeded the position's tracked basis (was silently clamped).
const EBasisUnderflow: u64 = 414;
/// The destination venue already holds a receipt for this position.
const EVenueOccupied: u64 = 415;
/// The registry passed is not the one this position was armed against.
const EWrongRegistry: u64 = 416;
/// The worker set is at `MAX_WORKERS`.
const EWorkerLimit: u64 = 417;
/// The registry's global rotation stop is engaged.
const ERotationPaused: u64 = 418;
/// The legacy registry passed is not the canonical one this package anchors to.
const ENotCanonicalRegistry: u64 = 419;
/// The one canonical `RebalanceRegistryV2` has already been issued.
const ERegistryV2Exists: u64 = 420;
/// An admin transfer is already in flight.
const EPendingTransferExists: u64 = 421;
/// No admin transfer is in flight.
const ENoPendingTransfer: u64 = 422;
/// Only the pending admin may accept the transfer.
const EWrongPendingAcceptor: u64 = 423;
/// The two-step admin transfer delay has not elapsed.
const EDelayNotElapsed: u64 = 424;
/// A setter was called with the value it already holds.
const ENoStateChange: u64 = 425;
/// The venue adapter attested a deposit into a venue other than `to_venue`.
const EWrongVenueAttestation: u64 = 426;
/// The attested destination value is below the rotated notional less slippage.
const EValueBelowFloor: u64 = 427;
/// The address is already in the worker set.
const EWorkerExists: u64 = 428;
/// The address is not in the worker set.
const EWorkerNotFound: u64 = 429;
/// Caps must be non-zero and the window cap at least one rotation wide.
const EInvalidCaps: u64 = 430;

// ───────────────────────────────────────────────────────────────────
// Venue ids — the fixed allowlist (security-ranked; see YIELD-ROUTER.md).
// Adding a venue is a deliberate code change, never config.
const VENUE_SUILEND: u8 = 1;
const VENUE_NAVI: u8 = 2;
const VENUE_ALPHALEND: u8 = 3;
const VENUE_SCALLOP: u8 = 4;

/// The venue bitset is a `u8`, so ids live in 1..=8 and only 1..=4 are real.
const MAX_VENUE_ID: u8 = 8;

// ───────────────────────────────────────────────────────────────────
// Protocol constants

/// Hard bound on the keeper allowlist. The set is scanned linearly on every
/// rotation and by an admin who may have lost track of old keys, so it is
/// bounded rather than append-forever. 16 is far above the 1–2 keepers Talise
/// runs; the slack is for staged key rotation.
const MAX_WORKERS: u64 = 16;

/// Width of the rotation spend window.
const REBALANCE_WINDOW_MS: u64 = 86_400_000;

/// Delay between `begin_admin_transfer` and `accept_admin_transfer`. Compiled,
/// not stored, so there is no shrink-attack surface to defend and no pending
/// delay-change state to reason about.
const ADMIN_TRANSFER_DELAY_MS: u64 = 172_800_000; // 48h

/// Worst-case value a rotation may lose between withdrawing `amount` from the
/// source venue and the adapter's attested deposit at the destination. This is
/// compiled policy, never a keeper-supplied minimum, because the keeper is the
/// party the floor exists to bound.
const MAX_ROTATION_SLIPPAGE_BPS: u64 = 50; // 0.50%
const BPS_DENOM: u64 = 10_000;

/// The single `RebalanceRegistry` this package treats as its root of authority:
/// the registry the deployer shared at publication (see web/lib/yield/onchain.ts,
/// `YIELD_ROUTER.registryId`). `new_registry_v2` will only issue the canonical
/// v2 registry from THIS object, so no attacker can mint a second
/// `RebalanceRegistryV2` and phish an owner into arming against it.
///
/// LIVENESS NOTE: if this id is ever wrong, `new_registry_v2` is unreachable
/// and keeper rotation stays off until a further upgrade fixes the constant.
/// The owner-signed deposit/withdraw path is unaffected either way. Verify it
/// against the live shared object before publishing this upgrade.
const CANONICAL_LEGACY_REGISTRY: address =
    @0x9ba71e5164254040f60a439abb7317670a90437b3603a22ca3eceac92c3d7e21;

fun is_known_venue(v: u8): bool {
    v == VENUE_SUILEND || v == VENUE_NAVI || v == VENUE_ALPHALEND || v == VENUE_SCALLOP
}

// ───────────────────────────────────────────────────────────────────
// Objects

/// One per user. Shared so the keeper's PTB can reference it, but every state
/// change is gated by either `owner` (deposit/withdraw/config) or a registered
/// worker honoring the inline rebalance caps (rotation). Venue receipts are
/// stored as dynamic OBJECT fields keyed by `venue id (u8)`.
///
/// SUPERSEDED by `YieldPositionV2`. This layout is published and cannot gain
/// the `registry_id` field that binds rotation to one registry, so its rotation
/// path is disabled in this bytecode. Owner-signed deposit/withdraw still work,
/// which is how an existing position exits into a v2 one.
public struct YieldPosition has key {
    id: UID,
    owner: address,
    /// Tracked USDC cost basis across all venues → honest earned accounting.
    basis_usdc: u64,
    /// Bitset of venue ids that currently hold a receipt (cheap "where am I").
    active_venues: u8,
    rotations_total: u64,
    // ── Inline rebalance authority (replaces a shared cap object) ──
    /// Owner opted into keeper rotation. False → `begin_rotation` aborts.
    rebalance_enabled: bool,
    /// Owner kill switch, independent of `rebalance_enabled`.
    rebalance_paused: bool,
    /// Max USDC moved in a single rotation.
    max_per_rotation: u64,
    /// Rolling 24h cap + its accounting window.
    max_per_day: u64,
    used_today: u64,
    day_start_ms: u64,
    /// Authority expiry; the owner re-arms by calling `enable_rebalance` again.
    expires_at_ms: u64,
}

/// Post-audit position. Same custody model as `YieldPosition`, plus the two
/// things the published layout could not express: the registry the rebalance
/// authority is bound to, and a spend accumulator that decays instead of
/// resetting wholesale.
public struct YieldPositionV2 has key {
    id: UID,
    owner: address,
    /// Tracked USDC cost basis across all venues → honest earned accounting.
    basis_usdc: u64,
    /// Bitset of venue ids that currently hold a receipt.
    active_venues: u8,
    rotations_total: u64,
    // ── Inline rebalance authority ──
    /// Owner opted into keeper rotation. False → `begin_rotation_v2` aborts.
    rebalance_enabled: bool,
    /// Owner kill switch, independent of `rebalance_enabled`.
    rebalance_paused: bool,
    /// The ONE registry whose worker set, global stop and circuit breaker this
    /// position honors. Recorded by `enable_rebalance_v2`; `none` when the
    /// authority has never been armed or has been disarmed. Any other registry
    /// is rejected, which is what makes the keeper allowlist meaningful.
    registry_id: Option<ID>,
    /// Max USDC moved in a single rotation.
    max_per_rotation: u64,
    /// Ceiling on the decaying spend accumulator below.
    max_per_window: u64,
    /// Spend accumulator, drained linearly over `REBALANCE_WINDOW_MS`.
    ///
    /// HONEST BOUND: this is a leaky bucket, not a true rolling sum. A full
    /// `max_per_window` burst followed by continuous drip spends at most
    /// `2 × max_per_window` inside one arbitrary 24h window, and converges to
    /// `1 ×` amortized. No fixed-size accumulator can do better — a true
    /// rolling window needs unbounded timestamped history — so the bound is
    /// documented rather than pretended away. The v1 field it replaces was far
    /// worse: it reset wholesale at the window edge, so two full-cap rotations
    /// could land seconds apart.
    spent_in_window: u64,
    window_start_ms: u64,
    /// Authority expiry; the owner re-arms by calling `enable_rebalance_v2`.
    expires_at_ms: u64,
}

/// Registry of keeper workers + the venue circuit-breaker. Admin-owned.
///
/// SUPERSEDED by `RebalanceRegistryV2`, but still the root of authority: the
/// canonical v2 registry can only be issued from this object by this admin,
/// and revoking a worker here still revokes it for anyone calling the retired
/// v1 package id with this registry.
public struct RebalanceRegistry has key {
    id: UID,
    admin: address,
    /// Authorized keeper addresses (multi-worker, like AutoSwapRegistryV2).
    workers: vector<address>,
    /// Bitset of venue ids that are PAUSED (circuit breaker). A paused venue
    /// may be rotated OUT of, never INTO. Scallop ships breaker-eligible.
    paused_venues: u8,
}

/// Post-audit registry: revocable workers, a bounded worker set, a global
/// rotation stop, and a rotatable admin.
public struct RebalanceRegistryV2 has key {
    id: UID,
    admin: address,
    /// Pending two-step admin handoff. `none` when no rotation is in flight.
    pending_admin: Option<PendingAdminTransfer>,
    /// Authorized keeper addresses. Bounded by `MAX_WORKERS`, duplicate-free.
    workers: vector<address>,
    /// Bitset of venue ids that are PAUSED (circuit breaker). A paused venue
    /// may be rotated OUT of, never INTO.
    paused_venues: u8,
    /// Global stop. Unlike the per-venue breaker — which only blocks rotating
    /// INTO a venue — this halts every rotation against every position bound
    /// to this registry, which is what a leaked keeper key actually needs.
    rotation_paused: bool,
}

/// A scheduled admin handoff. Consumed by accept or cancel.
public struct PendingAdminTransfer has store, drop {
    new_admin: address,
    scheduled_at_ms: u64,
}

/// Dynamic-field key for the legacy registry's pending admin transfer. The v1
/// struct is published and cannot gain a field, so the pending state hangs off
/// its UID instead — a lost legacy admin key would otherwise permanently
/// freeze both the circuit breaker and the issuance of the v2 registry.
public struct PendingAdminKey has copy, drop, store {}

/// Dynamic-field key recording that the canonical `RebalanceRegistryV2` has
/// been issued from the legacy registry. Present ⇒ issuance is spent.
public struct RegistryV2Key has copy, drop, store {}

/// Hot potato. Produced by `begin_rotation`, consumed by `end_rotation`.
/// No abilities — the only thing the runtime can do is hand it to
/// `end_rotation` before the tx ends, which forces the keeper to close the
/// rotation back into the same position rather than walk away mid-move.
///
/// SUPERSEDED: it binds an OBJECT, not a VALUE. See `RotationTicketV2`.
public struct RotationTicket {
    position_id: ID,
    from_venue: u8,
    to_venue: u8,
    /// USDC notional authorized for this rotation (bounds + event).
    amount: u64,
}

/// Hot potato bracketing a v2 rotation. Consumed by `end_rotation_v2`, which
/// also demands a `VenueDeposit` attesting the value that actually landed —
/// together they bind both the destination OBJECT and its VALUE.
public struct RotationTicketV2 {
    position_id: ID,
    from_venue: u8,
    to_venue: u8,
    /// USDC notional authorized for this rotation; the destination floor is
    /// derived from it.
    amount: u64,
}

/// Sealed attestation that `value` USDC-equivalent was deposited into `venue`
/// and produced the receipt being handed to `end_rotation_v2`.
///
/// No abilities and no public constructor: it can only be minted by
/// `new_venue_deposit`, which is `public(package)`, so only a venue adapter
/// module inside THIS package can produce one — and it must be consumed by
/// `end_rotation_v2` in the same transaction. That is what turns "the keeper
/// chose the replacement struct" from a policy question into a type error.
public struct VenueDeposit {
    venue: u8,
    value: u64,
}

// ───────────────────────────────────────────────────────────────────
// Events
//
// The stream is the only durable record of authority grants and basis moves,
// so every mutation below emits its final state. Payload structs are published
// API: a field is never added, removed or retyped — a new payload type is.
public struct PositionMinted has copy, drop { position_id: ID, owner: address }
public struct ReceiptDeposited has copy, drop { position_id: ID, venue: u8, basis_added: u64 }
/// NO LONGER EMITTED — replaced by `ReceiptRemovedV2`, which carries the
/// removed basis and the post-state. The type is retained because a published
/// struct cannot be deleted, and because the historical stream still contains
/// it; indexers must read both.
public struct ReceiptRemoved has copy, drop { position_id: ID, venue: u8 }
/// NO LONGER EMITTED — the v1 rotation path that produced it is disabled.
/// Retained for layout compatibility and historical replay; see `RotatedV2`.
public struct Rotated has copy, drop { position_id: ID, from_venue: u8, to_venue: u8, amount: u64, ts_ms: u64 }

/// `owner` is redundant with the transaction sender at mint time, and is kept
/// only because `web/app/api/yield/position/route.ts` resolves a user's
/// position by reading it out of the minted event's JSON.
public struct PositionV2Minted has copy, drop { position_id: ID, owner: address }
/// Replaces `ReceiptDeposited`: carries the post-state total so an indexer can
/// resynchronize basis without replaying every prior event in order.
public struct ReceiptDepositedV2 has copy, drop {
    position_id: ID,
    venue: u8,
    basis_added: u64,
    basis_total: u64,
}
/// Replaces `ReceiptRemoved`, which carried neither the basis removed nor the
/// post-state — making "earned = value − basis" unrecoverable for an indexer
/// after any withdrawal.
public struct ReceiptRemovedV2 has copy, drop {
    position_id: ID,
    venue: u8,
    basis_removed: u64,
    basis_total: u64,
}
/// A keeper authority grant. v1 emitted NOTHING here, so the single most
/// security-relevant transition on the position was invisible to the stream.
public struct RebalanceArmed has copy, drop {
    position_id: ID,
    registry_id: ID,
    max_per_rotation: u64,
    max_per_window: u64,
    expires_at_ms: u64,
}
public struct RebalancePauseSet has copy, drop { position_id: ID, paused: bool }
public struct RebalanceDisarmed has copy, drop { position_id: ID }
/// Carries `value_in` — the adapter-attested value that actually landed at the
/// destination — alongside the authorized notional, so a rotation that lost
/// value inside the allowed slippage band is still auditable.
public struct RotatedV2 has copy, drop {
    position_id: ID,
    from_venue: u8,
    to_venue: u8,
    amount: u64,
    value_in: u64,
    ts_ms: u64,
}

public struct RegistryV2Created has copy, drop { registry_id: ID, legacy_registry_id: ID }
public struct WorkerAdded has copy, drop { registry_id: ID, worker: address }
public struct WorkerRemoved has copy, drop { registry_id: ID, worker: address }
public struct VenuePauseSet has copy, drop { registry_id: ID, venue: u8, paused: bool }
public struct RotationPauseSet has copy, drop { registry_id: ID, paused: bool }
public struct AdminTransferStarted has copy, drop {
    registry_id: ID,
    current_admin: address,
    pending_admin: address,
    executable_after_ms: u64,
}
public struct AdminTransferAccepted has copy, drop {
    registry_id: ID,
    old_admin: address,
    new_admin: address,
}
public struct AdminTransferCancelled has copy, drop { registry_id: ID, was_pending_admin: address }

// ───────────────────────────────────────────────────────────────────
// Position lifecycle (v1 — owner-signed paths only)

/// MINT a position for the caller. Superseded by `mint_position_v2`; kept
/// callable because published functions cannot be removed, and because the
/// v1 owner-signed paths remain sound.
public fun mint_position(ctx: &mut TxContext) {
    let pos = YieldPosition {
        id: object::new(ctx),
        owner: ctx.sender(),
        basis_usdc: 0,
        active_venues: 0,
        rotations_total: 0,
        rebalance_enabled: false,
        rebalance_paused: false,
        max_per_rotation: 0,
        max_per_day: 0,
        used_today: 0,
        day_start_ms: 0,
        expires_at_ms: 0,
    };
    event::emit(PositionMinted { position_id: pos.id.to_inner(), owner: ctx.sender() });
    transfer::share_object(pos);
}

/// Owner stores a venue receipt under the position after a (user-signed)
/// deposit PTB has supplied USDC into `venue` and obtained `receipt`.
/// `R` is the venue's receipt type (Obligation / sUSDC coin / AccountCap / …).
public fun deposit_receipt<R: key + store>(
    pos: &mut YieldPosition,
    receipt: R,
    venue: u8,
    basis_usdc: u64,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    assert!(is_known_venue(venue), EVenueNotAllowed);
    // Named rejection instead of a raw framework abort out of `dof::add`.
    assert!(!dof::exists(&pos.id, venue), EVenueOccupied);

    dof::add(&mut pos.id, venue, receipt);
    pos.active_venues = pos.active_venues | venue_bit(venue);
    pos.basis_usdc = pos.basis_usdc + basis_usdc;

    event::emit(ReceiptDeposited { position_id: pos.id.to_inner(), venue, basis_added: basis_usdc });
}

/// Owner pulls a venue receipt back out (to run a user-signed withdraw/exit
/// PTB). Reduces tracked basis by `basis_removed` (the SDK passes the slice
/// being exited). Returns the receipt for downstream PTB composition.
///
/// This is also the exit route off a v1 position: take the receipt here and
/// hand it to `deposit_receipt_v2` on a freshly minted `YieldPositionV2`.
///
/// AUDIT FIX: an over-large `basis_removed` used to CLAMP the basis to zero,
/// which silently and permanently broke `earned = value − basis` for that user
/// with no way for an indexer to notice. It now aborts, and the emitted event
/// carries both the amount removed and the resulting total.
public fun take_receipt<R: key + store>(
    pos: &mut YieldPosition,
    venue: u8,
    basis_removed: u64,
    ctx: &TxContext,
): R {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    assert!(dof::exists_with_type<u8, R>(&pos.id, venue), ENoReceipt);
    assert!(basis_removed <= pos.basis_usdc, EBasisUnderflow);

    let receipt: R = dof::remove(&mut pos.id, venue);
    pos.active_venues = pos.active_venues & (0xFF ^ venue_bit(venue));
    pos.basis_usdc = pos.basis_usdc - basis_removed;

    event::emit(ReceiptRemovedV2 {
        position_id: pos.id.to_inner(),
        venue,
        basis_removed,
        basis_total: pos.basis_usdc,
    });
    receipt
}

// ───────────────────────────────────────────────────────────────────
// Rebalance authority — v1 owner controls

/// DISABLED. Arming a v1 position is the single call that would turn the
/// unbound-registry defect into a live theft path, and the v1 layout cannot
/// carry the registry binding that fixes it. Use `enable_rebalance_v2` on a
/// `YieldPositionV2`.
public fun enable_rebalance(
    _pos: &mut YieldPosition,
    _max_per_rotation: u64,
    _max_per_day: u64,
    _expires_at_ms: u64,
    _clock: &Clock,
    _ctx: &TxContext,
) {
    abort EDeprecatedUnsafePath
}

/// Owner-only kill switch + resume + hard disable. These stay live: they are
/// the exit from an authority a v1 position may already have been granted.
/// They emit only on a real transition, and never abort on a redundant call —
/// a panicking owner hitting "pause" twice must not see a failed transaction.
public fun pause(pos: &mut YieldPosition, ctx: &TxContext) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    if (!pos.rebalance_paused) {
        pos.rebalance_paused = true;
        event::emit(RebalancePauseSet { position_id: pos.id.to_inner(), paused: true });
    }
}
public fun resume(pos: &mut YieldPosition, ctx: &TxContext) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    if (pos.rebalance_paused) {
        pos.rebalance_paused = false;
        event::emit(RebalancePauseSet { position_id: pos.id.to_inner(), paused: false });
    }
}
public fun disable_rebalance(pos: &mut YieldPosition, ctx: &TxContext) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    if (pos.rebalance_enabled) {
        pos.rebalance_enabled = false;
        event::emit(RebalanceDisarmed { position_id: pos.id.to_inner() });
    }
}

// ───────────────────────────────────────────────────────────────────
// Rotation — v1, DISABLED

/// DISABLED. Accepted any caller-supplied `&RebalanceRegistry`, so the keeper
/// allowlist and circuit breaker it appeared to enforce were decorative. Use
/// `begin_rotation_v2`.
public fun begin_rotation<R: key + store>(
    _pos: &mut YieldPosition,
    _registry: &RebalanceRegistry,
    _from_venue: u8,
    _to_venue: u8,
    _amount: u64,
    _clock: &Clock,
    _ctx: &TxContext,
): (R, RotationTicket) {
    abort EDeprecatedUnsafePath
}

/// DISABLED. Accepted ANY `key + store` object as the replacement receipt, so
/// it forced an object — not a value — back into the position. A ticket minted
/// by the retired v1 package can still be closed there, which is why this
/// bytecode refuses rather than pretending to check. Use `end_rotation_v2`.
public fun end_rotation<R2: key + store>(
    _pos: &mut YieldPosition,
    _new_receipt: R2,
    _ticket: RotationTicket,
    _clock: &Clock,
) {
    abort EDeprecatedUnsafePath
}

// ───────────────────────────────────────────────────────────────────
// Position lifecycle (v2)

/// MINT a v2 position for the caller. Shared so a keeper PTB can reference it;
/// owner-gated for every value-moving op. Rebalance authority starts DISABLED
/// and UNBOUND — the owner arms it, against a named registry, via
/// `enable_rebalance_v2`.
public fun mint_position_v2(ctx: &mut TxContext) {
    let pos = YieldPositionV2 {
        id: object::new(ctx),
        owner: ctx.sender(),
        basis_usdc: 0,
        active_venues: 0,
        rotations_total: 0,
        rebalance_enabled: false,
        rebalance_paused: false,
        registry_id: option::none(),
        max_per_rotation: 0,
        max_per_window: 0,
        spent_in_window: 0,
        window_start_ms: 0,
        expires_at_ms: 0,
    };
    event::emit(PositionV2Minted { position_id: pos.id.to_inner(), owner: ctx.sender() });
    transfer::share_object(pos);
}

/// Owner stores a venue receipt under a v2 position. Same contract as
/// `deposit_receipt`, plus a post-state basis total in the event.
public fun deposit_receipt_v2<R: key + store>(
    pos: &mut YieldPositionV2,
    receipt: R,
    venue: u8,
    basis_usdc: u64,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    assert!(is_known_venue(venue), EVenueNotAllowed);
    assert!(!dof::exists(&pos.id, venue), EVenueOccupied);

    dof::add(&mut pos.id, venue, receipt);
    pos.active_venues = pos.active_venues | venue_bit(venue);
    pos.basis_usdc = pos.basis_usdc + basis_usdc;

    event::emit(ReceiptDepositedV2 {
        position_id: pos.id.to_inner(),
        venue,
        basis_added: basis_usdc,
        basis_total: pos.basis_usdc,
    });
}

/// Owner pulls a venue receipt back out of a v2 position. Rejects a
/// `basis_removed` larger than the tracked basis rather than clamping it.
public fun take_receipt_v2<R: key + store>(
    pos: &mut YieldPositionV2,
    venue: u8,
    basis_removed: u64,
    ctx: &TxContext,
): R {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    assert!(dof::exists_with_type<u8, R>(&pos.id, venue), ENoReceipt);
    assert!(basis_removed <= pos.basis_usdc, EBasisUnderflow);

    let receipt: R = dof::remove(&mut pos.id, venue);
    pos.active_venues = pos.active_venues & (0xFF ^ venue_bit(venue));
    pos.basis_usdc = pos.basis_usdc - basis_removed;

    event::emit(ReceiptRemovedV2 {
        position_id: pos.id.to_inner(),
        venue,
        basis_removed,
        basis_total: pos.basis_usdc,
    });
    receipt
}

// ───────────────────────────────────────────────────────────────────
// Rebalance authority — v2 owner controls

/// Owner arms (or re-arms) keeper rotation with fresh caps, expiry, and — the
/// fix for the unbound-registry defect — the ID of the ONE registry whose
/// worker set, global stop and circuit breaker this position will honor.
/// Passing a different registry to `begin_rotation_v2` later is rejected
/// before anything else is read.
///
/// Re-arming resets the spend accumulator, which is the owner's own decision
/// about their own position; the caps and expiry they pass bound what follows.
public fun enable_rebalance_v2(
    pos: &mut YieldPositionV2,
    registry: &RebalanceRegistryV2,
    max_per_rotation: u64,
    max_per_window: u64,
    expires_at_ms: u64,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    assert!(max_per_rotation > 0, EInvalidCaps);
    // A window cap below one rotation would make the per-rotation cap a lie.
    assert!(max_per_window >= max_per_rotation, EInvalidCaps);
    let now = clock.timestamp_ms();
    assert!(expires_at_ms > now, ERebalanceExpired);

    let registry_id = registry.id.to_inner();
    pos.rebalance_enabled = true;
    pos.rebalance_paused = false;
    pos.registry_id = option::some(registry_id);
    pos.max_per_rotation = max_per_rotation;
    pos.max_per_window = max_per_window;
    pos.spent_in_window = 0;
    pos.window_start_ms = now;
    pos.expires_at_ms = expires_at_ms;

    event::emit(RebalanceArmed {
        position_id: pos.id.to_inner(),
        registry_id,
        max_per_rotation,
        max_per_window,
        expires_at_ms,
    });
}

/// Owner kill switch. Emits only on a real transition and never aborts on a
/// redundant call: this is the panic button, and a failed transaction is the
/// wrong answer to "pause it again".
public fun set_rebalance_paused_v2(pos: &mut YieldPositionV2, paused: bool, ctx: &TxContext) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    if (pos.rebalance_paused != paused) {
        pos.rebalance_paused = paused;
        event::emit(RebalancePauseSet { position_id: pos.id.to_inner(), paused });
    }
}

/// Owner hard-disables rotation and DROPS the registry binding, so a later
/// re-arm must name a registry again rather than silently inheriting one.
public fun disable_rebalance_v2(pos: &mut YieldPositionV2, ctx: &TxContext) {
    assert!(ctx.sender() == pos.owner, ENotOwner);
    if (pos.rebalance_enabled || pos.registry_id.is_some()) {
        pos.rebalance_enabled = false;
        pos.registry_id = option::none();
        event::emit(RebalanceDisarmed { position_id: pos.id.to_inner() });
    }
}

// ───────────────────────────────────────────────────────────────────
// Rotation — v2, keeper-signed, bracketed by the hot potato

/// Begin a rotation: validate the registry binding FIRST, then the global
/// stop, the worker set, the inline caps and the venue allowlist; remove the
/// SOURCE receipt and hand it back alongside a `RotationTicketV2`.
///
/// The keeper's PTB then composes `<from>::withdraw → USDC → <to>::deposit`
/// through an in-package venue adapter, which attests the landed value as a
/// `VenueDeposit`, and MUST call `end_rotation_v2`. Until such an adapter is
/// published, no transaction that starts here can complete — the rotation
/// aborts whole and moves nothing, which is the intended fail-closed posture.
public fun begin_rotation_v2<R: key + store>(
    pos: &mut YieldPositionV2,
    registry: &RebalanceRegistryV2,
    from_venue: u8,
    to_venue: u8,
    amount: u64,
    clock: &Clock,
    ctx: &TxContext,
): (R, RotationTicketV2) {
    // FIRST: is this even the registry the owner delegated to? Without this,
    // an attacker mints their own registry, names themselves a worker, and
    // every check below reads their own answers.
    assert!(pos.registry_id.contains(&registry.id.to_inner()), EWrongRegistry);
    // Global stop before per-caller work: a leaked keeper key is stopped here.
    assert!(!registry.rotation_paused, ERotationPaused);
    assert!(registry.workers.contains(&ctx.sender()), EWrongWorker);

    assert!(pos.rebalance_enabled, ERebalanceDisabled);
    assert!(!pos.rebalance_paused, ERebalancePaused);
    let now = clock.timestamp_ms();
    assert!(now < pos.expires_at_ms, ERebalanceExpired);
    assert!(amount > 0, EZeroAmount);
    assert!(amount <= pos.max_per_rotation, EAmountExceedsCap);

    // Venue allowlist + circuit breaker: may rotate OUT of a paused venue,
    // never INTO one.
    assert!(is_known_venue(from_venue) && is_known_venue(to_venue), EVenueNotAllowed);
    assert!(from_venue != to_venue, ESameVenue);
    assert!(registry.paused_venues & venue_bit(to_venue) == 0, EVenuePaused);
    assert!(dof::exists_with_type<u8, R>(&pos.id, from_venue), ENoReceipt);
    // Reject an occupied destination HERE, not later inside `dof::add` — v1
    // failed with a raw framework abort only after the external withdraw and
    // deposit legs had already run.
    assert!(!dof::exists(&pos.id, to_venue), EVenueOccupied);

    let (spent, window_start) = decayed_spend(pos.spent_in_window, pos.window_start_ms, now);
    assert!(spent <= pos.max_per_window, EDailyCapExceeded);
    assert!(amount <= pos.max_per_window - spent, EDailyCapExceeded);

    pos.spent_in_window = spent + amount;
    pos.window_start_ms = window_start;

    let receipt: R = dof::remove(&mut pos.id, from_venue);
    pos.active_venues = pos.active_venues & (0xFF ^ venue_bit(from_venue));

    let ticket = RotationTicketV2 {
        position_id: pos.id.to_inner(),
        from_venue,
        to_venue,
        amount,
    };
    (receipt, ticket)
}

/// Close a rotation: store the destination receipt and consume the ticket.
///
/// Two bindings, not one. `ticket.position_id` proves the funds land back in
/// THIS position, and `deposit` — a sealed attestation only an in-package
/// venue adapter can mint — proves the destination receipt is the one that
/// venue just issued for at least `amount` less the compiled slippage floor.
/// A keeper cannot substitute a worthless struct from their own package,
/// because they cannot construct the attestation at all.
public fun end_rotation_v2<R2: key + store>(
    pos: &mut YieldPositionV2,
    new_receipt: R2,
    deposit: VenueDeposit,
    ticket: RotationTicketV2,
    clock: &Clock,
) {
    let RotationTicketV2 { position_id, from_venue, to_venue, amount } = ticket;
    let VenueDeposit { venue: deposited_venue, value: value_in } = deposit;

    assert!(position_id == pos.id.to_inner(), EWrongPosition);
    assert!(deposited_venue == to_venue, EWrongVenueAttestation);
    assert!(value_in >= rotation_value_floor(amount), EValueBelowFloor);
    assert!(!dof::exists(&pos.id, to_venue), EVenueOccupied);

    dof::add(&mut pos.id, to_venue, new_receipt);
    pos.active_venues = pos.active_venues | venue_bit(to_venue);
    pos.rotations_total = pos.rotations_total + 1;

    event::emit(RotatedV2 {
        position_id: pos.id.to_inner(),
        from_venue,
        to_venue,
        amount,
        value_in,
        ts_ms: clock.timestamp_ms(),
    });
}

// ───────────────────────────────────────────────────────────────────
// Registry admin — v1 (worker set + circuit breaker + admin rotation)

/// UNSAFE / SUPERSEDED — kept only because published functions cannot be
/// removed. This is permissionless and makes the caller `admin`, so a
/// `RebalanceRegistry` proves nothing about who created it. The v1 rotation
/// path that trusted an arbitrary registry is disabled above, and
/// `RebalanceRegistryV2` can only be issued from the canonical legacy registry
/// by its admin. Do not call this.
public fun new_registry(ctx: &mut TxContext) {
    transfer::share_object(RebalanceRegistry {
        id: object::new(ctx), admin: ctx.sender(), workers: vector[], paused_venues: 0,
    });
}

/// Add a keeper to the legacy registry. Bounded and duplicate-tolerant (a
/// published function that used to no-op on a duplicate keeps doing so).
public fun add_worker(reg: &mut RebalanceRegistry, worker: address, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    if (!reg.workers.contains(&worker)) {
        assert!(reg.workers.length() < MAX_WORKERS, EWorkerLimit);
        reg.workers.push_back(worker);
        event::emit(WorkerAdded { registry_id: reg.id.to_inner(), worker });
    }
}

/// AUDIT FIX: revoke a keeper from the legacy registry. There was no way to do
/// this, so a leaked keeper key was permanent. This still matters after the v2
/// registry exists: anyone calling the retired v1 package id WITH this
/// registry reads this live worker set.
public fun remove_worker(reg: &mut RebalanceRegistry, worker: address, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    let (found, idx) = reg.workers.index_of(&worker);
    assert!(found, EWorkerNotFound);
    reg.workers.remove(idx);
    event::emit(WorkerRemoved { registry_id: reg.id.to_inner(), worker });
}

public fun set_venue_paused(reg: &mut RebalanceRegistry, venue: u8, paused: bool, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(is_known_venue(venue), EVenueNotAllowed);
    let was_paused = reg.paused_venues & venue_bit(venue) != 0;
    reg.paused_venues = if (paused) reg.paused_venues | venue_bit(venue)
        else reg.paused_venues & (0xFF ^ venue_bit(venue));
    if (was_paused != paused) {
        event::emit(VenuePauseSet { registry_id: reg.id.to_inner(), venue, paused });
    }
}

/// AUDIT FIX: start a delayed two-step admin handoff on the legacy registry.
/// `admin` was immutable with no successor, so a lost key froze the circuit
/// breaker — and, after this upgrade, would also make the canonical v2
/// registry unissuable. The pending state lives in a dynamic field because the
/// published struct cannot gain one.
public fun begin_admin_transfer(
    reg: &mut RebalanceRegistry,
    new_admin: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(new_admin != @0x0, ENotOwner);
    assert!(new_admin != reg.admin, ENoStateChange);
    assert!(!df::exists(&reg.id, PendingAdminKey {}), EPendingTransferExists);

    let now = clock.timestamp_ms();
    df::add(&mut reg.id, PendingAdminKey {}, PendingAdminTransfer {
        new_admin,
        scheduled_at_ms: now,
    });

    event::emit(AdminTransferStarted {
        registry_id: reg.id.to_inner(),
        current_admin: reg.admin,
        pending_admin: new_admin,
        executable_after_ms: now + ADMIN_TRANSFER_DELAY_MS,
    });
}

/// The named successor claims the legacy registry after the delay. Acceptance
/// by the successor — not assignment by the outgoing admin — is what proves
/// the new key is usable before the old one loses authority.
public fun accept_admin_transfer(reg: &mut RebalanceRegistry, clock: &Clock, ctx: &TxContext) {
    assert!(df::exists(&reg.id, PendingAdminKey {}), ENoPendingTransfer);
    let PendingAdminTransfer { new_admin, scheduled_at_ms } =
        df::remove<PendingAdminKey, PendingAdminTransfer>(&mut reg.id, PendingAdminKey {});
    assert!(ctx.sender() == new_admin, EWrongPendingAcceptor);
    assert!(clock.timestamp_ms() >= scheduled_at_ms + ADMIN_TRANSFER_DELAY_MS, EDelayNotElapsed);

    let old_admin = reg.admin;
    reg.admin = new_admin;

    event::emit(AdminTransferAccepted { registry_id: reg.id.to_inner(), old_admin, new_admin });
}

public fun cancel_admin_transfer(reg: &mut RebalanceRegistry, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(df::exists(&reg.id, PendingAdminKey {}), ENoPendingTransfer);
    let PendingAdminTransfer { new_admin, .. } =
        df::remove<PendingAdminKey, PendingAdminTransfer>(&mut reg.id, PendingAdminKey {});

    event::emit(AdminTransferCancelled {
        registry_id: reg.id.to_inner(),
        was_pending_admin: new_admin,
    });
}

// ───────────────────────────────────────────────────────────────────
// Registry admin — v2

/// Issue THE canonical `RebalanceRegistryV2`, exactly once, from the canonical
/// legacy registry, by that registry's admin.
///
/// WHY NOT A ONE-TIME WITNESS: an OTW is only produced when a package is first
/// published and can only be consumed by `init`, which upgrades never rerun.
/// This lineage published without an `init`, so no OTW and no `Publisher` can
/// ever be obtained here — an `init`-gated constructor added now would be dead
/// code pretending to be a gate. The equivalent property is built instead from
/// what the lineage does have: a compiled pin to the one registry the deployer
/// already shared, its admin's signature, and a one-shot marker stored on that
/// registry so a second issuance aborts.
public fun new_registry_v2(legacy: &mut RebalanceRegistry, ctx: &mut TxContext) {
    assert!(
        legacy.id.to_inner() == object::id_from_address(CANONICAL_LEGACY_REGISTRY),
        ENotCanonicalRegistry,
    );
    assert!(ctx.sender() == legacy.admin, ENotOwner);
    assert!(!df::exists(&legacy.id, RegistryV2Key {}), ERegistryV2Exists);

    let reg = RebalanceRegistryV2 {
        id: object::new(ctx),
        admin: legacy.admin,
        pending_admin: option::none(),
        workers: vector[],
        paused_venues: 0,
        rotation_paused: false,
    };
    let registry_id = reg.id.to_inner();
    df::add(&mut legacy.id, RegistryV2Key {}, registry_id);

    event::emit(RegistryV2Created {
        registry_id,
        legacy_registry_id: legacy.id.to_inner(),
    });
    transfer::share_object(reg);
}

/// Add a keeper. Duplicates are rejected rather than ignored, so the bound
/// below counts real keepers and every emitted event is a real transition.
public fun add_worker_v2(reg: &mut RebalanceRegistryV2, worker: address, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(worker != @0x0, ENotOwner);
    assert!(!reg.workers.contains(&worker), EWorkerExists);
    assert!(reg.workers.length() < MAX_WORKERS, EWorkerLimit);

    reg.workers.push_back(worker);

    event::emit(WorkerAdded { registry_id: reg.id.to_inner(), worker });
}

/// Revoke a keeper. The whole point of a bounded, mutable worker set.
public fun remove_worker_v2(reg: &mut RebalanceRegistryV2, worker: address, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    let (found, idx) = reg.workers.index_of(&worker);
    assert!(found, EWorkerNotFound);

    reg.workers.remove(idx);

    event::emit(WorkerRemoved { registry_id: reg.id.to_inner(), worker });
}

/// Per-venue circuit breaker: blocks rotating INTO `venue`, never out of it.
public fun set_venue_paused_v2(
    reg: &mut RebalanceRegistryV2,
    venue: u8,
    paused: bool,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(is_known_venue(venue), EVenueNotAllowed);
    let was_paused = reg.paused_venues & venue_bit(venue) != 0;
    assert!(was_paused != paused, ENoStateChange);

    reg.paused_venues = if (paused) reg.paused_venues | venue_bit(venue)
        else reg.paused_venues & (0xFF ^ venue_bit(venue));

    event::emit(VenuePauseSet { registry_id: reg.id.to_inner(), venue, paused });
}

/// AUDIT FIX: the global rotation stop. The per-venue breaker only ever
/// blocked rotating INTO a venue, so a leaked keeper key could still rotate
/// funds OUT of every venue; this halts rotation for every position bound to
/// this registry and is checked before any other rotation guard. It cannot
/// touch owner-signed deposits or withdrawals — a pause must never trap a
/// user's own exit.
public fun set_rotation_paused(reg: &mut RebalanceRegistryV2, paused: bool, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(reg.rotation_paused != paused, ENoStateChange);

    reg.rotation_paused = paused;

    event::emit(RotationPauseSet { registry_id: reg.id.to_inner(), paused });
}

public fun begin_admin_transfer_v2(
    reg: &mut RebalanceRegistryV2,
    new_admin: address,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(new_admin != @0x0, ENotOwner);
    assert!(new_admin != reg.admin, ENoStateChange);
    assert!(reg.pending_admin.is_none(), EPendingTransferExists);

    let now = clock.timestamp_ms();
    reg.pending_admin.fill(PendingAdminTransfer { new_admin, scheduled_at_ms: now });

    event::emit(AdminTransferStarted {
        registry_id: reg.id.to_inner(),
        current_admin: reg.admin,
        pending_admin: new_admin,
        executable_after_ms: now + ADMIN_TRANSFER_DELAY_MS,
    });
}

public fun accept_admin_transfer_v2(
    reg: &mut RebalanceRegistryV2,
    clock: &Clock,
    ctx: &TxContext,
) {
    assert!(reg.pending_admin.is_some(), ENoPendingTransfer);
    let PendingAdminTransfer { new_admin, scheduled_at_ms } = reg.pending_admin.extract();
    assert!(ctx.sender() == new_admin, EWrongPendingAcceptor);
    assert!(clock.timestamp_ms() >= scheduled_at_ms + ADMIN_TRANSFER_DELAY_MS, EDelayNotElapsed);

    let old_admin = reg.admin;
    reg.admin = new_admin;

    event::emit(AdminTransferAccepted { registry_id: reg.id.to_inner(), old_admin, new_admin });
}

public fun cancel_admin_transfer_v2(reg: &mut RebalanceRegistryV2, ctx: &TxContext) {
    assert!(ctx.sender() == reg.admin, ENotOwner);
    assert!(reg.pending_admin.is_some(), ENoPendingTransfer);
    let PendingAdminTransfer { new_admin, .. } = reg.pending_admin.extract();

    event::emit(AdminTransferCancelled {
        registry_id: reg.id.to_inner(),
        was_pending_admin: new_admin,
    });
}

// ───────────────────────────────────────────────────────────────────
// Package functions

/// Mint the sealed attestation that closes a rotation. `public(package)` on
/// purpose: only a venue adapter module inside this package — one that has
/// actually read the destination protocol's balance for this position — may
/// call it. No such adapter is published yet; adding one is a compatible
/// upgrade (a new module), and is the single change that turns keeper rotation
/// back on.
public(package) fun new_venue_deposit(venue: u8, value: u64): VenueDeposit {
    assert!(is_known_venue(venue), EVenueNotAllowed);
    VenueDeposit { venue, value }
}

// ───────────────────────────────────────────────────────────────────
// Private functions

/// Bit for `venue` in the `u8` venue bitset.
///
/// AUDIT FIX: total. It used to underflow at `v = 0` and shift-overflow at
/// `v >= 9`, aborting with a raw arithmetic error; every call site happened to
/// be guarded first, which is exactly the kind of coincidence an upgrade
/// breaks. It now aborts with a named code on any id outside the bitset.
fun venue_bit(v: u8): u8 {
    assert!(v >= 1 && v <= MAX_VENUE_ID, EVenueNotAllowed);
    1u8 << (v - 1)
}

/// Drain the rotation spend accumulator linearly toward zero over one window,
/// returning `(spent_after_decay, new_window_start_ms)`. Total: a clock that
/// reports a time at or before the window start leaves the accumulator alone.
fun decayed_spend(spent: u64, window_start_ms: u64, now_ms: u64): (u64, u64) {
    if (now_ms <= window_start_ms) return (spent, window_start_ms);
    let elapsed = now_ms - window_start_ms;
    if (elapsed >= REBALANCE_WINDOW_MS) return (0, now_ms);
    // u128 because `spent * elapsed` overflows u64 for realistic values.
    let drained = (
        ((spent as u128) * (elapsed as u128) / (REBALANCE_WINDOW_MS as u128)) as u64,
    );
    (spent - drained, now_ms)
}

/// Minimum value the destination must receive for a rotation of `amount`.
/// Compiled policy — never a keeper-supplied minimum, because the keeper is
/// the party this floor exists to bound.
fun rotation_value_floor(amount: u64): u64 {
    let slip = (
        ((amount as u128) * (MAX_ROTATION_SLIPPAGE_BPS as u128) / (BPS_DENOM as u128)) as u64,
    );
    amount - slip
}

// ───────────────────────────────────────────────────────────────────
// Reads

public fun owner(pos: &YieldPosition): address { pos.owner }
public fun basis_usdc(pos: &YieldPosition): u64 { pos.basis_usdc }
public fun active_venues(pos: &YieldPosition): u8 { pos.active_venues }
public fun rotations_total(pos: &YieldPosition): u64 { pos.rotations_total }
public fun rebalance_enabled(pos: &YieldPosition): bool { pos.rebalance_enabled }
public fun holds(pos: &YieldPosition, venue: u8): bool { dof::exists(&pos.id, venue) }

public fun owner_v2(pos: &YieldPositionV2): address { pos.owner }
public fun basis_usdc_v2(pos: &YieldPositionV2): u64 { pos.basis_usdc }
public fun active_venues_v2(pos: &YieldPositionV2): u8 { pos.active_venues }
public fun rotations_total_v2(pos: &YieldPositionV2): u64 { pos.rotations_total }
public fun rebalance_enabled_v2(pos: &YieldPositionV2): bool { pos.rebalance_enabled }
public fun rebalance_paused_v2(pos: &YieldPositionV2): bool { pos.rebalance_paused }
/// The registry this position's rebalance authority is bound to, if armed.
public fun bound_registry_id(pos: &YieldPositionV2): Option<ID> { pos.registry_id }
public fun spent_in_window(pos: &YieldPositionV2): u64 { pos.spent_in_window }
public fun holds_v2(pos: &YieldPositionV2, venue: u8): bool { dof::exists(&pos.id, venue) }

public fun registry_admin(reg: &RebalanceRegistry): address { reg.admin }
public fun is_worker(reg: &RebalanceRegistry, addr: address): bool { reg.workers.contains(&addr) }
public fun worker_count(reg: &RebalanceRegistry): u64 { reg.workers.length() }

public fun registry_admin_v2(reg: &RebalanceRegistryV2): address { reg.admin }
public fun is_worker_v2(reg: &RebalanceRegistryV2, addr: address): bool {
    reg.workers.contains(&addr)
}
public fun worker_count_v2(reg: &RebalanceRegistryV2): u64 { reg.workers.length() }
public fun rotation_paused(reg: &RebalanceRegistryV2): bool { reg.rotation_paused }
public fun paused_venues_v2(reg: &RebalanceRegistryV2): u8 { reg.paused_venues }

/// The legacy registry this package anchors `new_registry_v2` to. Exposed so
/// ops can verify the compiled pin against the live shared object.
public fun canonical_legacy_registry(): address { CANONICAL_LEGACY_REGISTRY }

// ───────────────────────────────────────────────────────────────────
// Test-Only Functions

/// The canonical-registry pin makes the production constructor uncallable in
/// a test VM (no object can be given a chosen id), so tests build the v2
/// registry directly. Not compiled into published bytecode.
#[test_only]
public fun new_registry_v2_for_testing(
    admin: address,
    ctx: &mut TxContext,
): RebalanceRegistryV2 {
    RebalanceRegistryV2 {
        id: object::new(ctx),
        admin,
        pending_admin: option::none(),
        workers: vector[],
        paused_venues: 0,
        rotation_paused: false,
    }
}

/// Stand-in for the venue adapter that does not exist yet. Only a test module
/// — which is part of this package — can reach `new_venue_deposit`, which is
/// exactly the property `end_rotation_v2` relies on.
#[test_only]
public fun new_venue_deposit_for_testing(venue: u8, value: u64): VenueDeposit {
    new_venue_deposit(venue, value)
}

#[test_only]
public fun venue_bit_for_testing(v: u8): u8 { venue_bit(v) }

#[test_only]
public fun decayed_spend_for_testing(
    spent: u64,
    window_start_ms: u64,
    now_ms: u64,
): (u64, u64) {
    decayed_spend(spent, window_start_ms, now_ms)
}

#[test_only]
public fun rotation_value_floor_for_testing(amount: u64): u64 { rotation_value_floor(amount) }
