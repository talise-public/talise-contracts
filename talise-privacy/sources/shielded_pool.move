/// Talise privacy — the shielded pool (Workstream A, mirrors `vortex.move`).
///
/// `ShieldedPool<phantom CoinType>` is a shared object that custodies a single
/// `Balance<CoinType>` and the spent-nullifier set. The private representation
/// is the NOTE (a commitment in the Merkle tree); there is no wrapped coin.
/// One `transact()` performs deposit / private-transfer / withdraw, gated by a
/// Groth16 proof.
///
/// `process_transaction` ORDERING IS THE SPEC:
///   0. package version    (a superseded generation touches nothing)   — fatal
///   1. pool-address bind  (anti cross-pool replay)                    — fatal
///   2. known-root         (proof targets a real root)
///   3. relayer            (submitter == named relayer)
///  3b. relayer-fee policy (F-1 fix; cleartext-only, ADDS refusals)
///  3c. recipient shape    (a withdraw names a destination; others do not)
///   4. public-value tie   (proof.public_value == ext.public_value)    — fatal
///   5. nullifier-unspent  (no double-spend, incl. n0 == n1)
///   6. groth16 verify     (soundness — AND the ext-data binding, see below)
///   7. compliance gate    (AFTER verify; can only ADD refusals)
///   8. coin move          (deposit in / withdraw out TO THE COMMITTED RECIPIENT)
///   9. write nullifiers   (+ emit NullifierSpent)
///  10. append_pair        (+ emit NewCommitment x2)
///  11. relayer fee
///  12. value-conservation invariant (Δbalance == signed public value) — fatal
///
/// ── PHASE-0 SECURITY FIX (F-1, permissionless pool drain) ──────────────────
/// Before Phase 0, step 11 paid `ext_data.relayer_fee()` out of `self.balance`
/// with no cap, no relayer restriction, and — on the private leg
/// (`ext_data.value() == 0`) — no compliance gate at all. Three changes closed
/// it and each still stands alone: step 3b `assert_relayer_fee`, step 7's
/// `paused` assertion moved above the `value == 0` early return, and step 12's
/// runtime `assert_value_conserved`.
///
/// ── PHASE-1 SECURITY FIX (a proof was a BEARER INSTRUMENT) ─────────────────
/// Two independent defects, both of which required a new verifying key and a
/// fresh publish (they change the constraint system; see `constants.move`):
///
///   D-1  The circuit's Merkle gadget took no index — it inferred left/right
///        from the path contents. But `path_index` is hashed into the nullifier.
///        So one note could be proved at ANY index: same note, same valid Merkle
///        proof, a DIFFERENT nullifier each time. Every such withdrawal
///        satisfied value conservation, so the pool drained. Fixed in
///        `circuit/src/merkle_tree.rs` + `circuit/src/circuit/mod.rs`: the index
///        is decomposed to bits, the bits above the tree height are forced to
///        zero, and those bits drive the hashing order.
///
///   D-2  NOTHING in the public inputs committed to the recipient, the relayer
///        or the fee, and step 8 RETURNED the withdrawal coin to the PTB caller.
///        So whoever landed the transaction took the money: a relayer handed a
///        user's proof routed the coin to itself, spent the user's nullifiers,
///        and the user got nothing. Fixed by (a) `ExtData` gaining an explicit
///        `recipient` that step 8 now `public_transfer`s to, and (b) public
///        input 0 becoming `poseidon_bn254([pool_field, ext_data.hash()])` — see
///        `proof.move`'s header for why this is folded into an EXISTING slot
///        rather than added as a ninth (`sui::groth16` caps a proof at eight).
///
/// ── COMPLIANCE: WHAT THIS MODULE ACTUALLY DOES ─────────────────────────────
/// This header used to claim the public legs screened against
/// `talise::compliance::assert_clear_external`. They do not, and never did:
/// `Move.toml` declares an EMPTY `[dependencies]` and no `use talise::` appears
/// anywhere in `sources/`. The claim is removed rather than left standing,
/// because a header asserting sanctions screening that does not exist is worse
/// than no header. What `assert_compliant` really enforces is listed at its
/// definition: a bounded kill switch plus per-leg value caps. Wiring the shared
/// registry is tracked as phase-2 work and is NOT done here.
module talise_privacy::shielded_pool;

use std::{ascii::String, type_name};
use sui::{
    balance::{Self, Balance},
    clock::Clock,
    coin::{Self, Coin},
    dynamic_field as df,
    dynamic_object_field as dof,
    groth16::{Self, Curve, PreparedVerifyingKey},
    package::{Self, Publisher},
    table::{Self, Table},
    transfer::Receiving
};
use talise_privacy::{
    constants,
    events,
    ext_data::ExtData,
    merkle::{Self, MerkleTree},
    note_account::NoteAccount,
    proof::Proof
};

// Local mirrors of the canonical 8xx registry in `errors.move` — declared here
// so each `assert!` names a same-module constant (the W04005 lint + the
// `yield_router` idiom). Keep numbers in sync with `errors.move`.
const EProofRootNotKnown: u64 = 800;
const EInvalidProof: u64 = 801;
const EInvalidPool: u64 = 802;
const ENullifierAlreadySpent: u64 = 803;
const EInvalidPublicValue: u64 = 804;
const EInvalidDepositValue: u64 = 805;
const EPoolAlreadyExists: u64 = 807;
const EComplianceRefused: u64 = 810;
const EInvalidRelayerFee: u64 = 811;
const EValueNotConserved: u64 = 812;
const EDuplicateNullifier: u64 = 814;
const EWrongVersion: u64 = 815;
const ENotAuthorized: u64 = 816;
const EInvalidCap: u64 = 817;
const EInvalidPauseWindow: u64 = 818;

// === Constants ===

/// IMMUTABLE ceiling on a relayer fee, in basis points of the CLEARTEXT public
/// leg value (`ext_data.value()`). 500 bps == 5%.
///
/// This is a hard-coded module constant on purpose: `RelayerPolicy.max_fee` is
/// operator-settable and therefore only as trustworthy as the `PoolAdminCap`,
/// whereas this bound cannot be raised by any admin, compromised or not. It is
/// expressed relative to `value` (not as an absolute amount) because
/// `ShieldedPool` is generic over `CoinType` and decimals differ per coin.
const MAX_RELAYER_FEE_BPS: u64 = 500;

const BPS_DENOMINATOR: u64 = 10_000;

/// The LONGEST a single pause may run: 72 hours in milliseconds.
///
/// A pause covers the withdraw leg, so an open-ended pause strands every note in
/// the pool permanently. `PoolAdminCap` has no rotation, so "the operator will
/// unpause" is not an invariant — a lost cap makes it impossible and a stolen cap
/// makes it hostile. Bounding the window means the exit is always reachable
/// without anyone's cooperation: the pause expires on the `Clock`.
///
/// RESIDUAL RISK, stated plainly: a holder of a stolen cap can re-pause each time
/// the window lapses. This bound converts "funds locked forever" into "funds
/// locked in 72-hour increments by an attacker who also has the cap"; closing
/// that gap requires cap rotation/revocation, which is deliberately NOT in this
/// change.
const MAX_PAUSE_MS: u64 = 72 * 60 * 60 * 1000;

// === Structs ===

/// One-time witness — claims the package `Publisher` in `init`.
public struct SHIELDED_POOL has drop {}

/// Key for the Merkle tree stored as a dynamic object field on the pool
/// (same dof idiom as `yield_router`'s venue receipts).
public struct MerkleTreeKey() has copy, drop, store;

/// Key for the `RelayerPolicy` stored as a dynamic FIELD on the pool.
///
/// Kept as a dynamic field (rather than two more `ShieldedPool` fields) because
/// that is how it shipped and moving it now would buy nothing.
public struct RelayerPolicyKey() has copy, drop, store;

/// Who may charge a relayer fee, and the operator's absolute per-tx ceiling.
///
/// The zero value (`@0x0`, 0) is CLOSED: no relayer is official and no fee may
/// be paid.
public struct RelayerPolicy has copy, drop, store {
    /// The ONE address that may receive a fee. `@0x0` == fees closed.
    relayer: address,
    /// Absolute per-transaction fee cap in `CoinType` units. 0 == fees closed.
    /// Only ever TIGHTENS `MAX_RELAYER_FEE_BPS`; it can never loosen it.
    max_fee: u64,
}

public struct ShieldedPool<phantom CoinType> has key {
    id: UID,
    /// Operational package generation. Asserted FIRST in every mutating entry
    /// point. Old published package versions stay callable forever on Sui, so
    /// without this seam a future fix could not retire the code it replaces —
    /// which is exactly the position this package was in when D-1 and D-2 were
    /// found. `migrate` advances it.
    version: u64,
    curve: Curve,
    vk: PreparedVerifyingKey,
    balance: Balance<CoinType>,
    nullifier_hashes: Table<u256, bool>,
    // ── Compliance gate (fail-closed; all PoolAdminCap-gated) ──
    /// Kill switch, as an EXPIRY rather than a flag: the pool is paused while
    /// `clock.timestamp_ms() < paused_until_ms`. `0` means never paused. See
    /// `MAX_PAUSE_MS` for why this cannot be open-ended.
    paused_until_ms: u64,
    /// Max cleartext value for a single deposit leg.
    ///
    /// `none` == deliberately UNLIMITED. It used to be `0 == unlimited`, which
    /// meant a pool created with defaults and never `set_caps`'d had no cap at
    /// all while looking, in storage, exactly like a pool whose cap was zero.
    /// The disabled state is now a different inhabitant of the type from every
    /// enabled one, and `new` refuses to guess — the caller must choose.
    max_deposit: Option<u64>,
    /// Max cleartext value for a single withdraw leg. Same semantics.
    max_withdraw: Option<u64>,
}

public struct Registry has key {
    id: UID,
    /// Operational package generation; see `ShieldedPool.version`.
    version: u64,
    /// CoinType type-name -> pool address.
    pools: Table<String, address>,
}

/// Capability that authorizes compliance-knob changes on a pool. Held by the
/// pool operator; minted once when the pool is created.
public struct PoolAdminCap has key, store {
    id: UID,
    /// The pool this cap governs (bind so one cap can't configure another pool).
    pool: address,
}

// === Initializer ===

fun init(otw: SHIELDED_POOL, ctx: &mut TxContext) {
    // The `Publisher` is what gates `new` — see its doc comment.
    transfer::public_transfer(package::claim(otw, ctx), ctx.sender());
    transfer::share_object(Registry {
        id: object::new(ctx),
        version: constants::package_version!(),
        pools: table::new(ctx),
    });
}

// === Mutative Functions ===

/// Create a pool for `CoinType`. Returns the pool (caller shares it) and the
/// `PoolAdminCap` bound to it. One pool per CoinType, enforced via the registry.
///
/// ── WHY THIS TAKES A `Publisher` ───────────────────────────────────────────
/// This used to be `public` and unauthenticated. Creating a pool PERMANENTLY
/// claims the CoinType's slot in the shared registry (`EPoolAlreadyExists` has
/// no counterpart that frees it) and mints its `PoolAdminCap`. So anyone could
/// squat the canonical pool for USDsui — becoming its operator, holding the cap
/// that sets the relayer policy and the kill switch, and permanently blocking
/// the real one — for the price of one transaction. Gating on the package
/// `Publisher` makes pool creation an act of the deployer.
///
/// `max_deposit` / `max_withdraw` are REQUIRED and have no default. `none` means
/// "deliberately unlimited"; `some(v)` requires `v > 0`, because a zero cap
/// refuses every transaction and is never what a caller means.
public fun new<CoinType>(
    publisher: &Publisher,
    registry: &mut Registry,
    max_deposit: Option<u64>,
    max_withdraw: Option<u64>,
    ctx: &mut TxContext,
): (ShieldedPool<CoinType>, PoolAdminCap) {
    registry.assert_version();
    assert!(publisher.from_module<Registry>(), ENotAuthorized);
    assert_cap_choice(&max_deposit);
    assert_cap_choice(&max_withdraw);

    let id = type_name::with_defining_ids<CoinType>().into_string();
    assert!(!registry.pools.contains(id), EPoolAlreadyExists);

    let curve = groth16::bn254();

    let mut pool = ShieldedPool {
        id: object::new(ctx),
        version: constants::package_version!(),
        vk: groth16::prepare_verifying_key(&curve, &constants::verifying_key!()),
        curve,
        balance: balance::zero(),
        nullifier_hashes: table::new(ctx),
        paused_until_ms: 0,
        max_deposit,
        max_withdraw,
    };

    let pool_address = pool.id.to_address();
    registry.pools.add(id, pool_address);
    dof::add(&mut pool.id, MerkleTreeKey(), merkle::new(ctx));
    // Fees start CLOSED. The operator must name an official relayer and an
    // absolute cap via `set_relayer_policy` before any fee can be paid.
    // (Attached AFTER `pool.id` is minted, so the pool's own address — which
    // proofs are bound to — is unchanged by this addition.)
    df::add(
        &mut pool.id,
        RelayerPolicyKey(),
        RelayerPolicy { relayer: @0x0, max_fee: 0 },
    );

    events::new_pool<CoinType>(pool_address, max_deposit, max_withdraw);

    let cap = PoolAdminCap { id: object::new(ctx), pool: pool_address };
    (pool, cap)
}

public fun share<CoinType>(pool: ShieldedPool<CoinType>) {
    transfer::share_object(pool);
}

/// Unsponsored path: caller supplies the deposit coin directly (deposit /
/// internal-transfer / withdraw). `hashed_secret` is ZERO in the public inputs.
///
/// Returns nothing. A withdrawal now goes to `ext_data.recipient()`, which the
/// proof commits to — it is no longer handed back to whoever assembled the PTB.
public fun transact<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    deposit: Coin<CoinType>,
    proof: Proof<CoinType>,
    ext_data: ExtData,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    // hashed_secret 0 == no `NoteAccount` bound (`note_account::new` refuses a
    // zero secret, so zero cannot collide with a real one).
    self.process_transaction(deposit, 0, proof, ext_data, clock, ctx)
}

/// Sponsored path: the deposit coin is swept from a `NoteAccount`'s inbox and
/// the account's `hashed_secret` is bound into the public inputs.
public fun transact_with_account<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    account: &mut NoteAccount,
    proof: Proof<CoinType>,
    ext_data: ExtData,
    coins: vector<Receiving<Coin<CoinType>>>,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    // Version FIRST: sweeping the account's inbox is a mutation, and a
    // superseded package generation should not reach it even though an abort
    // would roll it back.
    self.assert_version();

    let hashed_secret = account.hashed_secret();
    let deposit = account.receive(coins, ctx);
    self.process_transaction(deposit, hashed_secret, proof, ext_data, clock, ctx)
}

// === Version seam ===

/// Advance a pool to the running package generation.
///
/// Without this the version seam would be a one-way trap: a pool minted by
/// generation N could never be used by generation N+1. Only moves FORWARD, and
/// only to the compiled constant, so a wrong build cannot rewind a pool into a
/// generation whose guards it has already passed.
public fun migrate<CoinType>(self: &mut ShieldedPool<CoinType>, cap: &PoolAdminCap) {
    self.assert_cap(cap);
    assert!(self.version < constants::package_version!(), EWrongVersion);
    let old = self.version;
    self.version = constants::package_version!();
    events::version_migrated<CoinType>(self.id.to_address(), old, self.version);
}

/// Advance the registry to the running package generation. `Publisher`-gated for
/// the same reason `new` is — the registry is package-wide state.
public fun migrate_registry(self: &mut Registry, publisher: &Publisher) {
    assert!(publisher.from_module<Registry>(), ENotAuthorized);
    assert!(self.version < constants::package_version!(), EWrongVersion);
    self.version = constants::package_version!();
}

// === Compliance admin (PoolAdminCap-gated; fail-closed) ===

/// Pause the pool until `until_ms` (absolute, in `Clock` milliseconds).
///
/// The window must be in the future and at most `MAX_PAUSE_MS` from now, so the
/// pool's exit is always reachable — see `MAX_PAUSE_MS`. Re-pausing extends;
/// `unpause` clears immediately.
public fun set_paused<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    cap: &PoolAdminCap,
    clock: &Clock,
    until_ms: u64,
) {
    self.assert_version();
    self.assert_cap(cap);

    let now = clock.timestamp_ms();
    assert!(until_ms > now, EInvalidPauseWindow);
    assert!(until_ms - now <= MAX_PAUSE_MS, EInvalidPauseWindow);
    assert!(until_ms != self.paused_until_ms, EInvalidPauseWindow);

    let old = self.paused_until_ms;
    self.paused_until_ms = until_ms;
    events::pause_set<CoinType>(self.id.to_address(), old, until_ms);
}

/// Lift a pause immediately.
public fun unpause<CoinType>(self: &mut ShieldedPool<CoinType>, cap: &PoolAdminCap) {
    self.assert_version();
    self.assert_cap(cap);
    assert!(self.paused_until_ms != 0, EInvalidPauseWindow);

    let old = self.paused_until_ms;
    self.paused_until_ms = 0;
    events::pause_set<CoinType>(self.id.to_address(), old, 0);
}

/// Set the per-leg value caps. `none` == deliberately unlimited; `some(v)`
/// requires `v > 0`.
public fun set_caps<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    cap: &PoolAdminCap,
    max_deposit: Option<u64>,
    max_withdraw: Option<u64>,
) {
    self.assert_version();
    self.assert_cap(cap);
    assert_cap_choice(&max_deposit);
    assert_cap_choice(&max_withdraw);
    assert!(
        max_deposit != self.max_deposit || max_withdraw != self.max_withdraw,
        EInvalidCap,
    );

    let old_deposit = self.max_deposit;
    let old_withdraw = self.max_withdraw;
    self.max_deposit = max_deposit;
    self.max_withdraw = max_withdraw;
    events::caps_set<CoinType>(
        self.id.to_address(),
        old_deposit,
        old_withdraw,
        max_deposit,
        max_withdraw,
    );
}

/// Name the ONE relayer allowed to charge a fee, and its absolute per-tx cap.
///
/// Passing `@0x0` or `max_fee == 0` CLOSES fees entirely (the default state of
/// a freshly created pool). `max_fee` can only tighten `MAX_RELAYER_FEE_BPS`,
/// never loosen it — the bps ceiling is enforced independently in
/// `assert_relayer_fee`, so even a stolen `PoolAdminCap` cannot authorise a fee
/// larger than `MAX_RELAYER_FEE_BPS` of a public leg's cleartext value.
public fun set_relayer_policy<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    cap: &PoolAdminCap,
    relayer: address,
    max_fee: u64,
) {
    self.assert_version();
    self.assert_cap(cap);

    let key = RelayerPolicyKey();
    if (df::exists_with_type<RelayerPolicyKey, RelayerPolicy>(&self.id, key)) {
        let policy: &mut RelayerPolicy = df::borrow_mut(&mut self.id, key);
        assert!(policy.relayer != relayer || policy.max_fee != max_fee, EInvalidCap);
        policy.relayer = relayer;
        policy.max_fee = max_fee;
    } else {
        df::add(&mut self.id, key, RelayerPolicy { relayer, max_fee });
    };

    events::relayer_policy_set<CoinType>(self.id.to_address(), relayer, max_fee);
}

// === Public Views ===

public fun root<CoinType>(self: &ShieldedPool<CoinType>): u256 {
    // Explicit `merkle::` path (not method syntax) so this view is not mistaken
    // for self-recursion — it delegates to the merkle module, never itself.
    merkle::root(self.merkle_tree())
}

public fun is_known_root<CoinType>(self: &ShieldedPool<CoinType>, root: u256): bool {
    merkle::is_known_root(self.merkle_tree(), root)
}

public fun is_nullifier_spent<CoinType>(self: &ShieldedPool<CoinType>, nullifier: u256): bool {
    self.nullifier_hashes.contains(nullifier)
}

public fun next_index<CoinType>(self: &ShieldedPool<CoinType>): u64 {
    merkle::next_index(self.merkle_tree())
}

public fun balance_value<CoinType>(self: &ShieldedPool<CoinType>): u64 {
    self.balance.value()
}

public fun version<CoinType>(self: &ShieldedPool<CoinType>): u64 { self.version }

public fun registry_version(self: &Registry): u64 { self.version }

/// Is the pool paused RIGHT NOW? A pause is an expiry, so this needs the clock.
public fun is_paused<CoinType>(self: &ShieldedPool<CoinType>, clock: &Clock): bool {
    clock.timestamp_ms() < self.paused_until_ms
}

public fun paused_until_ms<CoinType>(self: &ShieldedPool<CoinType>): u64 {
    self.paused_until_ms
}

public fun max_pause_ms(): u64 { MAX_PAUSE_MS }

public fun caps<CoinType>(self: &ShieldedPool<CoinType>): (Option<u64>, Option<u64>) {
    (self.max_deposit, self.max_withdraw)
}

/// `(official_relayer, max_fee)`. `(@0x0, _)` or `(_, 0)` means fees are CLOSED.
public fun relayer_policy<CoinType>(self: &ShieldedPool<CoinType>): (address, u64) {
    let policy = self.relayer_policy_or_closed();
    (policy.relayer, policy.max_fee)
}

/// The immutable relative fee ceiling, in basis points of a public leg's value.
public fun max_relayer_fee_bps(): u64 { MAX_RELAYER_FEE_BPS }

public fun pool_address<CoinType>(registry: &Registry): Option<address> {
    let id = type_name::with_defining_ids<CoinType>().into_string();
    if (registry.pools.contains(id)) option::some(registry.pools[id])
    else option::none()
}

// === Private Functions ===

// (0) the operational version seam. Asserted before anything else so a
// superseded package generation cannot reach any guard, let alone any mutation.
fun assert_version<CoinType>(self: &ShieldedPool<CoinType>) {
    assert!(self.version == constants::package_version!(), EWrongVersion);
}

fun assert_registry_version(self: &Registry) {
    assert!(self.version == constants::package_version!(), EWrongVersion);
}

/// `none` (unlimited) is fine; `some(0)` is not. A zero cap refuses every
/// transaction on that leg, which is a pause wearing a cap's clothes.
fun assert_cap_choice(cap: &Option<u64>) {
    cap.do_ref!(|v| assert!(*v > 0, EInvalidCap));
}

fun assert_cap<CoinType>(self: &ShieldedPool<CoinType>, cap: &PoolAdminCap) {
    assert!(cap.pool == self.id.to_address(), EInvalidPool);
}

// (1) anti cross-pool replay — fatal.
//
// Public input 0 (`context`) already binds the pool cryptographically, so this
// is not the only line of defence. It is kept because it is cheap, runs first,
// and fails with a NAMED code: without it a cross-pool replay would surface as a
// generic `EInvalidProof` and be indistinguishable from a malformed proof.
fun assert_pool<CoinType>(self: &ShieldedPool<CoinType>, pool: address) {
    assert!(pool == self.id.to_address(), EInvalidPool);
}

// (2) the targeted root must be one the tree has held.
fun assert_root_is_known<CoinType>(self: &ShieldedPool<CoinType>, root: u256) {
    assert!(self.merkle_tree().is_known_root(root), EProofRootNotKnown);
}

// (4) the proof's public delta must equal the cleartext ext-data delta — fatal.
fun assert_public_value<CoinType>(proof: Proof<CoinType>, ext_data: &ExtData) {
    assert!(
        proof.public_value() == ext_data.public_value(),
        EInvalidPublicValue,
    );
}

// (3b) relayer-fee policy — the F-1 fix.
//
// This is a CLEARTEXT-ONLY check on `ext_data` (like step 3), so it runs
// pre-verify: it reads no witness, weakens no proof check, and can only ADD
// refusals. Placing it before step 4 also removes a latent u64 underflow —
// `ext_data.public_value()` computes `value - relayer_fee` on the deposit leg.
//
// NOTE ON WHAT CHANGED: the fee is now ALSO committed to by the proof (it is a
// field of the ExtData that public input 0 hashes), so a relayer can no longer
// raise it after the fact — the proof simply stops verifying. These bounds
// remain as the policy layer: they constrain what a fee may be even when the
// user and the relayer agree on it.
fun assert_relayer_fee<CoinType>(self: &ShieldedPool<CoinType>, ext_data: &ExtData) {
    let fee = ext_data.relayer_fee();
    if (fee == 0) return; // nothing is paid, so nothing needs bounding.

    let value = ext_data.value();

    // (a) THE DRAIN FIX. A fee is payable only on a PUBLIC leg. When
    //     `value == 0` the signed public value is `0`, so the SNARK authorises
    //     a net pool delta of zero and any fee at all would be value created
    //     from nothing. Abort rather than pay.
    assert!(value > 0, EInvalidRelayerFee);

    // (b) The fee must fit inside the value the proof committed to. This is
    //     implied by (c) while MAX_RELAYER_FEE_BPS <= BPS_DENOMINATOR, but it is
    //     stated explicitly because it is the invariant the two `value - fee`
    //     subtractions depend on (`ext_data::public_value` on the deposit leg,
    //     and the withdraw split at step 8). Keeping it here means neither can
    //     underflow no matter what the bps constant is later set to.
    assert!(fee <= value, EInvalidRelayerFee);

    // (c) IMMUTABLE relative ceiling — not raisable by any admin. u128 math so
    //     `value * MAX_RELAYER_FEE_BPS` cannot overflow.
    assert!(
        (fee as u128) * (BPS_DENOMINATOR as u128)
            <= (value as u128) * (MAX_RELAYER_FEE_BPS as u128),
        EInvalidRelayerFee,
    );

    // (d) Operator policy: exactly one official relayer, plus an absolute cap.
    //     Fail-closed — an unset/absent policy is `(@0x0, 0)` and refuses.
    //     Combined with step 3 (`assert_relayer`: a named relayer MUST be the
    //     submitter), a fee can only ever be paid to the official relayer AND
    //     only when that relayer is the one submitting the transaction.
    let policy = self.relayer_policy_or_closed();
    assert!(policy.relayer != @0x0, EInvalidRelayerFee);
    assert!(ext_data.relayer() == policy.relayer, EInvalidRelayerFee);
    assert!(fee <= policy.max_fee, EInvalidRelayerFee);
}

// (7) compliance gate — runs AFTER verify, can only ADD refusals. Internal
// transfers (value == 0) are cap-ungated by design, but the kill switch below
// applies to them too. Fail-closed.
//
// WHAT THIS IS NOT: there is no denylist, no allowlist, and no sanctions
// screening here. The module header used to claim otherwise. It is a bounded
// operator kill switch plus two per-leg value caps, and nothing else.
fun assert_compliant<CoinType>(
    self: &ShieldedPool<CoinType>,
    ext_data: &ExtData,
    clock: &Clock,
) {
    // Per-pool kill switch. Asserted FIRST, above the `value == 0` early return,
    // so it covers EVERY leg including the private internal transfer — the leg
    // the F-1 drain rode on. Bounded by `MAX_PAUSE_MS`, so it always lapses.
    assert!(!self.is_paused(clock), EComplianceRefused);

    let value = ext_data.value();
    if (value == 0) return; // private internal transfer — cap-ungated by design.

    // `none` == deliberately unlimited, so an absent cap enforces nothing. This
    // is safe ONLY because `new` refuses to pick for the caller and `set_caps`
    // refuses `some(0)`: the unlimited state can no longer be reached by
    // accident, which is what `0 == unlimited` allowed.
    if (ext_data.value_sign()) {
        self.max_deposit.do_ref!(|cap| assert!(value <= *cap, EComplianceRefused));
    } else {
        self.max_withdraw.do_ref!(|cap| assert!(value <= *cap, EComplianceRefused));
    };
}

fun process_transaction<CoinType>(
    self: &mut ShieldedPool<CoinType>,
    deposit: Coin<CoinType>,
    hashed_secret: u256,
    proof: Proof<CoinType>,
    ext_data: ExtData,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    // 0. package version (fatal)
    self.assert_version();

    // 1. pool-address bind (fatal)
    self.assert_pool(proof.pool());

    // 2. known-root
    self.assert_root_is_known(proof.root());

    // 3. relayer
    ext_data.assert_relayer(ctx);

    // 3b. relayer-fee policy (F-1). Cleartext-only; ADDS refusals only.
    self.assert_relayer_fee(&ext_data);

    // 3c. recipient shape. A withdraw MUST name a destination (step 8 sends the
    //     coin there, and @0x0 would burn it); every other leg must not.
    ext_data.assert_recipient();

    // 4. public-value tie (fatal)
    proof.assert_public_value(&ext_data);

    // 5. nullifier-unspent.
    //
    //    The two nullifiers are checked against the spent set AND against each
    //    other. Without the second check, `n0 == n1` slipped past this guard and
    //    died at step 9's second `Table::add` with a raw framework abort instead
    //    of a named one — a double-spend-within-one-transaction reported as an
    //    internal error. (The circuit also enforces `null0 != null1`, so this is
    //    defence in depth against a verifying key that does not.)
    let nullifiers = proof.input_nullifiers();
    assert!(nullifiers[0] != nullifiers[1], EDuplicateNullifier);
    nullifiers.do!(|nullifier| {
        assert!(!self.is_nullifier_spent(nullifier), ENullifierAlreadySpent);
    });

    // 6. groth16 verify (soundness).
    //
    //    The public inputs are assembled HERE, at the point of use and after
    //    every cheap cleartext guard has passed, from THIS ExtData. Slot 0 is
    //    `poseidon_bn254([pool_field, ext_data.hash()])`, so this single call now
    //    also enforces that the proof was made for this recipient, this relayer
    //    and this fee — not merely for this value delta.
    let public_inputs = proof.public_inputs(&ext_data, hashed_secret);
    assert!(
        self.curve.verify_groth16_proof(&self.vk, &public_inputs, &proof.points()),
        EInvalidProof,
    );

    // 7. compliance gate (AFTER verify — can only ADD refusals)
    self.assert_compliant(&ext_data, clock);

    // 8. coin move
    let balance_before = self.balance.value();
    let ext_value = ext_data.value();
    let is_deposit = ext_data.value_sign() && ext_value > 0;

    // The supplied coin must be exactly the deposit leg's value, and exactly
    // zero on every other leg. (Previously an unexpected coin on a withdraw leg
    // was silently absorbed and only caught by step 12's arithmetic.)
    assert!(deposit.value() == if (is_deposit) ext_value else 0, EInvalidDepositValue);
    self.balance.join(deposit.into_balance());

    if (!ext_data.value_sign() && ext_value > 0) {
        // THE WITHDRAWAL. It goes to the address the proof committed to — not
        // back to the PTB caller, which is what made a proof a bearer instrument.
        transfer::public_transfer(
            self.balance.split(ext_value - ext_data.relayer_fee()).into_coin(ctx),
            ext_data.recipient(),
        );
    };

    // 9. write nullifiers (+ events)
    nullifiers.do!(|nullifier| {
        self.nullifier_hashes.add(nullifier, true);
        events::nullifier_spent<CoinType>(nullifier);
    });

    // 10. append_pair (+ NewCommitment x2)
    let commitments = proof.output_commitments();
    let merkle_tree_mut = self.merkle_tree_mut();
    let leaf_index = merkle_tree_mut.next_index();
    merkle_tree_mut.append_pair(commitments[0], commitments[1]);

    events::new_commitment<CoinType>(leaf_index, commitments[0], ext_data.encrypted_output0());
    events::new_commitment<CoinType>(leaf_index + 1, commitments[1], ext_data.encrypted_output1());

    // 11. relayer fee (bounded at step 3b; zero on the private leg)
    if (ext_data.relayer_fee() > 0)
        transfer::public_transfer(
            self.balance.split(ext_data.relayer_fee()).into_coin(ctx),
            ext_data.relayer(),
        );

    // 12. value-conservation invariant (fatal)
    assert_value_conserved(balance_before, self.balance.value(), &ext_data);
}

/// (12) THE POOL-BALANCE INVARIANT, checked rather than assumed.
///
/// `Δbalance` must equal the signed public value the proof committed to. Step 4
/// tied `ext_data.public_value()` to `proof.public_value()`, so expressing the
/// expectation in terms of `ext_data` is equivalent to expressing it in terms
/// of the proof:
///
///   deposit  (`value_sign`)  : after == before + value - relayer_fee
///                              == before + public_value
///   withdraw (`!value_sign`) : after == before - value
///                              == before + public_value  (public_value == -value)
///   private  (`value == 0`)  : after == before
///                              == before + 0             (fee is forced to 0)
///
/// F-1 was this equation being off by exactly `relayer_fee` on the private leg.
/// Keeping the check here means any future refactor that reintroduces an
/// unbacked payout aborts the transaction instead of losing funds.
///
/// `before + value` is checked arithmetic: an overflow aborts, which is the
/// correct outcome (abort rather than pay). `value - relayer_fee` cannot
/// underflow because step 3b enforced `relayer_fee <= value`.
fun assert_value_conserved(before: u64, after: u64, ext_data: &ExtData) {
    if (ext_data.value_sign()) {
        assert!(
            after == before + ext_data.value() - ext_data.relayer_fee(),
            EValueNotConserved,
        );
    } else {
        assert!(after + ext_data.value() == before, EValueNotConserved);
    };
}

/// The pool's `RelayerPolicy`, or the CLOSED zero value if the dynamic field is
/// absent. Reading absence as `(@0x0, 0)` makes such a pool refuse every fee,
/// which is the fail-closed answer.
fun relayer_policy_or_closed<CoinType>(self: &ShieldedPool<CoinType>): RelayerPolicy {
    let key = RelayerPolicyKey();
    if (df::exists_with_type<RelayerPolicyKey, RelayerPolicy>(&self.id, key))
        *df::borrow<RelayerPolicyKey, RelayerPolicy>(&self.id, key)
    else RelayerPolicy { relayer: @0x0, max_fee: 0 }
}

fun merkle_tree<CoinType>(self: &ShieldedPool<CoinType>): &MerkleTree {
    dof::borrow(&self.id, MerkleTreeKey())
}

fun merkle_tree_mut<CoinType>(self: &mut ShieldedPool<CoinType>): &mut MerkleTree {
    dof::borrow_mut(&mut self.id, MerkleTreeKey())
}

// === Aliases ===

use fun assert_public_value as Proof.assert_public_value;
use fun assert_registry_version as Registry.assert_version;

// === Test-only ===

#[test_only]
public fun test_init(ctx: &mut TxContext) { init(SHIELDED_POOL {}, ctx) }

/// Mint a `PoolAdminCap` bound to an ARBITRARY address, so tests can prove that
/// a cap for another pool cannot configure this one.
#[test_only]
public fun test_admin_cap(pool: address, ctx: &mut TxContext): PoolAdminCap {
    PoolAdminCap { id: object::new(ctx), pool }
}

#[test_only]
public fun test_burn_admin_cap(cap: PoolAdminCap) {
    let PoolAdminCap { id, .. } = cap;
    id.delete();
}

/// Force a pool onto a stale generation so the version seam can be tested.
#[test_only]
public fun test_set_version<CoinType>(self: &mut ShieldedPool<CoinType>, version: u64) {
    self.version = version;
}
