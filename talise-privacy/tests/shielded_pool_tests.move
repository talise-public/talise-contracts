/// Money-path tests for `talise_privacy::shielded_pool`.
///
/// The groth16 verify uses the package VK, and no REAL passing proof is
/// producible from inside Move, so we test (a) pool lifecycle + PoolAdminCap
/// admin, and (b) every `process_transaction` guard that fires BEFORE or AT
/// verify — those don't need a valid proof: version, pool-address bind,
/// known-root, relayer, fee policy, recipient shape, public-value tie, duplicate
/// nullifiers, and that verify itself REJECTS a garbage proof (proving it is
/// wired). The compliance-gate branches sit AFTER verify, so they are exercised
/// with real proofs in `poc_relayer_fee_drain_tests` instead.
#[test_only]
module talise_privacy::shielded_pool_tests;

use std::unit_test::assert_eq;
use sui::{clock::{Self, Clock}, coin, package::Publisher, sui::SUI, test_scenario as ts};
use talise_privacy::{
    ext_data,
    proof,
    shielded_pool::{Self, Registry, ShieldedPool, PoolAdminCap}
};

const ADMIN: address = @0xA;
const USER: address = @0xB;
const RELAYER: address = @0xFEE1;
const RECIPIENT: address = @0xB0B;

/// 128-byte (32 G1 + 64 G2 + 32 G1) dummy compressed proof — parsed by
/// `proof_points_from_bytes` but rejected at verify (the point of the verify test).
fun dummy_points(): vector<u8> {
    let mut v = vector<u8>[];
    128u64.do!(|_| v.push_back(0u8));
    v
}

fun setup(s: &mut ts::Scenario) {
    ts::next_tx(s, ADMIN);
    shielded_pool::test_init(ts::ctx(s));
    clock::share_for_testing(clock::create_for_testing(ts::ctx(s)));
}

/// Create + share a SUI pool; the cap goes to ADMIN. Returns the pool address.
///
/// `new` now requires the package `Publisher` (so a pool cannot be squatted) and
/// EXPLICIT caps (so "no cap" is a deliberate `none`, not an accidental zero).
fun create_pool(s: &mut ts::Scenario): address {
    ts::next_tx(s, ADMIN);
    let mut reg = ts::take_shared<Registry>(s);
    let pub = ts::take_from_sender<Publisher>(s);
    let (pool, cap) = shielded_pool::new<SUI>(
        &pub,
        &mut reg,
        option::none(),
        option::none(),
        ts::ctx(s),
    );
    let addr = object::id_address(&pool);
    shielded_pool::share(pool);
    transfer::public_transfer(cap, ADMIN);
    ts::return_to_sender(s, pub);
    ts::return_shared(reg);
    addr
}

// === Lifecycle + admin ===

#[test]
fun create_and_admin_caps() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);

    assert_eq!(shielded_pool::is_paused(&pool, &clk), false);
    assert_eq!(shielded_pool::balance_value(&pool), 0);
    assert_eq!(shielded_pool::next_index(&pool), 0);
    assert_eq!(shielded_pool::version(&pool), 1);

    // Caps default to `none` == deliberately unlimited, and can be set to real
    // bounds. `none` and `some(v)` are distinct inhabitants — zero is not
    // "unlimited" any more.
    let (d0, w0) = shielded_pool::caps(&pool);
    assert_eq!(d0, option::none());
    assert_eq!(w0, option::none());
    shielded_pool::set_caps(&mut pool, &cap, option::some(100), option::some(50));
    let (d1, w1) = shielded_pool::caps(&pool);
    assert_eq!(d1, option::some(100));
    assert_eq!(w1, option::some(50));

    ts::return_to_sender(&s, cap);
    ts::return_shared(clk);
    ts::return_shared(pool);
    ts::end(s);
}

/// A zero cap is refused. It reads like "disabled" but behaves like a total
/// block — the exact ambiguity that made `0 == unlimited` a defect.
#[test, expected_failure(abort_code = shielded_pool::EInvalidCap)]
fun zero_cap_is_refused() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    shielded_pool::set_caps(&mut pool, &cap, option::some(0), option::none());
    abort
}

/// A no-op cap update is refused, so every emitted old/new pair is a real
/// transition.
#[test, expected_failure(abort_code = shielded_pool::EInvalidCap)]
fun no_op_cap_update_is_refused() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    shielded_pool::set_caps(&mut pool, &cap, option::none(), option::none());
    abort
}

// === Pause is an EXPIRY, not a flag ===

/// The kill switch must always lapse. `PoolAdminCap` has no rotation and a pause
/// suspends the withdraw leg, so an open-ended pause strands every note in the
/// pool forever the moment the cap is lost. Here: pause, confirm closed, advance
/// the clock past the window, confirm open again — with nobody's cooperation.
#[test]
fun pause_expires_on_its_own() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let mut clk = ts::take_shared<Clock>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);

    let window = shielded_pool::max_pause_ms();
    shielded_pool::set_paused(&mut pool, &cap, &clk, window);
    assert_eq!(shielded_pool::is_paused(&pool, &clk), true);
    assert_eq!(shielded_pool::paused_until_ms(&pool), window);

    // One millisecond before expiry: still paused.
    clk.set_for_testing(window - 1);
    assert_eq!(shielded_pool::is_paused(&pool, &clk), true);

    // At expiry: OPEN, with no admin action at all.
    clk.set_for_testing(window);
    assert_eq!(shielded_pool::is_paused(&pool, &clk), false);

    ts::return_to_sender(&s, cap);
    ts::return_shared(clk);
    ts::return_shared(pool);
    ts::end(s);
}

/// A pause longer than `MAX_PAUSE_MS` is refused — the bound is what guarantees
/// the exit is reachable.
#[test, expected_failure(abort_code = shielded_pool::EInvalidPauseWindow)]
fun pause_beyond_the_bound_is_refused() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    shielded_pool::set_paused(&mut pool, &cap, &clk, shielded_pool::max_pause_ms() + 1);
    abort
}

/// A pause window in the past is refused (it would be a no-op that still emits).
#[test, expected_failure(abort_code = shielded_pool::EInvalidPauseWindow)]
fun pause_in_the_past_is_refused() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let mut clk = ts::take_shared<Clock>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    clk.set_for_testing(1_000);
    shielded_pool::set_paused(&mut pool, &cap, &clk, 999);
    abort
}

#[test]
fun unpause_lifts_immediately() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);

    shielded_pool::set_paused(&mut pool, &cap, &clk, 10_000);
    assert_eq!(shielded_pool::is_paused(&pool, &clk), true);
    shielded_pool::unpause(&mut pool, &cap);
    assert_eq!(shielded_pool::is_paused(&pool, &clk), false);

    ts::return_to_sender(&s, cap);
    ts::return_shared(clk);
    ts::return_shared(pool);
    ts::end(s);
}

// === The version seam ===

/// A pool left on a stale generation must be unable to move money — that is the
/// whole point of having the seam, and it is asserted BEFORE every other guard.
#[test, expected_failure(abort_code = shielded_pool::EWrongVersion)]
fun stale_version_cannot_transact() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    shielded_pool::test_set_version(&mut pool, 0);
    let clk = ts::take_shared<Clock>(&s);

    let p = proof::new<SUI>(addr, dummy_points(), 0, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// ...and `migrate` is the way back, so the seam is not a one-way trap.
#[test]
fun migrate_advances_a_stale_pool() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    shielded_pool::test_set_version(&mut pool, 0);
    assert_eq!(shielded_pool::version(&pool), 0);
    shielded_pool::migrate(&mut pool, &cap);
    assert_eq!(shielded_pool::version(&pool), 1);
    ts::return_to_sender(&s, cap);
    ts::return_shared(pool);
    ts::end(s);
}

/// `migrate` only moves FORWARD — it cannot rewind a pool into a generation
/// whose guards it has already passed.
#[test, expected_failure(abort_code = shielded_pool::EWrongVersion)]
fun migrate_refuses_to_rewind() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    shielded_pool::migrate(&mut pool, &cap); // already current
    abort
}

// === transact guards (no valid proof needed) ===

#[test, expected_failure(abort_code = shielded_pool::EInvalidPool)]
fun transact_wrong_pool_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    // proof bound to a DIFFERENT pool address → step 1 aborts.
    let p = proof::new<SUI>(@0xBAD, dummy_points(), 0, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

#[test, expected_failure(abort_code = shielded_pool::EProofRootNotKnown)]
fun transact_unknown_root_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    // correct pool, but a root the tree never held → step 2 aborts.
    let p = proof::new<SUI>(addr, dummy_points(), 999999, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

#[test, expected_failure(abort_code = talise_privacy::ext_data::EInvalidRelayer)]
fun transact_wrong_relayer_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool); // genesis root → passes step 2
    assert_eq!(pool.is_known_root(root), true);
    // ext names a relayer that isn't the sender → step 3 aborts.
    let p = proof::new<SUI>(addr, dummy_points(), root, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0xCAFE, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// A withdraw with NO destination is refused before any money moves. Without
/// this the split coin would be `public_transfer`ed to `@0x0` and burned.
#[test, expected_failure(abort_code = talise_privacy::ext_data::EInvalidRecipient)]
fun withdraw_without_recipient_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    let p = proof::new<SUI>(addr, dummy_points(), root, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 100, false, @0x0, 0, vector[], vector[]);
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// ...and a recipient on a leg where nothing leaves the pool is refused too, so
/// the field cannot be used as a free malleability slot that changes
/// `ext_data.hash()` without changing what the transaction does.
#[test, expected_failure(abort_code = talise_privacy::ext_data::EInvalidRecipient)]
fun deposit_with_recipient_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    let p = proof::new<SUI>(addr, dummy_points(), root, 1, 1, 2, 3, 4);
    let e = ext_data::new(RECIPIENT, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

#[test, expected_failure(abort_code = shielded_pool::EInvalidPublicValue)]
fun transact_public_value_mismatch_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    // proof.public_value (7) != ext.public_value (deposit value 1, fee 0 ⇒ 1) → step 4 aborts.
    let p = proof::new<SUI>(addr, dummy_points(), root, 7, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// Two IDENTICAL nullifiers in one transaction is a double-spend of one note.
/// It used to slip past step 5 and die at step 9's second `Table::add` with a
/// raw framework abort; it now fails here with a named code.
#[test, expected_failure(abort_code = shielded_pool::EDuplicateNullifier)]
fun transact_duplicate_nullifiers_abort() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    // null0 == null1 == 42.
    let p = proof::new<SUI>(addr, dummy_points(), root, 1, 42, 42, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

// === Relayer-fee policy (step 3b) — all PRE-verify, so no real proof needed ===

#[test]
fun relayer_policy_defaults_to_closed() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let cap = ts::take_from_sender<PoolAdminCap>(&s);
    // Fail-closed out of the box: no official relayer, zero cap.
    let (relayer, max_fee) = shielded_pool::relayer_policy(&pool);
    assert_eq!(relayer, @0x0);
    assert_eq!(max_fee, 0);
    assert_eq!(shielded_pool::max_relayer_fee_bps(), 500);

    shielded_pool::set_relayer_policy(&mut pool, &cap, RELAYER, 1234);
    let (relayer2, max_fee2) = shielded_pool::relayer_policy(&pool);
    assert_eq!(relayer2, RELAYER);
    assert_eq!(max_fee2, 1234);

    // ...and it can be closed again.
    shielded_pool::set_relayer_policy(&mut pool, &cap, @0x0, 0);
    let (relayer3, max_fee3) = shielded_pool::relayer_policy(&pool);
    assert_eq!(relayer3, @0x0);
    assert_eq!(max_fee3, 0);

    ts::return_to_sender(&s, cap);
    ts::return_shared(pool);
    ts::end(s);
}

#[test, expected_failure(abort_code = shielded_pool::EInvalidPool)]
fun set_relayer_policy_rejects_foreign_cap() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    // A cap bound to some OTHER pool address must not configure this pool.
    let foreign = shielded_pool::test_admin_cap(@0xDEAD, ts::ctx(&mut s));
    shielded_pool::set_relayer_policy(&mut pool, &foreign, RELAYER, 1);
    abort
}

/// A fee on the PRIVATE leg (`value == 0`) is refused before anything else can
/// happen — this is the F-1 fix at its narrowest.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun transact_fee_on_zero_value_leg_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    let p = proof::new<SUI>(addr, dummy_points(), root, 0, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 0, false, USER, 1, vector[], vector[]);
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// 500 bps of 1000 is 50; 51 is over the IMMUTABLE ceiling and is refused even
/// with the admin cap wide open and the official relayer submitting.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun transact_fee_over_bps_ceiling_aborts() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    {
        let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
        let cap = ts::take_from_sender<PoolAdminCap>(&s);
        shielded_pool::set_relayer_policy(&mut pool, &cap, RELAYER, 1_000_000);
        ts::return_to_sender(&s, cap);
        ts::return_shared(pool);
    };

    ts::next_tx(&mut s, RELAYER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    let p = proof::new<SUI>(addr, dummy_points(), root, 949, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1000, true, RELAYER, 51, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1000, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

/// The ALLOWED case, pre-verify: a fee at exactly 500 bps, under the admin cap,
/// to the official relayer, on a deposit leg whose `public_value` (1000 - 50 ==
/// 950) matches the proof. The fee gate passes, so the tx proceeds all the way
/// to step 6 and dies on the garbage proof — `EInvalidProof`, not
/// `EInvalidRelayerFee`. That distinction is the assertion.
#[test, expected_failure(abort_code = shielded_pool::EInvalidProof)]
fun transact_fee_within_caps_reaches_verify() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);

    ts::next_tx(&mut s, ADMIN);
    {
        let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
        let cap = ts::take_from_sender<PoolAdminCap>(&s);
        shielded_pool::set_relayer_policy(&mut pool, &cap, RELAYER, 50);
        ts::return_to_sender(&s, cap);
        ts::return_shared(pool);
    };

    ts::next_tx(&mut s, RELAYER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    let p = proof::new<SUI>(addr, dummy_points(), root, 950, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1000, true, RELAYER, 50, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1000, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}

#[test, expected_failure(abort_code = shielded_pool::EInvalidProof)]
fun transact_garbage_proof_fails_verify() {
    let mut s = ts::begin(ADMIN);
    setup(&mut s);
    let addr = create_pool(&mut s);
    ts::next_tx(&mut s, USER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let root = shielded_pool::root(&pool);
    // all pre-verify guards pass (pool ok, genesis root, no relayer,
    // public_value matches) → reaches step 6; the garbage proof is REJECTED.
    let p = proof::new<SUI>(addr, dummy_points(), root, 1, 1, 2, 3, 4);
    let e = ext_data::new(@0x0, 1, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(1, ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, p, e, &clk, ts::ctx(&mut s));
    abort
}
