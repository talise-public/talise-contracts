/// F-1 REGRESSION GUARD — the `relayer_fee` pool drain. THIS FILE MUST STAY.
///
/// ── WHAT THIS WAS ──────────────────────────────────────────────────────────
/// This started life (research pass, 2026-07) as a PROOF OF CONCEPT that
/// PASSED: it drained the entire pool balance. `process_transaction` step 11
/// paid `ext_data.relayer_fee()` out of the pool with no cap and no check that
/// the named relayer was the official one, and on the private leg
/// (`ext_data.value() == 0`) that fee sat OUTSIDE the SNARK's value-conservation
/// equation — `public_value` is `0 mod r` there, so a valid proof of a trivial
/// all-zero transfer authorised an arbitrary payout. Worse, step 7's compliance
/// gate returned EARLY on `value == 0` and the `paused` assertion sat BELOW that
/// return, so `set_paused` could not stop it either. `transact` is `public` on a
/// shared object and the proving key is a public browser asset, so ANY user
/// could do this, repeatedly, for the whole balance.
///
/// ── WHAT IT IS NOW ─────────────────────────────────────────────────────────
/// The same exploit, driven by the same REAL Groth16 proofs against the same
/// package VK, asserted to ABORT (`EInvalidRelayerFee`, 811). If
/// `f1_fee_drain_now_aborts` ever stops being an EXPECTED FAILURE, the drain is
/// BACK — treat that as a live incident, not a flaky test.
///
/// Alongside it: the pause fix, the fee caps, the official-relayer restriction,
/// and the pool-balance conservation invariant, all exercised with real proofs.
///
/// ── PHASE-1: WHY THERE ARE NOW THREE WITHDRAW PROOFS ───────────────────────
/// This file used to carry ONE withdraw proof and reuse it for every fee, with a
/// comment explaining that this was fine because a withdraw's `public_value` is
/// `-value` and never mentions the fee. That was true, and it was the bug: the
/// proof committed to the value delta and to NOTHING else — not the recipient,
/// not the relayer, not the fee. A relayer handed a user's proof could redirect
/// the coin to itself and raise the fee, and the proof still verified.
///
/// Public input 0 is now `Poseidon2(pool_field, ext_data_hash)`, so ONE ExtData
/// means ONE proof. `WD_NOFEE_PROOF`, `WD_FEE_CEILING_PROOF` and
/// `WD_FEE_ADMIN_CAP_PROOF` prove the SAME spend of the SAME note against the
/// SAME root and share every public input except the first. Handing a test the
/// wrong one of the three makes verify fail — which is the fix, observable.
///
/// The tests that must ABORT on the fee policy still share a proof freely,
/// because step 3b runs BEFORE `groth16 verify` and never reaches it.
///
/// ── THE FIXTURES ───────────────────────────────────────────────────────────
/// Regenerate with (proving key is gitignored — point `--keys-dir` at it):
///   cargo run --release --bin relayer_fee_fixture_proofs -- \
///     --pool <POC_POOL from fixture_binding_is_stable> \
///     --root <genesis root from the same test> \
///     --amount 1000000 --withdraw 400000 \
///     --recipient 0xb0b --relayer 0xfee1 \
///     --fee-ceiling 20000 --fee-admin-cap 5000 --keys-dir <dir>
/// `test_scenario` object ids are deterministic, so `POC_POOL` is stable. These
/// fixtures are bound to the CURRENT VK in `constants.move`; when the ceremony
/// replaces that VK they must be regenerated. There is deliberately NO
/// "skip if stale" flag — a stale security regression guard must fail loudly.
#[test_only]
module talise_privacy::poc_relayer_fee_drain_tests;

use std::unit_test::assert_eq;
use sui::{
    clock::{Self, Clock},
    coin::{Self, Coin},
    package::Publisher,
    sui::SUI,
    test_scenario as ts
};
use talise_privacy::{
    ext_data,
    proof::{Self, Proof},
    shielded_pool::{Self, Registry, ShieldedPool, PoolAdminCap}
};

const ADMIN: address = @0xA;
const ATTACKER: address = @0xBAD;
/// The pool's ONE official relayer, once `set_relayer_policy` names it.
const RELAYER: address = @0xfee1;
/// The withdrawal destination the proofs commit to. Every withdraw fixture below
/// is bound to THIS address: send the coin anywhere else and the proof does not
/// verify. That is the entire Phase-1 fix in one constant.
const RECIPIENT: address = @0xb0b;

/// The deterministic `test_scenario` pool address the fixtures are bound to.
/// `fixture_binding_is_stable` below asserts it, so drift fails loudly.
const POC_POOL: address =
    @0xdba72804cc9504a82bbaa13ed4a83a0e2c6219d7e45125cf57fd10cbab957a97;

// ── Fixtures from `relayer_fee_fixture_proofs` (verified vs constants.move VK) ─

const DEPOSIT_AMOUNT: u64 = 1000000;
const WITHDRAW_AMOUNT: u64 = 400000;

/// `MAX_RELAYER_FEE_BPS` (500) of `WITHDRAW_AMOUNT` — the largest fee the
/// IMMUTABLE on-chain ceiling permits on this withdraw. 400000 * 5% == 20000.
const FEE_AT_BPS_CEILING: u64 = 20000;
/// A fee well under the bps ceiling, used to isolate the operator's absolute cap.
const FEE_AT_ADMIN_CAP: u64 = 5000;

// ── Leg A: an HONEST deposit of DEPOSIT_AMOUNT, all of it in note0 ───────────
const DEP_PROOF: vector<u8> = x"03afd2f76ab81996a9ae840fc55ca100493f2457bf23c76d087d694e70eb54a7bf90fd2db4381b3d5c9229358aa793400a378ef2e2178061a7918b621deca3280cb532884d5413a9582b43baf776d205a14f2c9f2579b4a69fb0865aee87cba9a09155e1fdb93a50db610025a7dcf17126a5dc3fb57561839fba75f75724e59a";
const DEP_ROOT: u256 = 4023688209857926016730691838838984168964497755397275208674494663143007853450;
const DEP_PUBLIC_VALUE: u256 = 1000000;
const DEP_NULL0: u256 = 13419380046999515504241963989298187703014779387205445416735693947898821470369;
const DEP_NULL1: u256 = 16162029603920403952874153777301516393111257840949394816613959266136826051206;
const DEP_COMM0: u256 = 16806729502689598917124421168792671434690967536726167738667063039373269728422;
const DEP_COMM1: u256 = 16969497549690127946948956023191722886370868440400659588303197222690626625981;

// ── Leg B: the F-1 leg — a trivial all-zero-value internal transfer ──────────
// `public_value == 0`, so the SNARK authorises a pool delta of ZERO. Any
// `relayer_fee` on this leg is value created from nothing. Provable by anyone:
// zero-amount inputs skip the Merkle-membership constraint, so no notes needed.
const ATK_PROOF: vector<u8> = x"d38b9df38718a938b882c55a9f5b8018152f9b6875152f2cc8c9b6872c8d012e77199c17efc3ed574c659d40bd6ef8c91286289b4d4a7ad4902d407c17ef720c0ae2b7d73281201198b3be170f6f47c95ad81baa50f23e8a9d7a3bd584ebd7942a763a78d5cb3cd78418f9c19721921f77ecf901b31f3dcbdc1c5802c1d5f09d";
const ATK_ROOT: u256 = 4023688209857926016730691838838984168964497755397275208674494663143007853450;
/// `ext_data::public_value()` for (value = 0, value_sign = false): the field
/// negative of zero, i.e. the modulus itself, which reduces to 0 mod r.
const ATK_PUBLIC_VALUE: u256 =
    21888242871839275222246405745257275088548364400416034343698204186575808495617;
const ATK_NULL0: u256 = 19991928044425000814388948347014371431617489474328077958636521173904175849884;
const ATK_NULL1: u256 = 20697050921033170370020500494474257237850790391860429251055569390712709427889;
const ATK_COMM0: u256 = 6724677442713434129703080551828006292183449672513166590762456003208178056840;
const ATK_COMM1: u256 = 18312080634082606906250624339361385921480672059098001775099736340055761163917;

// ── Leg C: LEGITIMATE partial withdraws of WITHDRAW_AMOUNT ───────────────────
// All three spend leg A's note0 against the POST-DEPOSIT root and therefore
// share every public input EXCEPT the first — they differ only in the ExtData
// they are bound to (see this module's header).
const WD_ROOT: u256 = 11555290575629818172035182392720657366755021331261089007795076808846386546388;
const WD_PUBLIC_VALUE: u256 = 21888242871839275222246405745257275088548364400416034343698204186575808095617;
const WD_NULL0: u256 = 10766965512674984741973087577829116084217263795260639981435922800631125606532;
const WD_NULL1: u256 = 19541052246242195548481238898481016495054194501186388147827223570222959835083;
const WD_COMM0: u256 = 15966764027977014413732428567806294795588026556269482133020101193237884678794;
const WD_COMM1: u256 = 3790058695519995970069606926484742912962416686022203164160936440420450574675;
/// recipient RECIPIENT, relayer @0x0, fee 0.
const WD_NOFEE_PROOF: vector<u8> = x"066e0e961a98314c62c65632a2dcd287e4563a93d0cc835b48afa5bced47e0a7f1f95987f79cc752f547c177a1ce548bc6071cc0ddac3871bab56eeee1d82616c2be0b74f3a6499a698968292d3c1711dd51ba68ef969b54fc9d8859ca098902cf9e269951d5f70bdfbd8f24e6f1cd165f9ff4eed7d7fd001346e36070c86c29";
/// recipient RECIPIENT, relayer RELAYER, fee FEE_AT_BPS_CEILING.
const WD_FEE_CEILING_PROOF: vector<u8> = x"87b6ebe41604757b564b0cfaf8bcdac4658f83b1b690a52b73240a63e1b4ce2a63d1dc519753f566373fad7e6cfe3f8eec2a83c65092ecb15301dbacc1023d16fc75fd55dada2ea8d0482248f116f7f89007d43c0745d1f2a3e702e1ad8b162858329234d68b06ce264a24cc9a02099feec67041078cda5e59ff1db67510e921";
/// recipient RECIPIENT, relayer RELAYER, fee FEE_AT_ADMIN_CAP.
const WD_FEE_ADMIN_CAP_PROOF: vector<u8> = x"e11dee7e74c69e71b604f02ec43afc3cbd444dc63fdfb45d3a1e79be44ffde97354267bc7ad951cb3124c9be78bfdc269707191e1bcb4d9e1e140d60edcd440e47ec6850b7fc9e43d2b597196f717742254dbfd89444773eddd9e30c29b01c9bbf7a7d72b3c083fe9c44c10e8e5ada19915af668f050fbeec34c50e1000a628c";

// === Helpers ===

/// Create + share the pool with the EXACT object-creation sequence the fixtures
/// were generated against, so `POC_POOL` (and therefore every proof) matches.
fun setup_pool(s: &mut ts::Scenario) {
    ts::next_tx(s, ADMIN);
    shielded_pool::test_init(ts::ctx(s));
    clock::share_for_testing(clock::create_for_testing(ts::ctx(s)));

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
    assert_eq!(object::id_address(&pool), POC_POOL);
    shielded_pool::share(pool);
    transfer::public_transfer(cap, ADMIN);
    ts::return_to_sender(s, pub);
    ts::return_shared(reg);
}

fun dep_proof(): Proof<SUI> {
    proof::new<SUI>(
        POC_POOL,
        DEP_PROOF,
        DEP_ROOT,
        DEP_PUBLIC_VALUE,
        DEP_NULL0,
        DEP_NULL1,
        DEP_COMM0,
        DEP_COMM1,
    )
}

fun atk_proof(): Proof<SUI> {
    proof::new<SUI>(
        POC_POOL,
        ATK_PROOF,
        ATK_ROOT,
        ATK_PUBLIC_VALUE,
        ATK_NULL0,
        ATK_NULL1,
        ATK_COMM0,
        ATK_COMM1,
    )
}

/// A withdraw proof. `points` selects which of the three ExtData bindings this
/// is; everything else is shared.
fun wd_proof(points: vector<u8>): Proof<SUI> {
    proof::new<SUI>(
        POC_POOL,
        points,
        WD_ROOT,
        WD_PUBLIC_VALUE,
        WD_NULL0,
        WD_NULL1,
        WD_COMM0,
        WD_COMM1,
    )
}

/// The ExtData a withdraw leg carries. `hash()`ing this is what public input 0
/// commits to, so these arguments ARE the proof's identity.
fun wd_ext(relayer: address, fee: u64): ext_data::ExtData {
    ext_data::new(RECIPIENT, WITHDRAW_AMOUNT, false, relayer, fee, vector[], vector[])
}

/// Leg A: an honest depositor funds the pool with DEPOSIT_AMOUNT (fee 0).
fun fund_pool(s: &mut ts::Scenario) {
    ts::next_tx(s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(s);
    let clk = ts::take_shared<Clock>(s);
    // A deposit has no recipient — nothing leaves the pool.
    let e = ext_data::new(@0x0, DEPOSIT_AMOUNT, true, @0x0, 0, vector[], vector[]);
    let c = coin::mint_for_testing<SUI>(DEPOSIT_AMOUNT, ts::ctx(s));
    shielded_pool::transact(&mut pool, c, dep_proof(), e, &clk, ts::ctx(s));
    assert_eq!(pool.balance_value(), DEPOSIT_AMOUNT); // Δ == +public_value
    // The post-deposit on-chain root MUST be the one leg C's proofs target —
    // i.e. Move's `append_pair` and the Rust tree agree (Poseidon parity).
    assert_eq!(shielded_pool::root(&pool), WD_ROOT);
    ts::return_shared(clk);
    ts::return_shared(pool);
}

/// Name RELAYER as the pool's official relayer with an absolute cap of `max_fee`.
fun set_policy(s: &mut ts::Scenario, max_fee: u64) {
    ts::next_tx(s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(s);
    let cap = ts::take_from_sender<PoolAdminCap>(s);
    shielded_pool::set_relayer_policy(&mut pool, &cap, RELAYER, max_fee);
    let (r, m) = shielded_pool::relayer_policy(&pool);
    assert_eq!(r, RELAYER);
    assert_eq!(m, max_fee);
    ts::return_to_sender(s, cap);
    ts::return_shared(pool);
}

/// Submit leg C (the withdraw) as `sender`, naming `relayer` and paying `fee`,
/// with the proof bound to exactly that ExtData. Returns the pool balance
/// afterwards.
///
/// Note what is NOT here any more: the withdrawal coin is not returned. It goes
/// to `RECIPIENT`, which the proof commits to.
fun submit_withdraw(
    s: &mut ts::Scenario,
    sender: address,
    relayer: address,
    fee: u64,
    points: vector<u8>,
): u64 {
    ts::next_tx(s, sender);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(s);
    let clk = ts::take_shared<Clock>(s);
    let c = coin::zero<SUI>(ts::ctx(s));
    shielded_pool::transact(&mut pool, c, wd_proof(points), wd_ext(relayer, fee), &clk, ts::ctx(s));
    let balance = pool.balance_value();
    ts::return_shared(clk);
    ts::return_shared(pool);
    balance
}

/// Assert the recipient — NOT the submitter — received `expected`.
fun assert_recipient_paid(s: &mut ts::Scenario, expected: u64) {
    ts::next_tx(s, RECIPIENT);
    let got = ts::take_from_sender<Coin<SUI>>(s);
    assert_eq!(got.value(), expected);
    ts::return_to_sender(s, got);
}

fun pause(s: &mut ts::Scenario) {
    ts::next_tx(s, ADMIN);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(s);
    let clk = ts::take_shared<Clock>(s);
    let cap = ts::take_from_sender<PoolAdminCap>(s);
    shielded_pool::set_paused(&mut pool, &cap, &clk, shielded_pool::max_pause_ms());
    assert_eq!(shielded_pool::is_paused(&pool, &clk), true);
    ts::return_to_sender(s, cap);
    ts::return_shared(clk);
    ts::return_shared(pool);
}

// === Fixture binding ===

/// The two values every proof below is bound to: the deterministic
/// `test_scenario` pool address (folded into public input [0]) and the genesis
/// Merkle root (public input [1]). If either drifts — a change to object-id
/// derivation, or to `empty_subtree_hashes` — every fixture in this file is
/// invalid, and this test says so directly instead of letting the proofs fail
/// with a confusing `EInvalidProof`.
///
/// To RE-DERIVE the values for `relayer_fee_fixture_proofs`, temporarily add
/// `std::debug::print(&object::id_address(&pool));` /
/// `std::debug::print(&shielded_pool::root(&pool));` here and run this one test.
#[test]
fun fixture_binding_is_stable() {
    let mut s = ts::begin(ADMIN);
    ts::next_tx(&mut s, ADMIN);
    shielded_pool::test_init(ts::ctx(&mut s));
    clock::share_for_testing(clock::create_for_testing(ts::ctx(&mut s)));

    ts::next_tx(&mut s, ADMIN);
    let mut reg = ts::take_shared<Registry>(&s);
    let pub = ts::take_from_sender<Publisher>(&s);
    let (pool, cap) = shielded_pool::new<SUI>(
        &pub,
        &mut reg,
        option::none(),
        option::none(),
        ts::ctx(&mut s),
    );

    assert_eq!(object::id_address(&pool), POC_POOL);
    assert_eq!(shielded_pool::root(&pool), DEP_ROOT); // == the genesis root
    assert_eq!(DEP_ROOT, ATK_ROOT);

    shielded_pool::share(pool);
    transfer::public_transfer(cap, ADMIN);
    ts::return_to_sender(&s, pub);
    ts::return_shared(reg);
    ts::end(s);
}

// === F-1: the drain must ABORT ===

/// THE REGRESSION GUARD. This is the original PoC, unchanged in substance: a
/// funded pool, then ATTACKER submits a valid all-zero-value transfer naming
/// ITSELF as relayer with `relayer_fee == the entire pool balance`.
///
/// It used to PASS — the pool ended at 0 and the attacker held the funds. It
/// must now ABORT with `EInvalidRelayerFee` at step 3b, because a fee is only
/// payable on a leg whose cleartext value the proof actually commits to. (Step
/// 3b runs before verify, so `atk_proof()` — which is bound to a ZERO-fee
/// ExtData — is never even checked. Both defences are live; this one fires
/// first.)
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun f1_fee_drain_now_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);

    ts::next_tx(&mut s, ATTACKER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let stolen = pool.balance_value();
    assert_eq!(stolen, DEPOSIT_AMOUNT);

    let e = ext_data::new(
        @0x0,
        0, // value == 0 → the private leg the drain rode on
        false,
        ATTACKER, // relayer == submitter == the attacker
        stolen, // relayer_fee == the ENTIRE pool balance
        vector[],
        vector[],
    );
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, atk_proof(), e, &clk, ts::ctx(&mut s));
    abort
}

/// Even the OFFICIAL relayer, with a generous cap, cannot take a fee on the
/// private leg: there is no proof-committed value for it to come out of.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun official_relayer_fee_on_private_leg_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, DEPOSIT_AMOUNT);

    ts::next_tx(&mut s, RELAYER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let e = ext_data::new(@0x0, 0, false, RELAYER, 1, vector[], vector[]);
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, atk_proof(), e, &clk, ts::ctx(&mut s));
    abort
}

/// The private leg is NOT broken by the fix: with `relayer_fee == 0` a real
/// zero-value internal transfer still succeeds, and the pool balance is
/// untouched (conservation on the private leg: Δ == 0 == public_value).
#[test]
fun private_transfer_with_zero_fee_still_works() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);

    ts::next_tx(&mut s, ATTACKER); // any sender: this leg is permissionless
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    let before = pool.balance_value();
    let e = ext_data::new(@0x0, 0, false, @0x0, 0, vector[], vector[]);
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, atk_proof(), e, &clk, ts::ctx(&mut s));
    assert_eq!(pool.balance_value(), before); // Δbalance == 0
    assert_eq!(pool.is_nullifier_spent(ATK_NULL0), true);
    assert_eq!(pool.next_index(), 4); // leg A's pair + this pair
    ts::return_shared(clk);
    ts::return_shared(pool);
    ts::end(s);
}

// === PHASE-1: the ext-data binding ===

/// THE PHASE-1 GUARD, and the counterpart to `f1_fee_drain_now_aborts`.
///
/// A relayer is handed the user's zero-fee withdraw proof. Everything the old
/// code checked still passes: the pool matches, the root is known, the relayer
/// is the submitter, `public_value` is `-400000` either way, the nullifiers are
/// unspent. The relayer changes ONE thing the old public inputs did not
/// cover — it names itself and takes a fee inside every cap.
///
/// That now moves `ext_data_hash`, hence public input 0, so the proof is for a
/// transaction that is not this one: `EInvalidProof`. Before Phase 1 this
/// SUCCEEDED and the relayer was paid.
#[test, expected_failure(abort_code = shielded_pool::EInvalidProof)]
fun relayer_cannot_reuse_a_zero_fee_proof_to_charge_a_fee() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_BPS_CEILING);

    // WD_NOFEE_PROOF is bound to (relayer @0x0, fee 0). Submitting it with a
    // fee-bearing ExtData must not verify.
    submit_withdraw(&mut s, RELAYER, RELAYER, FEE_AT_BPS_CEILING, WD_NOFEE_PROOF);
    abort
}

/// The mirror image: a fee-bearing proof cannot be replayed as a different
/// fee-bearing transaction. Same note, same value, same relayer — only the fee
/// differs, and it is INSIDE both caps, so nothing before verify objects.
#[test, expected_failure(abort_code = shielded_pool::EInvalidProof)]
fun a_proof_is_bound_to_exactly_one_fee() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_BPS_CEILING);

    // Proof bound to FEE_AT_ADMIN_CAP (5000); presented for FEE_AT_BPS_CEILING
    // (20000). Both are legal fees. Only the binding says no.
    submit_withdraw(&mut s, RELAYER, RELAYER, FEE_AT_BPS_CEILING, WD_FEE_ADMIN_CAP_PROOF);
    abort
}

/// The withdrawal lands at the address the PROOF committed to, not at the
/// submitter. Here ATTACKER lands the transaction and RECIPIENT gets the money.
///
/// This is the defect at its most direct: `process_transaction` used to RETURN
/// the coin into the PTB, so whoever assembled the transaction kept it.
#[test]
fun withdrawal_goes_to_the_committed_recipient_not_the_submitter() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);

    let after = submit_withdraw(&mut s, ATTACKER, @0x0, 0, WD_NOFEE_PROOF);
    assert_eq!(after, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT);

    // RECIPIENT holds the whole withdrawal...
    assert_recipient_paid(&mut s, WITHDRAW_AMOUNT);

    // ...and the submitter holds nothing.
    ts::next_tx(&mut s, ATTACKER);
    assert!(!ts::has_most_recent_for_sender<Coin<SUI>>(&s));
    ts::end(s);
}

// === The pause fix: the kill switch now covers the private leg ===

/// NEW BEHAVIOUR (Phase 0). `paused` used to be asserted BELOW the
/// `value == 0` early return, so a paused pool happily processed internal
/// transfers — the very leg F-1 rode on, which made the kill switch useless
/// against the drain. A paused pool must now refuse a zero-value transfer.
#[test, expected_failure(abort_code = shielded_pool::EComplianceRefused)]
fun paused_pool_rejects_zero_value_internal_transfer() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    pause(&mut s);

    ts::next_tx(&mut s, ATTACKER);
    let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
    let clk = ts::take_shared<Clock>(&s);
    // fee 0 — so this is refused by the PAUSE, not by the fee policy.
    let e = ext_data::new(@0x0, 0, false, @0x0, 0, vector[], vector[]);
    let c = coin::zero<SUI>(ts::ctx(&mut s));
    shielded_pool::transact(&mut pool, c, atk_proof(), e, &clk, ts::ctx(&mut s));
    abort
}

/// The public legs were already covered by the kill switch; keep it asserted so
/// the reorder cannot silently drop them. This is a real proof reaching step 7.
#[test, expected_failure(abort_code = shielded_pool::EComplianceRefused)]
fun paused_pool_rejects_withdraw() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    pause(&mut s);
    submit_withdraw(&mut s, ATTACKER, @0x0, 0, WD_NOFEE_PROOF);
    abort
}

/// ...and the pause LAPSES, so the same withdraw succeeds once the window ends.
/// This is the liveness half: a pause that could not expire would strand every
/// note in the pool the moment the `PoolAdminCap` was lost.
#[test]
fun withdraw_succeeds_once_the_pause_expires() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    pause(&mut s);

    ts::next_tx(&mut s, ADMIN);
    {
        let mut clk = ts::take_shared<Clock>(&s);
        clk.set_for_testing(shielded_pool::max_pause_ms());
        ts::return_shared(clk);
    };

    let after = submit_withdraw(&mut s, ATTACKER, @0x0, 0, WD_NOFEE_PROOF);
    assert_eq!(after, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT);
    ts::end(s);
}

// === The fee caps ===

/// A fee EXACTLY at the immutable bps ceiling (and exactly at the admin cap) is
/// ALLOWED, and every party gets exactly the right amount:
///   pool     : 1_000_000 → 600_000  (Δ == -WITHDRAW_AMOUNT == public_value)
///   relayer  : +20_000              (the fee, carved OUT of the withdrawn value)
///   recipient: +380_000             (value - fee, sent to the COMMITTED address)
#[test]
fun legit_fee_bearing_withdraw_still_works() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_BPS_CEILING);

    let after = submit_withdraw(
        &mut s,
        RELAYER,
        RELAYER,
        FEE_AT_BPS_CEILING,
        WD_FEE_CEILING_PROOF,
    );
    assert_eq!(after, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT);

    assert_recipient_paid(&mut s, WITHDRAW_AMOUNT - FEE_AT_BPS_CEILING);

    ts::next_tx(&mut s, RELAYER);
    let paid = ts::take_from_sender<Coin<SUI>>(&s);
    assert_eq!(paid.value(), FEE_AT_BPS_CEILING);
    ts::return_to_sender(&s, paid);
    ts::end(s);
}

/// One unit over the IMMUTABLE bps ceiling aborts at step 3b, even though the
/// operator's absolute cap is wide open and the relayer is the official one.
/// (Pre-verify, so the proof it carries is irrelevant.)
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_one_over_bps_ceiling_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, DEPOSIT_AMOUNT); // absolute cap deliberately generous
    submit_withdraw(
        &mut s,
        RELAYER,
        RELAYER,
        FEE_AT_BPS_CEILING + 1,
        WD_FEE_CEILING_PROOF,
    );
    abort
}

/// A fee exactly at the OPERATOR's absolute cap (well under the bps ceiling) is
/// allowed.
#[test]
fun fee_exactly_at_admin_cap_is_allowed() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_ADMIN_CAP);
    let after = submit_withdraw(
        &mut s,
        RELAYER,
        RELAYER,
        FEE_AT_ADMIN_CAP,
        WD_FEE_ADMIN_CAP_PROOF,
    );
    assert_eq!(after, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT);
    assert_recipient_paid(&mut s, WITHDRAW_AMOUNT - FEE_AT_ADMIN_CAP);
    ts::end(s);
}

/// One unit over the operator's absolute cap aborts. 5001 is far below the bps
/// ceiling (20000), so this isolates the `max_fee` check.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_one_over_admin_cap_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_ADMIN_CAP);
    submit_withdraw(
        &mut s,
        RELAYER,
        RELAYER,
        FEE_AT_ADMIN_CAP + 1,
        WD_FEE_ADMIN_CAP_PROOF,
    );
    abort
}

/// An UNOFFICIAL relayer cannot charge a fee, even a tiny one, even with a valid
/// proof and even though it is the legitimate submitter of its own PTB.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_to_unofficial_relayer_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_BPS_CEILING); // the official relayer is RELAYER
    submit_withdraw(&mut s, ATTACKER, ATTACKER, 1000, WD_NOFEE_PROOF);
    abort
}

/// A self-submitted withdraw (`relayer == @0x0`, no relayer at all) cannot pay a
/// fee: `@0x0` is never the official relayer.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_with_no_named_relayer_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, FEE_AT_BPS_CEILING);
    submit_withdraw(&mut s, ATTACKER, @0x0, 1000, WD_NOFEE_PROOF);
    abort
}

/// FAIL-CLOSED DEFAULT: a fresh pool has no relayer policy, so no fee is payable
/// at all until the operator explicitly opens one.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_before_any_policy_is_set_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    // NO set_policy call.
    submit_withdraw(&mut s, RELAYER, RELAYER, 1, WD_FEE_CEILING_PROOF);
    abort
}

/// A closed policy (`max_fee == 0`) refuses fees even for the named relayer —
/// the operator's own off switch for the relayed path.
#[test, expected_failure(abort_code = shielded_pool::EInvalidRelayerFee)]
fun fee_with_zero_admin_cap_aborts() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    set_policy(&mut s, 0);
    submit_withdraw(&mut s, RELAYER, RELAYER, 1, WD_FEE_CEILING_PROOF);
    abort
}

/// A withdraw with NO fee needs no policy and no relayer, and still conserves.
#[test]
fun zero_fee_withdraw_needs_no_policy() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);
    fund_pool(&mut s);
    let after = submit_withdraw(&mut s, ATTACKER, @0x0, 0, WD_NOFEE_PROOF);
    assert_eq!(after, DEPOSIT_AMOUNT - WITHDRAW_AMOUNT);
    ts::end(s);
}

// === The conservation invariant, across all three legs ===

/// THE INVARIANT UNDER TEST: on every leg, the change in the pool's balance
/// equals EXACTLY the signed public value the proof committed to (step 4 ties
/// `ext_data.public_value()` to `proof.public_value()`):
///
///   deposit          : Δ == +DEPOSIT_AMOUNT   (fee 0 ⇒ public_value == +amount)
///   internal transfer: Δ ==  0                (public_value == 0 mod r)
///   withdraw + fee   : Δ == -WITHDRAW_AMOUNT  (public_value == -value; the fee
///                                              is carved out of `value`, so it
///                                              does NOT widen the outflow)
///
/// F-1 was this equation being off by exactly `relayer_fee` on the middle leg.
/// `shielded_pool` now asserts it in-line at step 12; this test asserts it from
/// the outside, with real proofs, and checks where every unit went.
#[test]
fun conservation_holds_across_deposit_transfer_and_withdraw() {
    let mut s = ts::begin(ADMIN);
    setup_pool(&mut s);

    // ── Leg 1: deposit ───────────────────────────────────────────────────────
    fund_pool(&mut s); // asserts Δ == +DEPOSIT_AMOUNT
    let mut expected = DEPOSIT_AMOUNT;

    // ── Leg 2: private internal transfer, fee 0 ──────────────────────────────
    ts::next_tx(&mut s, ATTACKER);
    {
        let mut pool = ts::take_shared<ShieldedPool<SUI>>(&s);
        let clk = ts::take_shared<Clock>(&s);
        let before = pool.balance_value();
        assert_eq!(before, expected);
        let e = ext_data::new(@0x0, 0, false, @0x0, 0, vector[], vector[]);
        let c = coin::zero<SUI>(ts::ctx(&mut s));
        shielded_pool::transact(&mut pool, c, atk_proof(), e, &clk, ts::ctx(&mut s));
        assert_eq!(pool.balance_value(), before); // Δ == 0
        ts::return_shared(clk);
        ts::return_shared(pool);
    };

    // ── Leg 3: withdraw WITH a fee, at the bps ceiling ───────────────────────
    set_policy(&mut s, FEE_AT_BPS_CEILING);
    let after = submit_withdraw(
        &mut s,
        RELAYER,
        RELAYER,
        FEE_AT_BPS_CEILING,
        WD_FEE_CEILING_PROOF,
    );
    expected = expected - WITHDRAW_AMOUNT; // Δ == -value, NOT -(value + fee)
    assert_eq!(after, expected);

    // Every unit accounted for: pool 600_000 + relayer 20_000 + recipient
    // 380_000 == the 1_000_000 deposited. Nothing minted, nothing burned.
    assert_recipient_paid(&mut s, WITHDRAW_AMOUNT - FEE_AT_BPS_CEILING);
    ts::next_tx(&mut s, RELAYER);
    let paid = ts::take_from_sender<Coin<SUI>>(&s);
    assert_eq!(
        after + paid.value() + (WITHDRAW_AMOUNT - FEE_AT_BPS_CEILING),
        DEPOSIT_AMOUNT,
    );
    ts::return_to_sender(&s, paid);
    ts::end(s);
}
