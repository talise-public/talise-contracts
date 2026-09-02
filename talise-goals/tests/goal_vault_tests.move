/// Tests for the per-goal savings vault.
///
/// Coverage:
///   • happy path: create → deposit → progress/complete → withdraw → close
///   • create_with funds the vault in one call
///   • owner-only: a non-owner withdraw aborts ENotOwner
///   • over-withdraw aborts EInsufficientBalance
///   • progress_bps / is_complete math (incl. 0-target and over-target caps)
///   • ownership handoff: `transfer_ownership` keeps the `owner` field and the
///     holding address in agreement, so a transferred vault stays spendable;
///     plus its non-owner / @0x0 / no-op rejections
///   • `total_value` saturates, so a hostile `basis` cannot brick the views
///   • `new`/`keep` compose (create, fund and configure before delivery)
///   • replay facts: `create_with` reports its funding, a rename reports the name
///   • lifetime totals saturate across deposit/withdraw cycles
///
/// Dummy coin type `T = SUI` via `coin::mint_for_testing`.
#[test_only]
module talise_goals::goal_vault_tests;

use std::unit_test::assert_eq;
use sui::{clock, coin, event, sui::SUI, test_scenario as ts};
use talise_goals::goal_vault::{Self, GoalVault, GoalDeposited, GoalRenamedV2, GoalOwnerChanged};

const OWNER: address = @0xA;
const RANDO: address = @0xB;
/// Third party, so an ownership handoff can be tested between two addresses
/// that are both non-creators.
const HEIR: address = @0xC;

const VENUE_NAVI: u8 = 1;

/// Stand-in for a venue lending receipt (NAVI account/obligation). key+store
/// is all `park_receipt`/`take_receipt` require of `R`.
public struct FakeReceipt has key, store { id: UID }

#[test]
fun create_deposit_withdraw_close() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    goal_vault::create<SUI>(b"Singapore Trip", 1000, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    assert_eq!(goal_vault::balance(&v), 0);
    assert_eq!(goal_vault::target(&v), 1000);
    assert_eq!(goal_vault::owner(&v), OWNER);
    assert_eq!(goal_vault::is_complete(&v), false);

    // deposit 600 → 60% progress, not complete
    goal_vault::deposit(&mut v, coin::mint_for_testing<SUI>(600, ts::ctx(&mut sc)));
    assert_eq!(goal_vault::balance(&v), 600);
    assert_eq!(goal_vault::progress_bps(&v), 6000);
    assert_eq!(goal_vault::is_complete(&v), false);

    // deposit 500 → 1100 ≥ target → complete, progress capped at 10000
    goal_vault::deposit(&mut v, coin::mint_for_testing<SUI>(500, ts::ctx(&mut sc)));
    assert_eq!(goal_vault::balance(&v), 1100);
    assert_eq!(goal_vault::is_complete(&v), true);
    assert_eq!(goal_vault::progress_bps(&v), 10000);
    assert_eq!(goal_vault::deposits_total(&v), 1100);

    // withdraw 400 anytime → 700 left
    let out = goal_vault::withdraw(&mut v, 400, ts::ctx(&mut sc));
    assert_eq!(coin::value(&out), 400);
    assert_eq!(goal_vault::balance(&v), 700);
    assert_eq!(goal_vault::withdrawals_total(&v), 400);
    coin::burn_for_testing(out);

    // close → returns remaining 700 and deletes the object
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    assert_eq!(coin::value(&rest), 700);
    coin::burn_for_testing(rest);

    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun create_with_funds_immediately() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    let seed = coin::mint_for_testing<SUI>(250, ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Laptop", 250, seed, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    assert_eq!(goal_vault::balance(&v), 250);
    assert_eq!(goal_vault::is_complete(&v), true);
    assert_eq!(goal_vault::deposits_total(&v), 250);

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun zero_target_never_complete() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Open fund", 0, coin::mint_for_testing<SUI>(999, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    assert_eq!(goal_vault::is_complete(&v), false);
    assert_eq!(goal_vault::progress_bps(&v), 0);
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun park_and_take_receipt() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Yielding goal", 1000, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // Owner parks a venue receipt (after an SDK supply PTB) → venue/basis set.
    let receipt = FakeReceipt { id: object::new(ts::ctx(&mut sc)) };
    goal_vault::park_receipt(&mut v, receipt, VENUE_NAVI, 800, ts::ctx(&mut sc));
    assert_eq!(goal_vault::venue(&v), VENUE_NAVI);
    assert_eq!(goal_vault::basis(&v), 800);
    assert_eq!(goal_vault::has_receipt(&v), true);

    // Owner pulls it back out to run a redeem PTB → tracking cleared.
    let back: FakeReceipt = goal_vault::take_receipt(&mut v, ts::ctx(&mut sc));
    assert_eq!(goal_vault::venue(&v), 0);
    assert_eq!(goal_vault::basis(&v), 0);
    assert_eq!(goal_vault::has_receipt(&v), false);
    let FakeReceipt { id } = back;
    id.delete();

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::EReceiptParked)]
fun cannot_close_with_parked_receipt() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Yielding goal", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    let receipt = FakeReceipt { id: object::new(ts::ctx(&mut sc)) };
    goal_vault::park_receipt(&mut v, receipt, VENUE_NAVI, 100, ts::ctx(&mut sc));

    // Closing while a receipt is parked must abort (funds would be orphaned).
    let rest = goal_vault::close(v, ts::ctx(&mut sc));

    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::ENotOwner)]
fun non_owner_cannot_withdraw() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Vault", 0, coin::mint_for_testing<SUI>(500, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // RANDO signs the next tx and tries to withdraw → aborts ENotOwner.
    ts::next_tx(&mut sc, RANDO);
    let out = goal_vault::withdraw(&mut v, 100, ts::ctx(&mut sc));

    // Unreachable, but must type-check (no drop on these resources).
    coin::burn_for_testing(out);
    ts::return_to_address(OWNER, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::EInsufficientBalance)]
fun cannot_overdraw() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Vault", 0, coin::mint_for_testing<SUI>(100, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    let out = goal_vault::withdraw(&mut v, 999, ts::ctx(&mut sc)); // > balance → aborts

    coin::burn_for_testing(out);
    ts::return_to_address(OWNER, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// Ownership handoff — the finding that actually loses money.
//
// `GoalVault` has `store`, so a plain `public_transfer` is reachable by anyone
// holding one. Before `transfer_ownership`, that left `owner` pointing at the
// old address while the object sat with the new holder: neither could act, and
// the funds were unrecoverable. These pin the handoff that replaces it.

#[test]
fun transfer_ownership_moves_custody_and_funds() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Handover", 0, coin::mint_for_testing<SUI>(900, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    goal_vault::transfer_ownership(v, HEIR, ts::ctx(&mut sc));

    // The recorded owner and the address actually holding the object agree, so
    // the money is still spendable — the whole point of the fix.
    ts::next_tx(&mut sc, HEIR);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    assert_eq!(goal_vault::owner(&v), HEIR);
    assert_eq!(goal_vault::balance(&v), 900);

    let out = goal_vault::withdraw(&mut v, 900, ts::ctx(&mut sc));
    assert_eq!(coin::value(&out), 900);
    coin::burn_for_testing(out);

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun transfer_ownership_records_the_old_and_new_owner() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Handover", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    let vault_id = object::id(&v);

    goal_vault::transfer_ownership(v, HEIR, ts::ctx(&mut sc));

    let moved = event::events_by_type<GoalOwnerChanged>();
    assert_eq!(moved.length(), 1);
    let (id, old_owner, new_owner) = goal_vault::goal_owner_changed_fields(&moved[0]);
    assert_eq!(id, vault_id);
    assert_eq!(old_owner, OWNER);
    assert_eq!(new_owner, HEIR);

    ts::next_tx(&mut sc, HEIR);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::ENotOwner)]
fun old_owner_cannot_withdraw_after_transfer_ownership() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Handover", 0, coin::mint_for_testing<SUI>(500, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    goal_vault::transfer_ownership(v, HEIR, ts::ctx(&mut sc));

    // Custody really moved: the previous owner is now just another address.
    ts::next_tx(&mut sc, HEIR);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    ts::next_tx(&mut sc, OWNER);
    let out = goal_vault::withdraw(&mut v, 100, ts::ctx(&mut sc));

    coin::burn_for_testing(out);
    ts::return_to_address(HEIR, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::ENotOwner)]
fun non_owner_cannot_transfer_ownership() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Handover", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // RANDO must not be able to redirect someone else's goal to himself.
    ts::next_tx(&mut sc, RANDO);
    goal_vault::transfer_ownership(v, RANDO, ts::ctx(&mut sc));

    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::EZeroAddress)]
fun transfer_ownership_rejects_the_null_address() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Handover", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // @0x0 would brick the vault exactly like the bug this function prevents.
    goal_vault::transfer_ownership(v, @0x0, ts::ctx(&mut sc));

    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::ESameOwner)]
fun transfer_ownership_rejects_a_no_op_handoff() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Handover", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    goal_vault::transfer_ownership(v, OWNER, ts::ctx(&mut sc));

    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// total_value overflow — a view that aborts is a permanent read outage.

#[test]
fun total_value_saturates_instead_of_bricking_the_views() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Yielding goal", 1000, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // A basis of u64::MAX is admissible while principal is 0, so the park-time
    // bound alone cannot save the views — a later deposit pushes the sum over.
    let receipt = FakeReceipt { id: object::new(ts::ctx(&mut sc)) };
    goal_vault::park_receipt_v2(&mut v, receipt, VENUE_NAVI, std::u64::max_value!(), ts::ctx(&mut sc));
    goal_vault::deposit(&mut v, coin::mint_for_testing<SUI>(1000, ts::ctx(&mut sc)));

    // Each of these would abort on an unchecked `principal + basis`.
    assert_eq!(goal_vault::total_value(&v), std::u64::max_value!());
    assert_eq!(goal_vault::is_complete(&v), true);
    assert_eq!(goal_vault::progress_bps(&v), 10000);

    let back: FakeReceipt = goal_vault::take_receipt_v2(&mut v, ts::ctx(&mut sc));
    let FakeReceipt { id } = back;
    id.delete();
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::EBasisOverflow)]
fun park_receipt_rejects_a_basis_that_overflows_total_value() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Yielding goal", 0, coin::mint_for_testing<SUI>(1000, ts::ctx(&mut sc)), &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    let receipt = FakeReceipt { id: object::new(ts::ctx(&mut sc)) };
    goal_vault::park_receipt_v2(&mut v, receipt, VENUE_NAVI, std::u64::max_value!(), ts::ctx(&mut sc));

    ts::return_to_address(OWNER, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// Composability — `new` returns the object so a PTB can keep building.

#[test]
fun new_returns_a_vault_that_can_be_used_before_delivery() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    // Create, fund and configure in one transaction — impossible with `create`,
    // which transfers to the sender and returns nothing.
    let mut v = goal_vault::new<SUI>(b"Composed", 100, &clk, ts::ctx(&mut sc));
    goal_vault::deposit_v2(&mut v, coin::mint_for_testing<SUI>(400, ts::ctx(&mut sc)), ts::ctx(&mut sc));
    goal_vault::set_target_v2(&mut v, 400, ts::ctx(&mut sc));
    goal_vault::rename_v2(&mut v, b"Composed goal", ts::ctx(&mut sc));
    goal_vault::keep(v, ts::ctx(&mut sc));

    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    assert_eq!(goal_vault::balance(&v), 400);
    assert_eq!(goal_vault::target(&v), 400);
    assert_eq!(goal_vault::is_complete(&v), true);
    assert_eq!(goal_vault::owner(&v), OWNER);

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun new_with_funds_the_returned_vault() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    let seed = coin::mint_for_testing<SUI>(750, ts::ctx(&mut sc));
    let v = goal_vault::new_with<SUI>(b"Seeded", 750, seed, &clk, ts::ctx(&mut sc));
    assert_eq!(goal_vault::balance(&v), 750);
    assert_eq!(goal_vault::deposits_total(&v), 750);

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// Event replay facts.

#[test]
fun create_with_reports_its_initial_funding() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    let seed = coin::mint_for_testing<SUI>(250, ts::ctx(&mut sc));
    goal_vault::create_with<SUI>(b"Laptop", 250, seed, &clk, ts::ctx(&mut sc));

    // Without this event an indexer reducing GoalDeposited - GoalWithdrawn
    // projects a balance of 0 for a goal that is actually funded.
    let deposits = event::events_by_type<GoalDeposited>();
    assert_eq!(deposits.length(), 1);
    let (_id, who, amount, balance) = goal_vault::goal_deposited_fields(&deposits[0]);
    assert_eq!(who, OWNER);
    assert_eq!(amount, 250);
    assert_eq!(balance, 250);

    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun create_without_funding_reports_no_deposit() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));

    goal_vault::create<SUI>(b"Empty", 100, &clk, ts::ctx(&mut sc));
    assert_eq!(event::events_by_type<GoalDeposited>().length(), 0);

    ts::next_tx(&mut sc, OWNER);
    let v = ts::take_from_sender<GoalVault<SUI>>(&sc);
    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test]
fun rename_records_the_new_name() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Old name", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    goal_vault::rename_v2(&mut v, b"New name", ts::ctx(&mut sc));
    assert_eq!(goal_vault::name(&v), b"New name".to_string());

    // The published GoalRenamed carries no name, so it commits no replayable
    // fact; GoalRenamedV2 is what an indexer can actually reduce.
    let renames = event::events_by_type<GoalRenamedV2>();
    assert_eq!(renames.length(), 1);
    let (_id, who, name) = goal_vault::goal_renamed_v2_fields(&renames[0]);
    assert_eq!(who, OWNER);
    assert_eq!(name, b"New name".to_string());

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// Lifetime accumulators are totals over CYCLES, not held funds.

#[test]
fun lifetime_totals_saturate_rather_than_self_dos() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    let max = std::u64::max_value!();
    goal_vault::create<SUI>(b"Churn", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    // One full deposit/withdraw cycle at the u64 ceiling leaves the vault empty
    // but both accumulators already maxed.
    goal_vault::deposit(&mut v, coin::mint_for_testing<SUI>(max, ts::ctx(&mut sc)));
    let out = goal_vault::withdraw(&mut v, max, ts::ctx(&mut sc));
    coin::burn_for_testing(out);
    assert_eq!(goal_vault::deposits_total(&v), max);
    assert_eq!(goal_vault::withdrawals_total(&v), max);
    assert_eq!(goal_vault::balance(&v), 0);

    // A second cycle overflowed both counters before they saturated, which
    // aborted deposit and withdraw — money the vault could still legitimately
    // hold became unreachable.
    goal_vault::deposit(&mut v, coin::mint_for_testing<SUI>(max, ts::ctx(&mut sc)));
    let out = goal_vault::withdraw(&mut v, max, ts::ctx(&mut sc));
    coin::burn_for_testing(out);
    assert_eq!(goal_vault::deposits_total(&v), max);
    assert_eq!(goal_vault::withdrawals_total(&v), max);

    let rest = goal_vault::close(v, ts::ctx(&mut sc));
    coin::burn_for_testing(rest);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

// ───────────────────────────────────────────────────────────────────
// deposit_v2 restores the owner assert the published `deposit` cannot make.

#[test, expected_failure(abort_code = goal_vault::ENotOwner)]
fun non_owner_cannot_deposit_v2() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Vault", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    ts::next_tx(&mut sc, RANDO);
    goal_vault::deposit_v2(&mut v, coin::mint_for_testing<SUI>(10, ts::ctx(&mut sc)), ts::ctx(&mut sc));

    ts::return_to_address(OWNER, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}

#[test, expected_failure(abort_code = goal_vault::ENotOwner)]
fun non_owner_cannot_rename_v2() {
    let mut sc = ts::begin(OWNER);
    let clk = clock::create_for_testing(ts::ctx(&mut sc));
    goal_vault::create<SUI>(b"Vault", 0, &clk, ts::ctx(&mut sc));
    ts::next_tx(&mut sc, OWNER);
    let mut v = ts::take_from_sender<GoalVault<SUI>>(&sc);

    ts::next_tx(&mut sc, RANDO);
    goal_vault::rename_v2(&mut v, b"Stolen", ts::ctx(&mut sc));

    ts::return_to_address(OWNER, v);
    clock::destroy_for_testing(clk);
    ts::end(sc);
}
