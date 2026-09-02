#[test_only]
module talise_profile::profile_tests;

use talise_profile::profile;
use sui::{test_scenario as ts, clock};
use std::{string, unit_test::assert_eq};

#[test]
fun create_then_update() {
    let owner = @0xA;
    let mut sc = ts::begin(owner);
    let clk = clock::create_for_testing(sc.ctx());

    // First-time create returns a Profile (the PTB transfers it to the owner).
    let mut p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{\"color\":\"classic\",\"bg\":\"worldcup\"}"),
        &clk,
        sc.ctx(),
    );
    assert_eq!(profile::avatar(&p), string::utf8(b"copilot"));
    assert_eq!(profile::owner(&p), owner);

    // Update swaps avatar + config in place.
    profile::set(
        &mut p,
        string::utf8(b"nft:0xabc"),
        string::utf8(b"{\"color\":\"violet\",\"bg\":\"beach\"}"),
        &clk,
        sc.ctx(),
    );
    assert_eq!(profile::avatar(&p), string::utf8(b"nft:0xabc"));
    assert_eq!(profile::config(&p), string::utf8(b"{\"color\":\"violet\",\"bg\":\"beach\"}"));

    transfer::public_transfer(p, owner);
    clock::destroy_for_testing(clk);
    sc.end();
}

/// The brick: `Profile` has `store`, so a bare `public_transfer` leaves the
/// `owner` mirror naming someone who no longer holds the object.
#[test, expected_failure(abort_code = profile::ENotOwner)]
fun set_rejects_the_new_holder_after_a_bare_transfer() {
    let alice = @0xA;
    let bob = @0xB;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    let p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{}"),
        &clk,
        sc.ctx(),
    );
    transfer::public_transfer(p, bob);

    // Bob now owns the object, so the runtime hands it to him — but the mirror
    // still says Alice, and Alice can no longer form a transaction over it.
    sc.next_tx(bob);
    let mut p = sc.take_from_sender<profile::Profile>();
    profile::set(&mut p, string::utf8(b"nft:0xbob"), string::utf8(b"{}"), &clk, sc.ctx());

    abort
}

/// `set_v2` re-derives the owner from the signed transaction, so the same
/// transfer that bricks `set` leaves the profile writable and heals the mirror.
#[test]
fun set_v2_keeps_a_transferred_profile_writable() {
    let alice = @0xA;
    let bob = @0xB;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    let p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{}"),
        &clk,
        sc.ctx(),
    );
    transfer::public_transfer(p, bob);

    sc.next_tx(bob);
    let mut p = sc.take_from_sender<profile::Profile>();
    profile::set_v2(&mut p, string::utf8(b"nft:0xbob"), string::utf8(b"{}"), &clk, sc.ctx());
    assert_eq!(profile::avatar(&p), string::utf8(b"nft:0xbob"));
    assert_eq!(profile::owner(&p), bob);

    // Healed: the published `set` works for Bob again.
    profile::set(&mut p, string::utf8(b"copilot"), string::utf8(b"{}"), &clk, sc.ctx());
    assert_eq!(profile::avatar(&p), string::utf8(b"copilot"));

    sc.return_to_sender(p);
    clock::destroy_for_testing(clk);
    sc.end();
}

/// The sanctioned handoff keeps the mirror in step, so the recipient never needs
/// the healing path in the first place.
#[test]
fun transfer_ownership_hands_over_a_usable_profile() {
    let alice = @0xA;
    let bob = @0xB;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    let p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{}"),
        &clk,
        sc.ctx(),
    );
    profile::transfer_ownership(p, bob);

    sc.next_tx(bob);
    let mut p = sc.take_from_sender<profile::Profile>();
    assert_eq!(profile::owner(&p), bob);
    profile::set(&mut p, string::utf8(b"nft:0xbob"), string::utf8(b"{}"), &clk, sc.ctx());
    assert_eq!(profile::avatar(&p), string::utf8(b"nft:0xbob"));

    sc.return_to_sender(p);
    clock::destroy_for_testing(clk);
    sc.end();
}

#[test, expected_failure(abort_code = profile::EZeroRecipient)]
fun transfer_ownership_rejects_the_zero_address() {
    let alice = @0xA;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    let p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{}"),
        &clk,
        sc.ctx(),
    );
    profile::transfer_ownership(p, @0x0);

    abort
}

/// `create_and_keep` settles delivery itself, so there is no window in which an
/// indexer has seen a profile the sender does not hold.
#[test]
fun create_and_keep_delivers_to_the_sender() {
    let alice = @0xA;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    profile::create_and_keep(
        string::utf8(b"copilot"),
        string::utf8(b"{\"color\":\"classic\"}"),
        &clk,
        sc.ctx(),
    );

    sc.next_tx(alice);
    let p = sc.take_from_sender<profile::Profile>();
    assert_eq!(profile::avatar(&p), string::utf8(b"copilot"));
    assert_eq!(profile::owner(&p), alice);

    sc.return_to_sender(p);
    clock::destroy_for_testing(clk);
    sc.end();
}

/// The exit: a stale mirror must not strand the storage deposit either.
#[test]
fun destroy_releases_a_profile_with_a_stale_mirror() {
    let alice = @0xA;
    let bob = @0xB;
    let mut sc = ts::begin(alice);
    let clk = clock::create_for_testing(sc.ctx());

    let p = profile::create(
        string::utf8(b"copilot"),
        string::utf8(b"{}"),
        &clk,
        sc.ctx(),
    );
    transfer::public_transfer(p, bob);

    sc.next_tx(bob);
    profile::destroy(sc.take_from_sender<profile::Profile>());

    sc.next_tx(bob);
    assert!(!ts::has_most_recent_for_sender<profile::Profile>(&sc));

    clock::destroy_for_testing(clk);
    sc.end();
}
