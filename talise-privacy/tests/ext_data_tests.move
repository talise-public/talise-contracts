/// The ExtData commitment — the cross-language contract, and the properties the
/// whole "a proof is not a bearer instrument" fix rests on.
///
/// `ext_data::hash()` is folded into public input 0 by `proof::context`, so the
/// SNARK is bound to exactly one ExtData. Two things must therefore hold, and
/// this module asserts both:
///
///   1. Move and Rust compute the SAME hash for the same ExtData. If they drift,
///      every proof fails to verify — a fail-closed brick, not a theft, but the
///      pool stops working and the cause is invisible from either side alone.
///      `hash_matches_rust_vector` pins a shared known-answer vector.
///
///   2. Every field is actually covered. A field left out of the preimage is a
///      field an adversary can change after the fact while the proof still
///      verifies — which is precisely the defect being fixed. `every_field_moves_the_hash`
///      changes one field at a time and requires the hash to move.
#[test_only]
module talise_privacy::ext_data_tests;

use std::unit_test::assert_eq;
use talise_privacy::ext_data;

const RECIPIENT: address = @0xa1;
const RELAYER: address = @0xfee1;

fun kat(): ext_data::ExtData {
    ext_data::new(
        RECIPIENT,
        1_000_000,
        false,
        RELAYER,
        5_000,
        x"deadbeef",
        x"0102",
    )
}

/// THE CROSS-LANGUAGE GATE.
///
/// This exact number is printed by
/// `circuit/src/ext_data.rs::tests::known_answer_vector`
/// (`cargo test --lib ext_data::tests::known_answer_vector -- --nocapture`) for
/// the identical input. If the Move preimage, the Rust preimage, the domain
/// separator, the field order, the integer endianness, or the length-prefix
/// width ever diverge, this fails — which is the only cheap way to catch a
/// divergence that would otherwise present as "all proofs suddenly invalid".
#[test]
fun hash_matches_rust_vector() {
    assert_eq!(
        kat().test_hash(),
        1847478724875848812473156618320175898211907625908296780818306429014633944223,
    );
}

/// The preimage is exactly as documented: 25-byte domain + 32 + 8 + 1 + 32 + 8 +
/// (8 + 4) + (8 + 2) == 128 bytes for this vector. Pinning the length catches an
/// accidentally-dropped or duplicated field that happens not to change the
/// digest's plausibility.
#[test]
fun preimage_layout_is_fixed_width() {
    assert_eq!(kat().test_preimage().length(), 128);
}

/// Every field must move the hash. A field that does not is a field the proof
/// does not commit to.
#[test]
fun every_field_moves_the_hash() {
    let base = kat().test_hash();

    // recipient — the field whose absence let a relayer take the withdrawal.
    assert!(
        ext_data::new(@0xa2, 1_000_000, false, RELAYER, 5_000, x"deadbeef", x"0102").test_hash()
            != base,
    );
    // value
    assert!(
        ext_data::new(RECIPIENT, 1_000_001, false, RELAYER, 5_000, x"deadbeef", x"0102").test_hash()
            != base,
    );
    // value_sign
    assert!(
        ext_data::new(RECIPIENT, 1_000_000, true, RELAYER, 5_000, x"deadbeef", x"0102").test_hash()
            != base,
    );
    // relayer
    assert!(
        ext_data::new(RECIPIENT, 1_000_000, false, @0xfee2, 5_000, x"deadbeef", x"0102").test_hash()
            != base,
    );
    // relayer_fee — the field a relayer could silently raise up to the bps cap.
    assert!(
        ext_data::new(RECIPIENT, 1_000_000, false, RELAYER, 5_001, x"deadbeef", x"0102").test_hash()
            != base,
    );
    // encrypted_output0 / 1 — swapping these strands the recipient's note.
    assert!(
        ext_data::new(RECIPIENT, 1_000_000, false, RELAYER, 5_000, x"deadbeee", x"0102").test_hash()
            != base,
    );
    assert!(
        ext_data::new(RECIPIENT, 1_000_000, false, RELAYER, 5_000, x"deadbeef", x"0103").test_hash()
            != base,
    );
}

/// The ciphertext boundary is not malleable: moving a byte from the tail of
/// `enc0` to the head of `enc1` must change the commitment. Without the
/// fixed-width length prefixes the two would share a preimage.
#[test]
fun ciphertext_boundary_is_not_malleable() {
    let a = ext_data::new(RECIPIENT, 0, false, @0x0, 0, x"010203", x"0405");
    let b = ext_data::new(RECIPIENT, 0, false, @0x0, 0, x"0102", x"030405");
    assert!(a.test_hash() != b.test_hash());
}

/// The hash is always a valid BN254 field element — `poseidon_bn254` aborts on
/// an input at or above the modulus, so a non-reduced hash would make
/// `proof::context` abort rather than merely fail to verify.
#[test]
fun hash_is_reduced_into_the_field() {
    let m = 21888242871839275222246405745257275088548364400416034343698204186575808495617u256;
    assert!(kat().test_hash() < m);
    assert!(ext_data::new(@0x0, 0, true, @0x0, 0, vector[], vector[]).test_hash() < m);
}

// === The recipient shape guard ===

/// A withdraw with a real destination is accepted...
#[test]
fun withdraw_with_recipient_is_accepted() {
    ext_data::new(RECIPIENT, 100, false, @0x0, 0, vector[], vector[]).test_assert_recipient();
}

/// ...a withdraw to `@0x0` is not (the coin would be burned)...
#[test, expected_failure(abort_code = ext_data::EInvalidRecipient)]
fun withdraw_to_zero_is_refused() {
    ext_data::new(@0x0, 100, false, @0x0, 0, vector[], vector[]).test_assert_recipient();
    abort
}

/// ...and neither is a recipient on a leg where nothing leaves the pool.
#[test, expected_failure(abort_code = ext_data::EInvalidRecipient)]
fun deposit_with_recipient_is_refused() {
    ext_data::new(RECIPIENT, 100, true, @0x0, 0, vector[], vector[]).test_assert_recipient();
    abort
}

#[test, expected_failure(abort_code = ext_data::EInvalidRecipient)]
fun private_leg_with_recipient_is_refused() {
    ext_data::new(RECIPIENT, 0, false, @0x0, 0, vector[], vector[]).test_assert_recipient();
    abort
}
