/// Talise privacy — typed Groth16 proof + the ordered public-input assembly
/// (Workstream A, mirrors `vortex_proof`). The CRITICAL piece is the fixed
/// 8-input order:
///
///   [context, root, public_value, null0, null1, comm0, comm1, hashed_secret]
///
/// This order is the contract between the circuit and `sui::groth16`. Each
/// input is a 32-byte little-endian field element (BCS of a `u256` reduced mod
/// the BN254 modulus); the verifier concatenates them in this exact sequence.
/// Any reorder silently breaks soundness, so it lives in one place.
///
/// ── WHY SLOT 0 IS `context` AND NOT `pool` ──────────────────────────────────
/// A proof must commit to the cleartext transaction data — recipient, value,
/// relayer, fee, ciphertexts — or it is a bearer instrument that whoever lands
/// the transaction can redirect (see `ext_data.move`'s header). Tornado Nova
/// solves this with an EXTRA `extDataHash` public input. We cannot: `sui::groth16`
/// hard-caps a proof at EIGHT public inputs —
///
///   `const MaxPublicInputs: u64 = 8;`
///   `assert!(bytes.length() / 32 <= MaxPublicInputs, ETooManyPublicInputs);`
///
/// asserted inside `groth16::public_proof_inputs_from_bytes` — and all eight
/// slots were already spoken for. A ninth input is not a design choice that was
/// available.
///
/// So slot 0 carries BOTH bindings, combined with the same Poseidon the rest of
/// this package uses:
///
///   context = poseidon_bn254([pool_field, ext_data_hash])
///
/// The circuit takes `pool_field` (the `vortex` domain separator) and
/// `ext_data_hash` as WITNESSES and enforces this same equation, so:
///   * the pool binding is unchanged — `vortex` is still hashed into every
///     commitment and nullifier, so notes stay bound to their pool; and
///   * the ExtData is now bound — change the recipient, the relayer, the fee or
///     either ciphertext and `ext_data_hash` moves, so `context` moves, so the
///     proof no longer verifies.
///
/// `public_value` keeps its own slot, so the existing conservation tie in
/// `shielded_pool` (step 4) is untouched and still the thing that stops value
/// being created. `assert_pool` in `shielded_pool` is ALSO retained: it is a
/// cheap, early, named-error version of a check that `context` would otherwise
/// only surface as a generic verify failure.
module talise_privacy::proof;

use sui::{bcs, groth16::{Self, PublicProofInputs, ProofPoints}, poseidon};
use talise_privacy::{constants, ext_data::ExtData};

/// Local mirror of `errors::EValueExceedsFieldModulus` (809). See `errors.move`
/// for the canonical registry; declared locally so `assert!` names a same-module
/// constant (W04005).
const EValueExceedsFieldModulus: u64 = 809;

// === Structs ===

public struct Proof<phantom CoinType> has copy, drop, store {
    root: u256,
    points: ProofPoints,
    input_nullifiers: vector<u256>,
    output_commitments: vector<u256>,
    public_value: u256,
    /// The pool address this proof is bound to (anti cross-pool replay).
    pool: address,
}

// === Public View Functions ===

public fun new<CoinType>(
    pool: address,
    proof_points: vector<u8>,
    root: u256,
    public_value: u256,
    input_nullifier0: u256,
    input_nullifier1: u256,
    output_commitment0: u256,
    output_commitment1: u256,
): Proof<CoinType> {
    input_nullifier0.assert_is_valid_field_element!();
    input_nullifier1.assert_is_valid_field_element!();
    output_commitment0.assert_is_valid_field_element!();
    output_commitment1.assert_is_valid_field_element!();

    Proof {
        root,
        points: groth16::proof_points_from_bytes(proof_points),
        input_nullifiers: vector[input_nullifier0, input_nullifier1],
        output_commitments: vector[output_commitment0, output_commitment1],
        public_value,
        pool,
    }
}

// === Package View Functions ===

public(package) fun root<CoinType>(self: Proof<CoinType>): u256 { self.root }

public(package) fun points<CoinType>(self: Proof<CoinType>): ProofPoints { self.points }

public(package) fun input_nullifiers<CoinType>(self: Proof<CoinType>): vector<u256> {
    self.input_nullifiers
}

public(package) fun output_commitments<CoinType>(self: Proof<CoinType>): vector<u256> {
    self.output_commitments
}

public(package) fun public_value<CoinType>(self: Proof<CoinType>): u256 { self.public_value }

public(package) fun pool<CoinType>(self: Proof<CoinType>): address { self.pool }

/// Assemble the 8 ordered public inputs.
///
/// `hashed_secret` is ZERO on the unsponsored `transact` path (no account secret
/// is bound in) and the `NoteAccount`'s real secret hash on the sponsored
/// `transact_with_account` path. `note_account::new` refuses a zero secret, so
/// zero is unambiguously "no account".
///
/// (These used to be two functions, `public_inputs` and `account_public_inputs`,
/// differing only in `bcs::to_bytes(&0u256)` vs `hashed_secret.to_field()` — which
/// are the same bytes when the secret is zero. One function, one order.)
///
/// `ext_data` is NOT optional and NOT caller-chosen data: `shielded_pool` passes
/// the very same `ExtData` value it is about to act on, so the proof is verified
/// against the transaction actually being executed.
public(package) fun public_inputs<CoinType>(
    self: Proof<CoinType>,
    ext_data: &ExtData,
    hashed_secret: u256,
): PublicProofInputs {
    self.make_public_inputs(ext_data, hashed_secret.to_field())
}

/// `poseidon_bn254([pool_field, ext_data_hash])` — public input 0.
///
/// Exposed as a package view so tests and the off-chain prover harness can assert
/// the on-chain value against the circuit's witness without duplicating the
/// construction.
public(package) fun context(pool: address, ext_data: &ExtData): u256 {
    let pool_field = pool.to_u256() % constants::bn254_field_modulus!();
    // `poseidon_bn254` requires every input to be below the field modulus; both
    // arguments are reduced (`ext_data::hash` reduces before returning).
    poseidon::poseidon_bn254(&vector[pool_field, ext_data.hash()])
}

// === Private Functions ===

fun make_public_inputs<CoinType>(
    self: Proof<CoinType>,
    ext_data: &ExtData,
    hashed_secret_bytes: vector<u8>,
): PublicProofInputs {
    let bytes = vector[
        context(self.pool, ext_data).to_field(),
        self.root.to_field(),
        self.public_value.to_field(),
        self.input_nullifiers[0].to_field(),
        self.input_nullifiers[1].to_field(),
        self.output_commitments[0].to_field(),
        self.output_commitments[1].to_field(),
        hashed_secret_bytes,
    ];

    groth16::public_proof_inputs_from_bytes(bytes.flatten())
}

/// Reduce mod the field and BCS-encode (32-byte LE) — the wire format
/// `sui::groth16` expects for each public input.
fun to_field(value: u256): vector<u8> {
    bcs::to_bytes(&(value % constants::bn254_field_modulus!()))
}

// === Macros ===

macro fun assert_is_valid_field_element($value: u256) {
    assert!(
        $value < constants::bn254_field_modulus!(),
        EValueExceedsFieldModulus,
    );
}

// === Aliases ===

use fun to_field as u256.to_field;
use fun assert_is_valid_field_element as u256.assert_is_valid_field_element;
