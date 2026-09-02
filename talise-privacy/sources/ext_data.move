/// Talise privacy — external (cleartext) transaction data (Workstream A,
/// mirrors `vortex_ext_data`). This is the PUBLIC side of a `transact`: the
/// destination, the signed value delta, the relayer + its fee, and the two
/// encrypted note outputs.
///
/// ── WHAT THIS MODULE IS FOR NOW (read before changing anything here) ─────────
/// It used to be bound to the proof by ONE number: the `public_value` tie-check
/// in `shielded_pool::process_transaction`. That tie covers the value delta and
/// nothing else. It did NOT cover the destination (there was no destination —
/// the withdrawal coin was returned to whoever assembled the PTB), nor the
/// relayer, nor the fee, nor the ciphertexts. A proof was therefore a BEARER
/// INSTRUMENT: a relayer handed a user's proof could route the coin to itself,
/// burn the user's nullifiers, and leave the user with nothing; a withdrawal's
/// `public_value` is `-value` and fee-independent, so the fee could also be
/// raised silently up to `MAX_RELAYER_FEE_BPS`.
///
/// `hash()` closes that. Every field below is folded into one field element that
/// `proof::make_public_inputs` mixes into public input 0, so a proof verifies
/// against EXACTLY the ExtData it was made for and no other.
module talise_privacy::ext_data;

use std::hash;
use sui::bcs;
use talise_privacy::constants;

/// Local mirror of `errors::EInvalidRelayer` (806). See `errors.move` for the
/// canonical registry; declared locally so `assert!` names a same-module
/// constant (W04005).
const EInvalidRelayer: u64 = 806;
/// Local mirror of `errors::EInvalidRecipient` (813).
const EInvalidRecipient: u64 = 813;

// === Constants ===

/// Domain separator for the `hash()` preimage. Byte-identical to
/// `circuit/src/ext_data.rs::EXT_DATA_DOMAIN`. If the preimage layout ever
/// changes, bump the version suffix HERE AND THERE together — a silent
/// divergence makes every proof unverifiable, which fails closed but bricks the
/// pool.
const DOMAIN_SEPARATOR: vector<u8> = b"TALISE_PRIVACY_EXTDATA_V1";

// === Structs ===

public struct ExtData has copy, drop, store {
    /// Where a WITHDRAW leg's coin must be sent. This is the field the struct was
    /// missing: without it there was no proof-committed destination and the coin
    /// went to whoever landed the transaction.
    ///
    /// Must be `@0x0` when `value == 0` or `value_sign == true` (nothing leaves
    /// the pool), and must be non-zero on a withdraw leg. Enforced by
    /// `assert_recipient`.
    recipient: address,
    /// Cleartext magnitude of the public leg (deposit-in or withdraw-out).
    value: u64,
    /// true => deposit (value flows INTO the pool); false => withdraw.
    value_sign: bool,
    /// The relayer that may submit this tx (@0x0 == self-submitted, no gate).
    relayer: address,
    /// Fee paid to the relayer out of the pool, in CoinType units.
    relayer_fee: u64,
    /// Ciphertext of output note 0 (for the recipient to trial-decrypt).
    encrypted_output0: vector<u8>,
    /// Ciphertext of output note 1 (change / second output).
    encrypted_output1: vector<u8>,
}

// === Public Mutative Functions ===

public fun new(
    recipient: address,
    value: u64,
    value_sign: bool,
    relayer: address,
    relayer_fee: u64,
    encrypted_output0: vector<u8>,
    encrypted_output1: vector<u8>,
): ExtData {
    ExtData {
        recipient,
        value,
        value_sign,
        relayer,
        relayer_fee,
        encrypted_output0,
        encrypted_output1,
    }
}

// === Assert Functions ===

/// If a relayer is named, the submitter MUST be that relayer. Anti-griefing:
/// stops a third party from front-running another user's relayed tx.
public(package) fun assert_relayer(self: &ExtData, ctx: &TxContext) {
    if (self.relayer != @0x0)
        assert!(self.relayer == ctx.sender(), EInvalidRelayer);
}

/// A withdraw leg MUST name a destination; every other leg must not.
///
/// The positive half is the money check: `process_transaction` transfers the
/// withdrawal to `recipient`, and `@0x0` would burn it. The negative half keeps
/// the field from being a free malleability slot on legs where it means nothing
/// — one ExtData shape per transaction shape, so `hash()` is not silently
/// ambiguous.
public(package) fun assert_recipient(self: &ExtData) {
    if (!self.value_sign && self.value > 0)
        assert!(self.recipient != @0x0, EInvalidRecipient)
    else assert!(self.recipient == @0x0, EInvalidRecipient);
}

// === Package View Functions ===

public(package) fun recipient(self: &ExtData): address { self.recipient }

public(package) fun value(self: &ExtData): u64 { self.value }

public(package) fun value_sign(self: &ExtData): bool { self.value_sign }

public(package) fun relayer(self: &ExtData): address { self.relayer }

public(package) fun relayer_fee(self: &ExtData): u64 { self.relayer_fee }

public(package) fun encrypted_output0(self: &ExtData): vector<u8> { self.encrypted_output0 }

public(package) fun encrypted_output1(self: &ExtData): vector<u8> { self.encrypted_output1 }

/// The signed public delta as a field element. Deposit: the pool nets
/// `value - relayer_fee`. Withdraw: the pool loses `value`, expressed as the
/// field-negative `modulus - value` so the SNARK's conservation equation
/// `Σin + public = Σout` holds over the field. MUST equal `proof.public_value()`.
public(package) fun public_value(self: &ExtData): u256 {
    if (self.value_sign)
        ((self.value - self.relayer_fee) as u256)
    else
        constants::bn254_field_modulus!() - (self.value as u256)
}

/// THE EXT-DATA COMMITMENT — one field element covering every cleartext field.
///
/// `sha2_256(preimage)` read as a BIG-ENDIAN 256-bit integer, reduced mod the
/// BN254 scalar field. `proof::make_public_inputs` folds it into public input 0
/// as `Poseidon2(pool_field, ext_data_hash)`.
///
/// CROSS-LANGUAGE CONTRACT: `circuit/src/ext_data.rs::ExtData::hash` computes
/// exactly this, and `ext_data_tests::hash_matches_rust_vector` pins a shared
/// known-answer vector so the two cannot drift apart unnoticed.
///
/// WHY SHA2 AND NOT POSEIDON: the ciphertexts are variable-length byte strings,
/// and this hash is never opened inside the circuit (the circuit only needs the
/// value, folded into `context`), so a byte hash is both cheaper on chain and
/// simpler to keep identical across two languages than a Poseidon sponge over a
/// bespoke byte-to-field packing.
public(package) fun hash(self: &ExtData): u256 {
    let digest = hash::sha2_256(self.preimage());
    be_bytes_to_u256(digest) % constants::bn254_field_modulus!()
}

// === Private Functions ===

/// The canonical preimage. MUST match `circuit/src/ext_data.rs::preimage`:
///
/// ```text
///   DOMAIN            25 bytes  b"TALISE_PRIVACY_EXTDATA_V1"
///   recipient         32 bytes  address bytes
///   value              8 bytes  u64 little-endian
///   value_sign         1 byte   0x00 = withdraw, 0x01 = deposit
///   relayer           32 bytes  address bytes
///   relayer_fee        8 bytes  u64 little-endian
///   len(enc_out0)      8 bytes  u64 little-endian
///   enc_out0          variable
///   len(enc_out1)      8 bytes  u64 little-endian
///   enc_out1          variable
/// ```
///
/// The two ciphertexts carry FIXED-WIDTH 8-byte length prefixes rather than
/// BCS's ULEB128, so the encoding is injective and trivially mirrored in Rust:
/// without a length prefix, moving one byte from the tail of `enc0` to the head
/// of `enc1` would produce the same preimage and therefore the same commitment.
///
/// The layout is written out field by field on purpose. `bcs::to_bytes(&self)`
/// would be shorter but would silently re-key every historical commitment if
/// someone reordered a field in the struct above.
fun preimage(self: &ExtData): vector<u8> {
    let mut out = DOMAIN_SEPARATOR;
    out.append(bcs::to_bytes(&self.recipient));
    out.append(bcs::to_bytes(&self.value));
    out.append(bcs::to_bytes(&self.value_sign));
    out.append(bcs::to_bytes(&self.relayer));
    out.append(bcs::to_bytes(&self.relayer_fee));
    out.append(bcs::to_bytes(&(self.encrypted_output0.length() as u64)));
    out.append(self.encrypted_output0);
    out.append(bcs::to_bytes(&(self.encrypted_output1.length() as u64)));
    out.append(self.encrypted_output1);
    out
}

/// Read exactly 32 bytes as a big-endian u256. `sha2_256` always returns 32
/// bytes, so this cannot truncate, and 32 * 8 == 256 bits means the shift never
/// discards a byte that was already accumulated.
fun be_bytes_to_u256(bytes: vector<u8>): u256 {
    let mut acc = 0u256;
    bytes.do!(|b| acc = (acc << 8) | (b as u256));
    acc
}

// === Test-only ===

#[test_only]
public fun test_preimage(self: &ExtData): vector<u8> { self.preimage() }

#[test_only]
public fun test_hash(self: &ExtData): u256 { self.hash() }

#[test_only]
public fun test_assert_recipient(self: &ExtData) { self.assert_recipient() }
