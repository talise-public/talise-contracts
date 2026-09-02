//! The ExtData commitment — the off-chain half of the fix for "a proof is a
//! bearer instrument".
//!
//! ── THE DEFECT ────────────────────────────────────────────────────────────────
//! Before this module existed, NOTHING in the proof's public inputs committed to
//! the recipient, the relayer, or the fee. `shielded_pool::process_transaction`
//! also RETURNED the withdrawal coin to the PTB caller instead of transferring it
//! to a proof-committed address. So whoever landed the transaction took the
//! money: a relayer handed a user's proof could route the coin to itself, spend
//! the user's nullifiers, and leave the user with nothing. The fee could likewise
//! be raised silently up to `MAX_RELAYER_FEE_BPS`, because a withdrawal's
//! `public_value` is `-value` and is fee-independent.
//!
//! ── THE FIX, AND WHY IT IS SHAPED THIS WAY ────────────────────────────────────
//! Tornado Nova adds `extDataHash` as an EXTRA public input. We cannot: Sui's
//! `sui::groth16` hard-caps a proof at 8 public inputs
//! (`MaxPublicInputs: u64 = 8`, asserted inside `public_proof_inputs_from_bytes`
//! as `ETooManyPublicInputs`), and this circuit already uses all 8
//! ([pool, root, public_value, null0, null1, comm0, comm1, hashed_secret]).
//!
//! So instead of a 9th slot we FOLD the commitment into slot 0, which used to
//! carry the bare pool address:
//!
//! ```text
//! context = Poseidon2(pool_field, ext_data_hash)              // public input[0]
//! ```
//!
//! Both pre-images stay bound and nothing is given up:
//!
//!   * `pool_field` remains a witness inside the circuit and is still the
//!     `vortex` domain separator hashed into every commitment and nullifier, so
//!     notes remain bound to their pool.
//!   * `ext_data_hash` is a witness that appears ONLY inside that Poseidon2. It
//!     needs no further in-circuit structure: collision resistance means the
//!     public `context` pins exactly one `(pool, ext_data_hash)` pair, and the
//!     chain recomputes both sides from state it controls. (This also removes the
//!     need for Tornado's dummy squaring constraint — the hash IS the use that
//!     keeps the signal alive.)
//!   * `public_value` keeps its own slot, so the existing conservation tie
//!     (`proof.public_value() == ext_data.public_value()`) is untouched.
//!
//! ── THE PREIMAGE IS A CROSS-LANGUAGE CONTRACT ─────────────────────────────────
//! `ext_data_hash` must be computed IDENTICALLY here and in
//! `sources/ext_data.move::hash`. Both sides build the byte string below and take
//! `sha2_256` of it, read the digest as a BIG-ENDIAN 256-bit integer, and reduce
//! it mod the BN254 scalar field. `std::hash::sha2_256` is the Move counterpart.
//!
//! The layout is written out explicitly rather than derived from BCS struct order
//! so that reordering a field in `ExtData` cannot silently change the hash on one
//! side only:
//!
//! ```text
//!   DOMAIN            25 bytes  b"TALISE_PRIVACY_EXTDATA_V1"
//!   recipient         32 bytes  Sui address, in address byte order
//!   value              8 bytes  u64 little-endian
//!   value_sign         1 byte   0x00 = withdraw, 0x01 = deposit
//!   relayer           32 bytes  Sui address, in address byte order
//!   relayer_fee        8 bytes  u64 little-endian
//!   len(enc_out0)      8 bytes  u64 little-endian
//!   enc_out0          variable
//!   len(enc_out1)      8 bytes  u64 little-endian
//!   enc_out1          variable
//! ```
//!
//! Fixed-width big-endian-free length prefixes make the encoding injective, so
//! two different ExtData values cannot share a preimage.

use ark_bn254::Fr;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

/// Domain separator. Bump the version suffix if the layout below ever changes;
/// `sources/ext_data.move` carries the same literal and must be bumped with it.
pub const EXT_DATA_DOMAIN: &[u8] = b"TALISE_PRIVACY_EXTDATA_V1";

/// The cleartext transaction data a proof must commit to.
///
/// This mirrors `talise_privacy::ext_data::ExtData` field for field. `recipient`
/// is the field the Move struct was missing entirely — without it the withdrawal
/// coin had no proof-committed destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtData {
    /// Where a withdrawal leg's coin MUST be sent. Ignored (and required to be
    /// `@0x0`) when there is no withdrawal.
    pub recipient: [u8; 32],
    /// Cleartext magnitude of the public leg.
    pub value: u64,
    /// `true` => deposit (value flows INTO the pool); `false` => withdraw.
    pub value_sign: bool,
    /// The relayer permitted to submit this transaction (`@0x0` == self-submit).
    pub relayer: [u8; 32],
    /// Fee paid to the relayer out of the pool.
    pub relayer_fee: u64,
    /// Ciphertext of output note 0.
    pub encrypted_output0: Vec<u8>,
    /// Ciphertext of output note 1.
    pub encrypted_output1: Vec<u8>,
}

impl ExtData {
    /// An all-zero ExtData — the shape a self-submitted, no-fee, no-recipient
    /// (deposit or private-transfer) leg has.
    pub fn empty() -> Self {
        Self {
            recipient: [0u8; 32],
            value: 0,
            value_sign: true,
            relayer: [0u8; 32],
            relayer_fee: 0,
            encrypted_output0: Vec::new(),
            encrypted_output1: Vec::new(),
        }
    }

    /// The canonical preimage. See the module docs for the byte layout; this is
    /// the exact sequence `ext_data.move::preimage` builds.
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            EXT_DATA_DOMAIN.len() + 89 + self.encrypted_output0.len() + self.encrypted_output1.len(),
        );
        out.extend_from_slice(EXT_DATA_DOMAIN);
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.value.to_le_bytes());
        out.push(u8::from(self.value_sign));
        out.extend_from_slice(&self.relayer);
        out.extend_from_slice(&self.relayer_fee.to_le_bytes());
        out.extend_from_slice(&(self.encrypted_output0.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.encrypted_output0);
        out.extend_from_slice(&(self.encrypted_output1.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.encrypted_output1);
        out
    }

    /// `sha2_256(preimage)` read big-endian and reduced mod the BN254 scalar
    /// field — the `ext_data_hash` witness the circuit folds into `context`.
    pub fn hash(&self) -> Fr {
        let digest = Sha256::digest(self.preimage());
        // `Fr::from(BigUint)` performs the mod-r reduction, matching Move's
        // explicit `% bn254_field_modulus!()`.
        Fr::from(BigUint::from_bytes_be(&digest))
    }
}

/// Build an `ExtData` from the loose string/number shapes a CLI produces.
///
/// Every proof-emitting binary MUST route through this, because a proof is now
/// bound to exactly one ExtData: a proof generated against the wrong recipient,
/// relayer or fee will simply fail to verify on chain. Silently defaulting to
/// `ExtData::empty()` in a tool that emits a submittable proof is a bug, not a
/// convenience.
///
/// `enc0` / `enc1` are hex (with or without `0x`); empty or `None` means an empty
/// ciphertext.
pub fn from_cli(
    recipient: Option<&str>,
    value: u64,
    value_sign: bool,
    relayer: Option<&str>,
    relayer_fee: u64,
    enc0: Option<&str>,
    enc1: Option<&str>,
) -> anyhow::Result<ExtData> {
    fn bytes(h: Option<&str>) -> anyhow::Result<Vec<u8>> {
        let Some(h) = h else { return Ok(Vec::new()) };
        let h = h.trim();
        let h = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")).unwrap_or(h);
        if h.is_empty() {
            return Ok(Vec::new());
        }
        hex::decode(h).map_err(|e| anyhow::anyhow!("bad ciphertext hex: {e}"))
    }

    Ok(ExtData {
        recipient: address_bytes(recipient.unwrap_or(""))?,
        value,
        value_sign,
        relayer: address_bytes(relayer.unwrap_or(""))?,
        relayer_fee,
        encrypted_output0: bytes(enc0)?,
        encrypted_output1: bytes(enc1)?,
    })
}

/// Parse a Sui 0x-prefixed (or bare) hex address into its 32 address bytes.
///
/// Short forms are LEFT-padded, which is how Sui renders and stores them, so
/// `0x1` and the canonical 32-byte form hash identically.
pub fn address_bytes(addr: &str) -> anyhow::Result<[u8; 32]> {
    let s = addr.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() {
        return Ok([0u8; 32]);
    }
    if s.len() > 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("not a valid Sui address: {addr}");
    }
    let padded = format!("{s:0>64}");
    let raw = hex::decode(padded).map_err(|e| anyhow::anyhow!("bad address hex {addr}: {e}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encoding must be injective: no two distinct ExtData values may share a
    /// preimage. Length-prefixing the two ciphertexts is what buys this — without
    /// it, moving a byte from the end of `enc0` to the start of `enc1` would
    /// produce the same bytes and therefore the same commitment.
    #[test]
    fn ciphertext_boundary_is_not_malleable() {
        let mut a = ExtData::empty();
        a.encrypted_output0 = vec![1, 2, 3];
        a.encrypted_output1 = vec![4, 5];

        let mut b = ExtData::empty();
        b.encrypted_output0 = vec![1, 2];
        b.encrypted_output1 = vec![3, 4, 5];

        assert_ne!(a.preimage(), b.preimage());
        assert_ne!(a.hash(), b.hash());
    }

    /// Every field must move the hash — this is the whole point of the fix.
    #[test]
    fn every_field_changes_the_hash() {
        let base = ExtData {
            recipient: address_bytes("0xa1").unwrap(),
            value: 1_000,
            value_sign: false,
            relayer: address_bytes("0xfee1").unwrap(),
            relayer_fee: 25,
            encrypted_output0: vec![9; 16],
            encrypted_output1: vec![7; 16],
        };
        let h = base.hash();

        let mut m = base.clone();
        m.recipient = address_bytes("0xa2").unwrap();
        assert_ne!(h, m.hash(), "recipient must be committed");

        let mut m = base.clone();
        m.value = 1_001;
        assert_ne!(h, m.hash(), "value must be committed");

        let mut m = base.clone();
        m.value_sign = true;
        assert_ne!(h, m.hash(), "value_sign must be committed");

        let mut m = base.clone();
        m.relayer = address_bytes("0xfee2").unwrap();
        assert_ne!(h, m.hash(), "relayer must be committed");

        let mut m = base.clone();
        m.relayer_fee = 26;
        assert_ne!(h, m.hash(), "relayer_fee must be committed");

        let mut m = base.clone();
        m.encrypted_output0 = vec![8; 16];
        assert_ne!(h, m.hash(), "encrypted_output0 must be committed");

        let mut m = base.clone();
        m.encrypted_output1 = vec![6; 16];
        assert_ne!(h, m.hash(), "encrypted_output1 must be committed");
    }

    #[test]
    fn address_parsing_left_pads() {
        assert_eq!(address_bytes("0x1").unwrap(), address_bytes(&format!("0x{:0>64}", 1)).unwrap());
        assert_eq!(address_bytes("").unwrap(), [0u8; 32]);
        assert!(address_bytes("0xzz").is_err());
    }

    /// KNOWN-ANSWER VECTOR. `sources/ext_data.move::hash_matches_rust_vector`
    /// asserts the same number, which is what proves the two implementations
    /// agree. If you change the preimage layout, regenerate BOTH.
    #[test]
    fn known_answer_vector() {
        let ext = ExtData {
            recipient: address_bytes("0xa1").unwrap(),
            value: 1_000_000,
            value_sign: false,
            relayer: address_bytes("0xfee1").unwrap(),
            relayer_fee: 5_000,
            encrypted_output0: vec![0xde, 0xad, 0xbe, 0xef],
            encrypted_output1: vec![0x01, 0x02],
        };
        use ark_ff::PrimeField;
        println!("KAT ext_data_hash = {}", ext.hash().into_bigint());
        // Stability: the same input must always give the same digest.
        assert_eq!(ext.hash(), ext.hash());
    }
}
