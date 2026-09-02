/// Talise privacy — the CANONICAL abort-code registry (Workstream A).
///
/// 8xx range so codes never collide with `talise_yield::yield_router`'s 4xx
/// codes if both packages ever surface errors through a shared SDK. This module
/// is the single source of truth for the numbering; the modules that actually
/// `assert!` declare a LOCAL `const` with the matching number (the
/// `yield_router` idiom) so the W04005 "abort without named constant" lint is
/// satisfied — a bare `const` is module-private, and the lint only recognizes a
/// directly-referenced same-module constant. Keep the two in sync; this module
/// is what you read to see the whole map.
///
/// The accessor funcs below let off-chain code / future modules read a code by
/// name without hardcoding the literal.
module talise_privacy::errors;

/// Proof targets a Merkle root the pool has never held (stale / forged root).
const EProofRootNotKnown: u64 = 800;
/// `groth16::verify_groth16_proof` returned false.
const EInvalidProof: u64 = 801;
/// The proof's bound pool address != this pool's address (cross-pool replay).
const EInvalidPool: u64 = 802;
/// A revealed input nullifier was already spent (double-spend).
const ENullifierAlreadySpent: u64 = 803;
/// `proof.public_value() != ext_data.public_value()` (deposit/withdraw mismatch).
const EInvalidPublicValue: u64 = 804;
/// Deposit leg: supplied coin value != `ext_data.value`.
const EInvalidDepositValue: u64 = 805;
/// `ext_data.relayer` is set but does not match `ctx.sender()`.
const EInvalidRelayer: u64 = 806;
/// A pool already exists for this CoinType in the registry.
const EPoolAlreadyExists: u64 = 807;
/// Merkle tree at capacity (2^HEIGHT leaves).
const EMerkleTreeOverflow: u64 = 808;
/// A field element (nullifier / commitment / secret) is >= the BN254 modulus
/// (or a hashed_secret is zero).
const EValueExceedsFieldModulus: u64 = 809;
/// Compliance gate refused the cleartext public leg (cap / pause / denylist).
/// Fail-closed, applied AFTER the proof so soundness is untouched.
const EComplianceRefused: u64 = 810;
/// The relayer fee is not payable: it is non-zero on a private (value == 0) leg,
/// exceeds the leg's cleartext value, exceeds `MAX_RELAYER_FEE_BPS` of it,
/// exceeds the operator's absolute cap, or is claimed by an address that is not
/// the pool's configured official relayer. Phase-0 F-1 fix; fail-closed.
const EInvalidRelayerFee: u64 = 811;
/// The pool-balance delta did not equal the signed public value the proof
/// committed to. This must be unreachable — it is the last-line invariant on the
/// money path, and it firing means a code path paid out value the SNARK never
/// authorised (which is exactly what F-1 did).
const EValueNotConserved: u64 = 812;
/// The ExtData's `recipient` is inconsistent with its leg: `@0x0` on a withdraw
/// (the coin would be burned), or non-zero on a deposit / private transfer
/// (nothing leaves the pool, so the field would be a free malleability slot).
const EInvalidRecipient: u64 = 813;
/// The two revealed input nullifiers are EQUAL. Previously the second
/// `Table::add` aborted with a raw framework code instead of a named one; this
/// makes the double-spend-within-one-transaction case diagnosable.
const EDuplicateNullifier: u64 = 814;
/// The object's `version` does not match the running package's
/// `constants::package_version!()`. Asserted FIRST in every mutating entry
/// point, so a superseded package generation cannot touch shared state.
const EWrongVersion: u64 = 815;
/// `new()` was called without the package `Publisher`, or a cap/registry was
/// presented that this package did not mint.
const ENotAuthorized: u64 = 816;
/// A pool was constructed without explicit deposit/withdraw caps, or `set_caps`
/// was handed a zero cap. Zero is not "unlimited" any more — the disabled state
/// is `option::none()` and must be chosen deliberately.
const EInvalidCap: u64 = 817;
/// `set_paused` was asked for a pause whose expiry is in the past, or beyond
/// `MAX_PAUSE_MS` from now. A pause with no bounded end strands every note.
const EInvalidPauseWindow: u64 = 818;

// === Package View Functions ===

public(package) fun proof_root_not_known(): u64 { EProofRootNotKnown }
public(package) fun invalid_proof(): u64 { EInvalidProof }
public(package) fun invalid_pool(): u64 { EInvalidPool }
public(package) fun nullifier_already_spent(): u64 { ENullifierAlreadySpent }
public(package) fun invalid_public_value(): u64 { EInvalidPublicValue }
public(package) fun invalid_deposit_value(): u64 { EInvalidDepositValue }
public(package) fun invalid_relayer(): u64 { EInvalidRelayer }
public(package) fun pool_already_exists(): u64 { EPoolAlreadyExists }
public(package) fun merkle_tree_overflow(): u64 { EMerkleTreeOverflow }
public(package) fun value_exceeds_field_modulus(): u64 { EValueExceedsFieldModulus }
public(package) fun compliance_refused(): u64 { EComplianceRefused }
public(package) fun invalid_relayer_fee(): u64 { EInvalidRelayerFee }
public(package) fun value_not_conserved(): u64 { EValueNotConserved }
public(package) fun invalid_recipient(): u64 { EInvalidRecipient }
public(package) fun duplicate_nullifier(): u64 { EDuplicateNullifier }
public(package) fun wrong_version(): u64 { EWrongVersion }
public(package) fun not_authorized(): u64 { ENotAuthorized }
public(package) fun invalid_cap(): u64 { EInvalidCap }
public(package) fun invalid_pause_window(): u64 { EInvalidPauseWindow }
