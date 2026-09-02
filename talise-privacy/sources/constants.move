/// Talise privacy — compile-time constants (Workstream A, mirrors Vortex's
/// `vortex_constants`). Macros so callers inline the values with zero runtime
/// cost, same idiom as the reference.
///
/// SECURITY POSTURE OF THE VERIFYING KEY (read before any mainnet decision):
/// this VK is the output of a SINGLE-PARTY arkworks setup (`circuit/keygen.rs`,
/// `OsRng`, trapdoor sampled and discarded in-process — NOT a zero-seed key, and
/// NOT recoverable by an external party). It is therefore NOT forgeable by an
/// outsider, but its soundness still rests on trusting that the one operator who
/// ran keygen did not capture the setup trapdoor (α, β, τ, δ). Trustless
/// unforgeability requires a MULTI-PARTY ceremony (Powers-of-Tau phase-1 for
/// α/β/τ + circuit-specific phase-2 for δ), where security holds if ANY single
/// participant was honest. That ceremony is a people+time process, not a solo
/// script; until it runs, this VK is fit for TESTNET and an operator-trusted
/// capped pilot only — see PRIVACY-BUILD-PLAN.md "Remaining gates".
module talise_privacy::constants;

// === Package View Functions ===

/// The OPERATIONAL package generation.
///
/// Every mutating entry point in `shielded_pool` asserts the object's stored
/// `version` equals this before anything else, and `migrate` is what advances a
/// stored object to it. Old published package versions stay callable forever on
/// Sui, so without this seam a future fix cannot retire the code it replaces —
/// which is precisely the position this package was in when the unconstrained
/// `path_index` and the missing ext-data commitment were found. Both required a
/// new verifying key, hence a fresh publish, so the seam is being installed at
/// the one moment it is free to install.
///
/// BUMP THIS whenever a published mutator's behaviour changes in a way that must
/// not be reachable through the old bytecode, and ship the matching `migrate`.
public(package) macro fun package_version(): u64 {
    1
}

/// Single-party OsRng dev VK (matches `circuit/keys/vk_sui.hex` and
/// prove_deposit's persisted key, verified byte-for-byte). See the module
/// header for the exact trust assumption: not outsider-forgeable, but not yet
/// the multi-party-ceremony output trustless mainnet at scale requires.
///
/// ── REGENERATED (Phase-1 soundness fixes) ─────────────────────────────────
/// This key does NOT verify proofs from the pre-fix circuit, and the pre-fix
/// key does not verify proofs from the current one. That is not incidental: the
/// two fixes CHANGE THE CONSTRAINT SYSTEM, so the verifying key had to be
/// regenerated and this package CANNOT ship as a Move upgrade —
///   * the Merkle gadget became index-driven and the path index is now
///     bit-decomposed and bounded (adds constraints); and
///   * public input 0 became `poseidon_bn254([pool_field, ext_data_hash])`,
///     enforced in-circuit (adds a Poseidon).
/// It requires a FRESH PUBLISH against a newly generated key. Deploying this
/// bytecode against the old key, or the old bytecode against this key, makes
/// every proof fail to verify — which fails closed, but bricks the pool.
///
/// The public-input ARITY is unchanged at 8, which is not a coincidence either:
/// `sui::groth16` refuses more than 8 (`MaxPublicInputs`), so the ext-data
/// commitment had to be folded into an existing slot. See `proof.move`.
public(package) macro fun verifying_key(): vector<u8> {
    // Single-party OsRng dev VK == circuit/keys/vk_sui.hex (byte-matched).
    // Multi-party ceremony output replaces this wholesale before scale.
    x"97aab36c19591c491ab79f25dbd92c93779279d3c80a2074a37c4ccecb8d2514865e420f7ee8505aaede673c1d1ae432a0c66177e45b48c8fbb35ad90e90422a423194ae9359de1dbb4107a90bb7c1485f0e3aadf45f721880ef1b07034510ac82085d05485c150576d8645fcf9b653a51e2174cd785130d826c367067a27c2397746a28200c9ffdfc21415490ea028ff833b6b7cd4f5096dff7094bcff65b030430520c7b267b1f0a1dfd922ed68cb0febe3d0c48038bdf7d7c0c4a1c83080e9e2296125ba342d47ca41444c62e1660cc223b76a10178ed290af07aadcc909c0900000000000000c8189d69d1193e54dad595ee8b185fb9385221eb44d250d4e80e6560570b0299c6406a4f1d55ecb354de527fc0e94aff81a3a0f9b363c125a37f78e67272a2a35e306afca7aec3b1bae82cc578743b4120b3171b64b50b6d118f15edd6105827997f92324b98c20b21f7841a01b5c0b5bf336954c081725cd4f24f1c5d31052ec8e79b5d7885ec6589f910f229bbc54911cb1782eb6f60279a565a0b1e11cc2bb22e1f7b5aa6f6c49995ddc32ecce1fa31585034fdec52ffbcb82212eabc0590a9b81bc3aefdd5ea9b6e206c14c8b635c4e667ad6274bb01bbb1ae6c16dc7b85521f96838fddf02161a205e79e1db475cb6ee91fbbae9e4ea44d1e0412bcdb0666362d6ab8599e48a49018249a2f9f9abd4a29d20afa6950b187b8ff0fcaca92"
}

/// BN254 scalar field modulus. Native `poseidon_bn254` and `groth16::bn254()`
/// both operate over this field; public inputs are reduced mod this value.
public(package) macro fun bn254_field_modulus(): u256 {
    21888242871839275222246405745257275088548364400416034343698204186575808495617
}

/// Merkle tree height. 2^26 ≈ 67M leaves of capacity.
public(package) macro fun height(): u64 {
    26
}

/// Root ring-buffer history depth — how many recent roots a proof may target.
public(package) macro fun root_history_size(): u64 {
    100
}

/// Precomputed "empty subtree" hashes: index 0 is the all-ZERO leaf, index i is
/// `poseidon_bn254([h[i-1], h[i-1]])`, up through index HEIGHT (==26). That is
/// HEIGHT+1 == 27 entries; `new()` seeds `subtrees[0..HEIGHT]` and the genesis
/// root from `[HEIGHT]`.
///
/// These are the canonical BN254 empty-tree hashes (the same series Vortex and
/// Tornado-Nova publish). They are DERIVED, not arbitrary — the Phase-0 gate
/// (Rust-root == Move-root) re-derives index `[HEIGHT]` against this list and a
/// fresh `merkle::new().root()` to prove the on-chain Poseidon matches the
/// circuit's gadget. If that cross-check ever fails these must be regenerated
/// from `sui::poseidon::poseidon_bn254` directly.
public(package) macro fun empty_subtree_hashes(): vector<u256> {
    vector[
        18688842432741139442778047327644092677418528270738216181718229581494125774932,
        929670100605127589096201729966801143828059989180770638007278601230757123028,
        20059153686521406362481271315473498068253845102360114882796737328118528819600,
        667276972495892769517195136104358636854444397700904910347259067486374491460,
        12333205860481369973758777121486440301866097422034925170601892818077919669856,
        13265906118204670164732063746425660672195834675096811019428798251172285860978,
        3254533810100792365765975246297999341668420141674816325048742255119776645299,
        18309808253444361227126414342398728022042151803316641228967342967902364963927,
        12126650299593052178871547753567584772895820192048806970138326036720774331291,
        9949817351285988369728267498508465715570337443235086859122087250007803517342,
        11208526958197959509185914785003803401681281543885952782991980697855275912368,
        59685738145310886711325295148553591612803302297715439999772116453982910402,
        20837058910394942465479261789141487609029093821244922450759151002393360448717,
        8209451842087447702442792222326370366485985268583914555249981462794434142285,
        19651337661238139284113069695072175498780734789512991455990330919229086149402,
        11527931080332651861006914960138009072130600556413592683110711451245237795573,
        20764556403192106825184782309105498322242675071639346714780565918367449744227,
        10818178251908058160377157228631396071771716850372988172358158281935915764080,
        21598305620835755437985090087223184201582363356396834169567261294737143234327,
        16481295130402928965223624965091828506529631770925981912487987233811901391354,
        17911512007742433173433956238979622028159186641781974955249650899638270671335,
        5186032540459307640178997905000265487821097518169449170073506338735292796958,
        19685513117592528774434273738957742787082069361009067298107167967352389473358,
        10912258653908058948673432107359060806004349811796220228800269957283778663923,
        19880031465088514794850462701773174075421406509504511537647395867323147191667,
        18344394662872801094289264994998928886741543433797415760903591256277307773470,
        4023688209857926016730691838838984168964497755397275208674494663143007853450,
    ]
}
