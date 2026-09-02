/// Talise privacy — on-chain events (Workstream A, mirrors `vortex_events`).
/// The indexer (Workstream C) polls `NewCommitment` to rebuild the Merkle tree
/// and `NullifierSpent` to mark notes spent. `NewPool` registers a pool's
/// address per CoinType.
module talise_privacy::events;

use sui::event::emit;

// === Events ===

/// Emitted when a `ShieldedPool<CoinType>` is created. Carries the caps chosen
/// at construction, which are deployer-selected and vary per pool, so they
/// cannot be reconstructed from publication effects or compiled constants.
public struct NewPool<phantom CoinType> has copy, drop {
    pool: address,
    max_deposit: Option<u64>,
    max_withdraw: Option<u64>,
}

/// Emitted per appended commitment (two per `transact`). The indexer keys the
/// Merkle leaf by `index`; `encrypted_output` is the note ciphertext the
/// recipient trial-decrypts.
public struct NewCommitment<phantom CoinType> has copy, drop {
    index: u64,
    commitment: u256,
    encrypted_output: vector<u8>,
}

/// Emitted per spent input nullifier. The indexer marks the note unspendable.
public struct NullifierSpent<phantom CoinType> has copy, drop { nullifier: u256 }

/// Emitted whenever the pool's relayer-fee policy changes. Ops needs this
/// visible on-chain: it is the only thing that opens fee payments at all, and
/// `relayer == @0x0` / `max_fee == 0` means fees are CLOSED.
public struct RelayerPolicySet<phantom CoinType> has copy, drop {
    pool: address,
    relayer: address,
    max_fee: u64,
}

/// Emitted whenever the pause window moves. Old/new pair so an indexer can
/// reconstruct exactly when the pool was closed and when it reopened; `0` means
/// not paused. Ops needs this because a pause suspends the withdraw leg.
public struct PauseSet<phantom CoinType> has copy, drop {
    pool: address,
    old_paused_until_ms: u64,
    new_paused_until_ms: u64,
}

/// Emitted whenever the per-leg value caps change. Old/new pairs, because
/// `none` (unlimited) and `some(v)` are materially different states and a
/// consumer must be able to tell which transition happened.
public struct CapsSet<phantom CoinType> has copy, drop {
    pool: address,
    old_max_deposit: Option<u64>,
    old_max_withdraw: Option<u64>,
    new_max_deposit: Option<u64>,
    new_max_withdraw: Option<u64>,
}

/// Emitted when a pool is advanced to a newer package generation. The old/new
/// pair is the fact: it is what tells an indexer which bytecode was in force for
/// the transactions on either side of it.
public struct VersionMigrated<phantom CoinType> has copy, drop {
    pool: address,
    old_version: u64,
    new_version: u64,
}

// === Package Functions ===

public(package) fun new_pool<CoinType>(
    pool: address,
    max_deposit: Option<u64>,
    max_withdraw: Option<u64>,
) {
    emit(NewPool<CoinType> { pool, max_deposit, max_withdraw });
}

public(package) fun new_commitment<CoinType>(
    index: u64,
    commitment: u256,
    encrypted_output: vector<u8>,
) {
    emit(NewCommitment<CoinType> { index, commitment, encrypted_output });
}

public(package) fun nullifier_spent<CoinType>(nullifier: u256) {
    emit(NullifierSpent<CoinType> { nullifier });
}

public(package) fun relayer_policy_set<CoinType>(
    pool: address,
    relayer: address,
    max_fee: u64,
) {
    emit(RelayerPolicySet<CoinType> { pool, relayer, max_fee });
}

public(package) fun pause_set<CoinType>(
    pool: address,
    old_paused_until_ms: u64,
    new_paused_until_ms: u64,
) {
    emit(PauseSet<CoinType> { pool, old_paused_until_ms, new_paused_until_ms });
}

public(package) fun caps_set<CoinType>(
    pool: address,
    old_max_deposit: Option<u64>,
    old_max_withdraw: Option<u64>,
    new_max_deposit: Option<u64>,
    new_max_withdraw: Option<u64>,
) {
    emit(CapsSet<CoinType> {
        pool,
        old_max_deposit,
        old_max_withdraw,
        new_max_deposit,
        new_max_withdraw,
    });
}

public(package) fun version_migrated<CoinType>(
    pool: address,
    old_version: u64,
    new_version: u64,
) {
    emit(VersionMigrated<CoinType> { pool, old_version, new_version });
}
