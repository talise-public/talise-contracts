/// Atomic Talise sends. The entry takes a Coin<T>, a recipient, and a memo;
/// it transfers the coin and mints a PaymentReceipt in the same call so the
/// outbound payment is inseparable from its on-chain proof.
module talise::send;

use std::string::String;
use sui::{clock::Clock, coin::Coin};
use talise::receipt;

const EZeroAmount: u64 = 1;
const EMemoTooLong: u64 = 2;
// APPEND-ONLY: 1 and 2 are already mapped by shipped clients.
const EZeroRecipient: u64 = 3;

const MAX_MEMO_BYTES: u64 = 80;

/// Send a coin of any type. The PTB constructs `coin` (via splitCoin from gas,
/// or by withdrawing from a yield position) and hands it to this function.
/// `asset` is the human-readable symbol stamped into the receipt ("SUI", "USDC").
///
/// `@0x0` is rejected: no key can sign for it, so a send there destroys the
/// coin while still minting a receipt that says it was delivered.
/// PARAMETER ORDER IS FROZEN. `(coin, recipient, asset, memo, clock, ctx)`
/// is what v7 published, and a `compatible` upgrade may not change a
/// published signature — Sui rejects the whole transaction.
///
/// A lint pass once reordered this to put `recipient` last for readability.
/// That is a breaking ABI change. `send_v2` below already carries the
/// improved order; this one must stay as deployed.
public fun send<T>(
    coin: Coin<T>,
    recipient: address,
    asset: String,
    memo: String,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(recipient != @0x0, EZeroRecipient);
    let amount = coin.value();
    assert!(amount > 0, EZeroAmount);
    assert!(memo.length() <= MAX_MEMO_BYTES, EMemoTooLong);

    let from = ctx.sender();
    let ts_ms = clock.timestamp_ms();

    let r = receipt::mint(from, recipient, amount, asset, memo, ts_ms, ctx);
    transfer::public_transfer(r, from);
    transfer::public_transfer(coin, recipient);
}

/// Same send, but the receipt also carries an on-chain attestation of the coin
/// type that actually moved (see `receipt::ReceiptTypeAttested`). `asset` stays
/// a caller-supplied display symbol and is NOT verified against `T`; the
/// attestation is what a consumer should trust.
public fun send_v2<T>(
    coin: Coin<T>,
    asset: String,
    memo: String,
    recipient: address,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(recipient != @0x0, EZeroRecipient);
    let amount = coin.value();
    assert!(amount > 0, EZeroAmount);
    assert!(memo.length() <= MAX_MEMO_BYTES, EMemoTooLong);

    let from = ctx.sender();
    let ts_ms = clock.timestamp_ms();

    let r = receipt::mint_v2<T>(from, recipient, amount, asset, memo, ts_ms, ctx);
    transfer::public_transfer(r, from);
    transfer::public_transfer(coin, recipient);
}
