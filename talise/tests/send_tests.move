#[test_only]
module talise::send_tests;

use std::{string, unit_test::assert_eq};
use sui::{clock, coin, sui::SUI, test_scenario as ts};
use talise::send;

const SENDER: address = @0xA11CE;
const RECIPIENT: address = @0xB0B;

#[test]
fun send_transfers_and_mints_receipt() {
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(1_000_000_000, ctx);
        send::send<SUI>(
            coin,
            string::utf8(b"SUI"),
            string::utf8(b"for groceries"),
            RECIPIENT,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };
    ts::end(scenario);
}

#[test, expected_failure(abort_code = ::talise::send::EZeroAmount)]
fun send_rejects_zero_amount() {
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(0, ctx);
        send::send<SUI>(
            coin,
            string::utf8(b"SUI"),
            string::utf8(b""),
            RECIPIENT,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };
    ts::end(scenario);
}

#[test, expected_failure(abort_code = ::talise::send::EMemoTooLong)]
fun send_rejects_long_memo() {
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(1_000, ctx);
        let m = b"012345678901234567890123456789012345678901234567890123456789012345678901234567890";
        send::send<SUI>(
            coin,
            string::utf8(b"SUI"),
            string::utf8(m),
            RECIPIENT,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };
    ts::end(scenario);
}

#[test, expected_failure(abort_code = ::talise::send::EZeroRecipient)]
fun send_rejects_zero_address() {
    // Nothing can sign for @0x0: the coin is destroyed while the receipt
    // still claims it was delivered.
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(1_000, ctx);
        send::send<SUI>(
            coin,
            string::utf8(b"SUI"),
            string::utf8(b""),
            @0x0,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };
    ts::end(scenario);
}

#[test]
fun send_v2_transfers_and_attests_the_coin_type() {
    // send_v2 emits ReceiptMinted (unchanged, for existing indexers) plus
    // ReceiptTypeAttested naming the coin's DEFINING type — the thing a
    // caller-supplied `asset` string cannot be trusted for.
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(1_000, ctx);
        send::send_v2<SUI>(
            coin,
            string::utf8(b"definitely-not-sui"),
            string::utf8(b"mislabelled on purpose"),
            RECIPIENT,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };

    let effects = ts::next_tx(&mut scenario, SENDER);
    assert_eq!(ts::num_user_events(&effects), 2);

    // The receipt object still carries the caller's label — only the
    // attestation event is authoritative about what moved.
    let r = ts::take_from_sender<talise::receipt::PaymentReceipt>(&scenario);
    assert_eq!(*talise::receipt::asset(&r), string::utf8(b"definitely-not-sui"));
    talise::receipt::destroy_for_testing(r);

    ts::next_tx(&mut scenario, RECIPIENT);
    let got = ts::take_from_sender<coin::Coin<SUI>>(&scenario);
    assert_eq!(got.value(), 1_000);
    coin::burn_for_testing(got);

    ts::end(scenario);
}

#[test, expected_failure(abort_code = ::talise::send::EZeroRecipient)]
fun send_v2_rejects_zero_address() {
    let mut scenario = ts::begin(SENDER);
    {
        let ctx = scenario.ctx();
        let c = clock::create_for_testing(ctx);
        let coin = coin::mint_for_testing<SUI>(1_000, ctx);
        send::send_v2<SUI>(
            coin,
            string::utf8(b"SUI"),
            string::utf8(b""),
            @0x0,
            &c,
            ctx,
        );
        clock::destroy_for_testing(c);
    };
    ts::end(scenario);
}
