pragma circom 2.1.9;

// Talise shielded-pool transaction circuit — CIRCOM PORT of the arkworks
// `TransactionCircuit` (circuit/src/circuit/mod.rs). 2-in / 2-out.
//
// WHY A PORT: the arkworks circuit has no `.r1cs`, so no Groth16 Phase-2 MPC
// tool can run a trust-removing ceremony on it (CEREMONY.md §2). circom does.
// Its Poseidon is circomlib-compatible — verified byte-identical to the deployed
// `@mysten/sui` poseidonHash across arity 1/2/3/4 — so this circuit produces the
// SAME commitments and nullifiers as the live scheme. Only the VK changes.
//
// PUBLIC SIGNAL ORDER is load-bearing: circom emits public signals as
// [outputs, then public inputs in declaration order]. This template has NO
// outputs, and declares the eight public inputs in exactly the order the Move
// verifier consumes them:
//   [context, root, publicAmount, inputNullifier[0], inputNullifier[1],
//    outputCommitment[0], outputCommitment[1], hashedAccountSecret]
//
// Scheme (identical to the arkworks circuit):
//   pubkey     = Poseidon1(privkey)
//   commitment = Poseidon4(amount, pubkey, blinding, vortex)
//   signature  = Poseidon3(privkey, commitment, pathIndex)
//   nullifier  = Poseidon3(commitment, pathIndex, signature)
//   context    = Poseidon2(vortex, extDataHash)
//   merkle     = pair-based and INDEX-DRIVEN: at each level the path stores the
//                ordered (left,right) children and bit `i` of pathIndex says
//                which of them the tracked child is.
//
// ── THIS FILE CARRIES THE SAME TWO SOUNDNESS FIXES AS THE ARKWORKS CIRCUIT ───
// It must, and the reason is the reason this port exists at all: the arkworks
// circuit has no `.r1cs`, so the trusted-setup ceremony will be run on THIS
// file. A ceremony run against a vulnerable circuit produces a key that makes
// the vulnerability permanent and trustless. Both fixes therefore live here too:
//
//   D-1  `pathIndex` is now CONSTRAINED. It is hashed into the nullifier, but
//        nothing tied it to the leaf's real position: the old
//        `MerkleRootFromPath` inferred left/right from the path contents
//        (`isLeft = (cur == pathLeft)`), so one note verified at ANY index and
//        produced a DIFFERENT nullifier at each — unlimited spends of one note,
//        each satisfying value conservation. `Num2Bits(levels)` now decomposes
//        the index (which also forces it below 2^levels) and those bits drive
//        the hashing order, so a wrong index computes a wrong root.
//
//   D-2  `context` replaces the bare `vortex` in public slot 0. It commits to
//        the cleartext transaction data — recipient, value, sign, relayer, fee,
//        both ciphertexts — via `extDataHash`, so a proof cannot be re-pointed
//        at a different recipient or a larger fee. `vortex` and `extDataHash`
//        are witnesses; the chain recomputes `context` from the pool's own
//        address and the ExtData it is executing (`sources/proof.move::context`).
//        It is folded into slot 0 rather than added as a ninth public input
//        because `sui::groth16` refuses more than eight.
//        `extDataHash` deliberately has no other structure here: appearing
//        inside the Poseidon2 is what keeps the signal in the constraint system,
//        so no dummy squaring constraint is needed.

include "poseidon.circom";
include "comparators.circom";
include "bitify.circom";
include "mux1.circom";

// Reproduce the on-chain / PathVar merkle root from a leaf, its INDEX BITS, and
// a pair-path. `pathLeft[i]`, `pathRight[i]` are the two children stored at
// level i; `isRight[i]` is bit i of the leaf's index and says which of the two
// the tracked child is. This mirrors merkle_tree.rs::PathVar::root_hash:
//   left'  = isRight ? pathLeft  : cur
//   right' = isRight ? cur       : pathRight
//
// SECURITY: the orientation comes from the INDEX, never from comparing `cur`
// against the stored children. That comparison was the D-1 defect: it made every
// index verify, and `pathIndex` is hashed into the nullifier. The caller MUST
// pass bits that are the constrained decomposition of the same `pathIndex`
// signal that feeds the nullifier — `Transaction` below does this with Num2Bits.
template MerkleRootFromPath(levels) {
    signal input leaf;
    signal input isRight[levels];
    signal input pathLeft[levels];
    signal input pathRight[levels];
    signal output root;

    signal cur[levels + 1];
    cur[0] <== leaf;

    component selL[levels];
    component selR[levels];
    component h[levels];

    for (var i = 0; i < levels; i++) {
        // left' = isRight ? pathLeft[i] : cur[i]
        selL[i] = Mux1();
        selL[i].c[0] <== cur[i];
        selL[i].c[1] <== pathLeft[i];
        selL[i].s <== isRight[i];

        // right' = isRight ? cur[i] : pathRight[i]
        selR[i] = Mux1();
        selR[i].c[0] <== pathRight[i];
        selR[i].c[1] <== cur[i];
        selR[i].s <== isRight[i];

        h[i] = Poseidon(2);
        h[i].inputs[0] <== selL[i].out;
        h[i].inputs[1] <== selR[i].out;
        cur[i + 1] <== h[i].out;
    }

    root <== cur[levels];
}

template Transaction(levels, nIns, nOuts, amountBits) {
    // ── Public inputs (order MUST match the Move verifier) ──
    // context == Poseidon2(vortex, extDataHash); see this file's header.
    signal input context;
    signal input root;
    signal input publicAmount;
    signal input inputNullifier[nIns];
    signal input outputCommitment[nOuts];
    signal input hashedAccountSecret;

    // ── Private witnesses ──
    // `vortex` is still the pool domain separator hashed into every commitment
    // and nullifier; it is bound to the chain through `context`, not by being a
    // public input of its own.
    signal input vortex;
    signal input extDataHash;
    signal input accountSecret;
    signal input inPrivateKey[nIns];
    signal input inAmount[nIns];
    signal input inBlinding[nIns];
    signal input inPathIndex[nIns];
    signal input inPathLeft[nIns][levels];
    signal input inPathRight[nIns][levels];
    signal input outPubkey[nOuts];
    signal input outAmount[nOuts];
    signal input outBlinding[nOuts];

    // ── Bind the pool AND the cleartext transaction data (D-2) ──
    component ctx = Poseidon(2);
    ctx.inputs[0] <== vortex;
    ctx.inputs[1] <== extDataHash;
    ctx.out === context;

    // ── Account-secret check (only when hashedAccountSecret != 0) ──
    component hAcc = Poseidon(1);
    hAcc.inputs[0] <== accountSecret;
    component accIsZero = IsZero();
    accIsZero.in <== hashedAccountSecret;
    // (hAcc - hashedAccountSecret) must be 0 unless hashedAccountSecret == 0
    (hAcc.out - hashedAccountSecret) * (1 - accIsZero.out) === 0;

    // ── Inputs ──
    component inPubkey[nIns];
    component inCommit[nIns];
    component inSig[nIns];
    component inNull[nIns];
    component inRange[nIns];
    component inAmtIsZero[nIns];
    component inMerkle[nIns];
    component inIdxBits[nIns];

    var sumIns = 0;
    for (var i = 0; i < nIns; i++) {
        // pubkey = Poseidon1(privkey)
        inPubkey[i] = Poseidon(1);
        inPubkey[i].inputs[0] <== inPrivateKey[i];

        // commitment = Poseidon4(amount, pubkey, blinding, vortex)
        inCommit[i] = Poseidon(4);
        inCommit[i].inputs[0] <== inAmount[i];
        inCommit[i].inputs[1] <== inPubkey[i].out;
        inCommit[i].inputs[2] <== inBlinding[i];
        inCommit[i].inputs[3] <== vortex;

        // signature = Poseidon3(privkey, commitment, pathIndex)
        inSig[i] = Poseidon(3);
        inSig[i].inputs[0] <== inPrivateKey[i];
        inSig[i].inputs[1] <== inCommit[i].out;
        inSig[i].inputs[2] <== inPathIndex[i];

        // nullifier = Poseidon3(commitment, pathIndex, signature)
        inNull[i] = Poseidon(3);
        inNull[i].inputs[0] <== inCommit[i].out;
        inNull[i].inputs[1] <== inPathIndex[i];
        inNull[i].inputs[2] <== inSig[i].out;
        inNull[i].out === inputNullifier[i];

        // range: amount fits in `amountBits` bits
        inRange[i] = Num2Bits(amountBits);
        inRange[i].in <== inAmount[i];

        // Merkle membership, enforced only when amount != 0
        inAmtIsZero[i] = IsZero();
        inAmtIsZero[i].in <== inAmount[i];

        // D-1: CONSTRAIN pathIndex. Num2Bits(levels) both proves the bits are
        // boolean and recompose to inPathIndex[i] EXACTLY, and — because it is
        // sized to `levels` — forces inPathIndex[i] < 2^levels. Both halves
        // matter: without the bound, `idx` and `idx + 2^levels` would select the
        // same siblings, produce the same root, and produce DIFFERENT nullifiers.
        inIdxBits[i] = Num2Bits(levels);
        inIdxBits[i].in <== inPathIndex[i];

        inMerkle[i] = MerkleRootFromPath(levels);
        inMerkle[i].leaf <== inCommit[i].out;
        for (var l = 0; l < levels; l++) {
            inMerkle[i].isRight[l] <== inIdxBits[i].out[l];
            inMerkle[i].pathLeft[l] <== inPathLeft[i][l];
            inMerkle[i].pathRight[l] <== inPathRight[i][l];
        }
        // (computedRoot - root) must be 0 unless amount == 0
        (inMerkle[i].root - root) * (1 - inAmtIsZero[i].out) === 0;

        sumIns += inAmount[i];
    }

    // ── Outputs ──
    component outCommit[nOuts];
    component outRange[nOuts];
    var sumOuts = 0;
    for (var i = 0; i < nOuts; i++) {
        outCommit[i] = Poseidon(4);
        outCommit[i].inputs[0] <== outAmount[i];
        outCommit[i].inputs[1] <== outPubkey[i];
        outCommit[i].inputs[2] <== outBlinding[i];
        outCommit[i].inputs[3] <== vortex;
        outCommit[i].out === outputCommitment[i];

        outRange[i] = Num2Bits(amountBits);
        outRange[i].in <== outAmount[i];

        sumOuts += outAmount[i];
    }

    // ── No duplicate nullifiers (nIns == 2) ──
    component nullEq = IsEqual();
    nullEq.in[0] <== inputNullifier[0];
    nullEq.in[1] <== inputNullifier[1];
    nullEq.out === 0;

    // ── Conservation: Σin + publicAmount == Σout ──
    sumIns + publicAmount === sumOuts;
}

component main {
    public [
        context,
        root,
        publicAmount,
        inputNullifier,
        outputCommitment,
        hashedAccountSecret
    ]
} = Transaction(26, 2, 2, 248);
