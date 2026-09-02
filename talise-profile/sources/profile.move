/// Talise on-chain profile — a per-user, owner-owned object recording the user's
/// chosen profile picture (`avatar`) and Copilot look (`config`, a small JSON
/// blob: colour + background). Updated via Onara-SPONSORED, gasless txns: the
/// user signs (owner authority), the sponsor pays gas.
///
/// Owner-owned (transferred to its creator), so ONLY a tx the user signs can
/// mutate it — no shared/worker access. Holds no funds, so it carries no custody
/// risk.
///
/// NOT a singleton: nothing here caps a user at one profile — a self-built PTB
/// can call `create` repeatedly. Enforcing it on-chain would need a shared
/// owner-keyed registry, and `init` does not rerun on upgrade, so a live package
/// cannot gain one without a second shared object every client must learn about
/// — disproportionate for cosmetic data. The client must therefore pick the
/// user's profile DETERMINISTICALLY (pin the object id, or order the owned-object
/// query) rather than taking whatever an unordered query returns first.
module talise_profile::profile;

use std::string::String;
use sui::{clock::Clock, event};

/// Field caps — keep on-chain state bounded.
const MAX_AVATAR_LEN: u64 = 512;
const MAX_CONFIG_LEN: u64 = 1024;

const ENotOwner: u64 = 0;
const ETooLong: u64 = 1;
/// @0x0 has no signer, so a profile sent there is unrecoverable AND undeletable.
const EZeroRecipient: u64 = 2;

public struct Profile has key, store {
    id: UID,
    owner: address,
    /// The chosen picture — e.g. "copilot" or an NFT/image reference.
    avatar: String,
    /// The Copilot look as a small JSON blob (colour + background).
    config: String,
    updated_ms: u64,
}

/// Emitted on create and on every update — lets indexers track profile changes
/// without reading the object each time. The current avatar/config live on the
/// object (read those for the value).
public struct ProfileUpdated has copy, drop {
    profile: address,
    owner: address,
    updated_ms: u64,
}

fun check_lens(avatar: &String, config: &String) {
    assert!(avatar.length() <= MAX_AVATAR_LEN, ETooLong);
    assert!(config.length() <= MAX_CONFIG_LEN, ETooLong);
}

/// First-time create: build a profile for the sender and RETURN it (composable)
/// — the caller transfers it, e.g. `transfer::public_transfer(p, sender)` in the
/// sponsored PTB. The app calls this when the user has no profile object yet.
///
/// CONSTRAINT (published, so the emit cannot be moved): `ProfileUpdated` fires
/// before the PTB has committed a disposition, so an indexer sees a profile the
/// named owner may never receive — a PTB that shares or forwards the returned
/// object elsewhere still emits `owner = sender`. Callers that just want
/// create-and-own must use `create_and_keep`, which only emits once delivery to
/// the sender is settled. Treat a `ProfileUpdated` from this function as a claim
/// about intent, and confirm ownership against native object effects.
public fun create(
    avatar: String,
    config: String,
    clock: &Clock,
    ctx: &mut TxContext,
): Profile {
    check_lens(&avatar, &config);
    let owner = ctx.sender();
    let now = clock.timestamp_ms();
    let id = object::new(ctx);
    let addr = id.to_address();
    let p = Profile { id, owner, avatar, config, updated_ms: now };
    event::emit(ProfileUpdated { profile: addr, owner, updated_ms: now });
    p
}

/// SUPERSEDED by `set_v2` — kept because published bytecode stays callable.
///
/// The `owner` field mirrors ownership the runtime already enforces, and the two
/// can diverge: `Profile` has `store`, so anyone holding it can `public_transfer`
/// it without going through this module. After such a transfer the mirror still
/// names the OLD owner, so the new holder aborts `ENotOwner` here while the old
/// owner no longer holds the object and cannot form a transaction at all — the
/// profile is permanently unwritable. `set_v2` re-derives the owner from the
/// signed transaction instead, which is the authority that actually applies.
public fun set(
    self: &mut Profile,
    avatar: String,
    config: String,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    assert!(self.owner == ctx.sender(), ENotOwner);
    check_lens(&avatar, &config);
    self.avatar = avatar;
    self.config = config;
    self.updated_ms = clock.timestamp_ms();
    event::emit(ProfileUpdated {
        profile: self.id.to_address(),
        owner: self.owner,
        updated_ms: self.updated_ms,
    });
}

/// Create a profile and deliver it to the sender in one call — the same
/// first-time path as `create`, minus the split disposition. The event fires
/// only after the transfer, so an indexed `ProfileUpdated` from here always
/// corresponds to a profile the named owner really holds.
///
/// `entry`, not `public`: delivery to the sender IS its contract, so there is
/// nothing here for another Move package to compose — those callers want
/// `create`, which returns the object and lets them choose the disposition.
entry fun create_and_keep(
    avatar: String,
    config: String,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    check_lens(&avatar, &config);

    let owner = ctx.sender();
    let now = clock.timestamp_ms();
    let id = object::new(ctx);
    let addr = id.to_address();

    transfer::transfer(Profile { id, owner, avatar, config, updated_ms: now }, owner);

    event::emit(ProfileUpdated { profile: addr, owner, updated_ms: now });
}

/// Update an existing profile's avatar + config, authorised by native ownership
/// alone: a `&mut Profile` on an owner-owned object can only come from a
/// transaction its owner signed, so `ctx.sender()` IS the owner. A sponsor
/// paying gas is not the sender and therefore still cannot reach this.
///
/// Re-stamping `owner` from the sender also HEALS a profile whose mirror went
/// stale through a bare `public_transfer`, so a transferred profile stays
/// writable by whoever now holds it rather than bricking (see `set`).
public fun set_v2(
    self: &mut Profile,
    avatar: String,
    config: String,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    check_lens(&avatar, &config);

    self.owner = ctx.sender();
    self.avatar = avatar;
    self.config = config;
    self.updated_ms = clock.timestamp_ms();

    event::emit(ProfileUpdated {
        profile: self.id.to_address(),
        owner: self.owner,
        updated_ms: self.updated_ms,
    });
}

/// Hand the profile to `new_owner`, keeping the `owner` mirror and native
/// ownership in step so the recipient can still use the published `set`.
///
/// Taking `self` by value IS the owner gate — an owner-owned object reaches a
/// transaction only through its owner — and it also means an already-stale
/// mirror cannot block the handoff, which an `owner`-field assert would.
/// No event: the new owner is recorded in native object effects, and the mirror
/// write is object content, so emitting would only restate durable facts.
///
/// W99002 reads this as a custom transfer policy that `store` lets callers
/// bypass. It is not a policy — `Profile` was published with `store` and that
/// cannot be taken back, so this is the CONVENIENT path, not the enforced one.
/// Bypassing it is deliberately survivable: `set_v2` heals the mirror afterwards.
#[allow(lint(custom_state_change))]
public fun transfer_ownership(mut self: Profile, new_owner: address) {
    assert!(new_owner != @0x0, EZeroRecipient);

    self.owner = new_owner;
    transfer::transfer(self, new_owner);
}

/// Delete the profile and release its storage deposit. Holding `self` by value
/// proves ownership, so this works even on a profile whose mirror went stale —
/// without it a bricked profile stranded its deposit with no exit at all.
/// No event: object deletion is already in native transaction effects.
public fun destroy(self: Profile) {
    let Profile { id, .. } = self;
    id.delete();
}

// === Views ===
public fun avatar(self: &Profile): String { self.avatar }
public fun config(self: &Profile): String { self.config }
public fun owner(self: &Profile): address { self.owner }
public fun updated_ms(self: &Profile): u64 { self.updated_ms }
