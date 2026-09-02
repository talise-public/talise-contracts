# talise_profile — mainnet deployment

- PACKAGE_ID:  0x2e09b4abfee5d2d590f94d9b1370480913ad9dd58363aa73c38552c99bf67dd2
- UPGRADE_CAP: 0xabe3553647ffb3265a46ce84d08d93efe5df3319bc99fbd02b62c6cadd9574f0  (held by publisher 0x8a319488…)
- publish digest: BwtdB8iYrt6wZk2Ui4kZkaPom1eauibWiKExtuFvC386
- publisher: 0x8a319488de2a8043a7b503d4a906ce5feedb793787bdb9a63bc6327d46310cdb

Move-doctor: 92/100 (excellent) — 0 warnings, 0 security findings; `sui move test` 1/1 pass.

Module `talise_profile::profile`:
- `create(avatar, config, clock, ctx): Profile`  — first-time, returns object (PTB transfers to owner)
- `set(&mut Profile, avatar, config, clock, ctx)` — SUPERSEDED, see below
- Owner-owned, holds no funds. Emits `ProfileUpdated`.

### Pending upgrade (audit remediation, not yet published)

Strictly additive — `Profile` and `ProfileUpdated` layouts and every published
signature are untouched, so a `compatible` upgrade covers it. New surface:

- `create_and_keep(avatar, config, clock, ctx)` — `entry`; creates AND delivers
  to the sender, emitting only after the transfer is settled. `create` emits
  before the PTB commits a disposition, so its event is a claim about intent.
- `set_v2(&mut Profile, avatar, config, clock, ctx)` — replaces `set`. Authorises
  on native ownership and re-stamps `owner` from the sender, so a profile moved
  by a bare `public_transfer` stays writable instead of bricking on `ENotOwner`.
- `transfer_ownership(Profile, new_owner)` — sanctioned handoff that keeps the
  `owner` mirror in step. Rejects `@0x0` (`EZeroRecipient = 2`).
- `destroy(Profile)` — the missing exit; releases the storage deposit.

Client follow-up (`web/app/api/profile/set/prepare/route.ts`): switch the
moveCall targets to `create_and_keep` (drop the separate `transferObjects`) and
`set_v2`, and make `findProfile` deterministic — the package does not enforce one
profile per user, and `nodes[0]` of an unordered owned-objects query can flip
between sessions, which reads to the user as the avatar reverting on its own.

Backend env to set (Vercel): PROFILE_PACKAGE_ID = 0x2e09b4ab…67dd2

NOTE: published via web/scripts/publish-profile.mjs (JSON-RPC) — the sui CLI's
gRPC read path returns empty on this machine, so build+sign+submit was done
directly over JSON-RPC.
