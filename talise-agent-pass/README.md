# talise-agent-pass

Agent Passes as **app-bound** `sui::allowance` allowances, so one leaked
spender key can be stopped without every user revoking (outside review,
2026-11-09). Source: `sources/agent_pass.move`; server side:
`web/lib/mcp/allowance-chain.ts`.

## Mainnet (published 2026-11-09, digest `8MATVmYrjva9b8CDW2C15mkVY8sMJCvqZSNLQeAtMKL4`)

| | id |
|---|---|
| Package (original id: where `AgentPass` lives, forever) | `0x25b8b326943a89464c15fc3cdbacb25ca5ca9858827f212046f8bf0d8f744ad0` |
| Package v2, calls go here (adds the guardian; upgrade digest `6fMmobkpXHnsMVBH8qnh3unWZwqCiM8G1mURcJaUvgDi`) | `0x0a63e22f4e931b8924369e419886c40aa17bfc66e7ba5c8422a940101932ba44` |
| GuardianCap (pause only) | `0x85d74af0bae42082eb8b38e0443f7b6c1cac438456b37c2358a6ca18727a6500`, held by the guardian `0xcd9dfe7eff3f0c69a92ed64fa1a0a0fc2f0895cb39e29dd5e685aeb7f0dc80d7` (`MCP_AGENT_GUARDIAN_KEY`) |
| Config (shared) | `0xcc41722484d48db3a633e1971894cdc4c9439a50f0c359cb66d70e199c41bfbb` |
| AdminCap | `0xd733b50f82f7345d4a944cb486e71f1443b794fde041bd3efc2e6063e9e3a203` |
| UpgradeCap | destroyed: the package is **immutable** since 2026-11-09 (`make_immutable`, digest `6ijGwhAZZuibqjJwKuLXh3cLEnRMGxHiKK3YEjq8nPe5`) |
| AdminCap holder | `0xefcaf1486d0b24224fc3bc432b42a593a7a5e87bd6293b8fc5c7dc822260c4f0` (the founder's local Sui CLI key; never on the server) |
| Spender (`MCP_AGENT_SPENDER_KEY`, Vercel + web/.env.local) | `0xca3f12e417149ffd146b88b4cfcece477d93cf9d3e01eef15eb2fe0b91d63d06` (since 2026-11-09, `set_spender` digest `97f768QESF7mxMJpwTJsBJaB6vXTaLFEgoXRnvrg9huV`). Also the gas owner of every pass change, pinned in the apps' verifiers (`PASS_SPONSOR`): rotating it means shipping the apps with the new address. |
| Retired spender (`MCP_AGENT_SPENDER_WATCH_ALSO`, watched) | `0x9fcb6dc71a4ffc0bab98450e9faea2aeebe39a32b12b97553df5fbdf1f230487`; its key was deleted everywhere on 2026-11-09 |

Config: coin USDsui, at most 1,000,000,000 (= $1,000.00) a day, at most 90 days.

Proven on mainnet the same day with a $0.05-a-day test pass from the admin
address to itself: issue, spend, over-limit refused (`EExceedsRateLimit`),
a 100-day pass refused (`EBadExpiry`), paused spend refused (`EPaused`),
rotated away the old key refused by Sui, rotated back and spent, revoked.

## If the spender key leaks

From a machine with the admin key (`sui client active-address` = the holder above):

```sh
PKG=0x0a63e22f4e931b8924369e419886c40aa17bfc66e7ba5c8422a940101932ba44   # latest version: calls
CFG=0xcc41722484d48db3a633e1971894cdc4c9439a50f0c359cb66d70e199c41bfbb
ADM=0xd733b50f82f7345d4a944cb486e71f1443b794fde041bd3efc2e6063e9e3a203
USD=0x44f838219cf67b058f3b37907b655f226153c18e33dfcd0da559a844fea9b1c1::usdsui::USDSUI

# 1. Stop every pass at once (one transaction).
sui client ptb --move-call $PKG::agent_pass::set_paused @$CFG @$ADM true --gas-budget 20000000

# 2. New key: generate it, set MCP_AGENT_SPENDER_KEY on Vercel, fund it with SUI for gas.
sui client ptb --move-call $PKG::agent_pass::set_spender @$CFG @$ADM @<NEW_SPENDER> --gas-budget 20000000

# 3. Move every live pass to it (repeat --move-call per pass; ids from mcp_agent_passes).
sui client ptb --move-call $PKG::agent_pass::rotate "<0x2::balance::Balance<$USD>>" @$CFG @$ADM @<ALLOWANCE_ID> --gas-budget 50000000

# 4. Resume.
sui client ptb --move-call $PKG::agent_pass::set_paused @$CFG @$ADM false --gas-budget 20000000
```

Pausing alone is enough to stop a leaked key on every app-bound pass:
`spend_permit` refuses, and every spend needs it. Rotation only matters to
resume with a new key. After a rotation, put the old address in
`MCP_AGENT_SPENDER_WATCH_ALSO` so the watcher reports anything it ever sends.

`$PKG` above is the latest version (v2), which calls go to. Types keep the
original id forever (`AGENT_PASS_ORIGINAL_ID` in allowance-chain.ts); the
GuardianCap's type carries v2's id because v2 introduced it.

Sui CLI 1.83 refuses mainnet's protocol 141 (2026-11-09). If `sui client ptb`
says the protocol is too new, send the same calls through the SDK (the
v2 upgrade itself went that way: `sui move build --dump-bytecode-as-base64`,
then authorize_upgrade + upgrade + commit_upgrade in one PTB).

## The guardian (v2): stopping a leak without a person

A `GuardianCap` can pause and do nothing else (no unpause, no spend, no
rotate). The server holds the live one with its own key
(`MCP_AGENT_GUARDIAN_KEY`, never the spender's, so a leaked spender can't
drain the guardian's gas first). Issuing a new one with `issue_guardian`
retires the old one. Only the AdminCap resumes.

**Never send anything from the spender key by hand.** The watcher treats
every spender transaction that isn't an assistant payment as a leak and the
guardian pauses every pass. Fund the spender FROM another address instead.

## Noticing a leak

`/api/cron/agent-spender-watch` (every 5 minutes, `web/lib/mcp/spender-watch.ts`)
reads every transaction the spender sent since its last run and checks each
digest against `mcp_agent_spends`, where every payment's digest is written
before it's broadcast. Anything else, or a flood, makes the guardian pause
every pass and emails `OPS_ALERT_EMAIL` (else `NUVION_OWNER_EMAIL`); if the
pause fails, the email carries the admin's pause command. It also warns when
the spender has under 0.3 SUI.

## Security review, 2026-11-09: where it ended

- The 3 passes from before this package (plain allowances naming the old
  spender, $100.00, $25.00 and $10.00 a day) can't be spent by anyone: the
  old spender key was deleted everywhere after the rotation. (Vercel's past
  deployments still carry the old value in their own environment snapshots.)
  Only an owner can revoke a plain allowance (`allowance::revoke` takes their
  AllowanceCap), so since 2026-11-10 the web app does it for them when they
  next open it: `OldPassCleanup` asks `GET /api/mcp/passes?old=1`, prepares
  `mode: "retire"` (a revoke of every unbound pass from before the kill
  switch; never a bound one, which mid-rotation may still be live), checks the
  bytes with the shared pass verifier as a revoke (nothing but
  `0x2::allowance::revoke<Balance<USDsui>>`, the spender pinned as gas owner),
  signs without a tap and shows a toast. The retired
  spender is in code (`RETIRED_SPENDERS` in allowance-chain.ts), so these
  passes never fall off the list when an env var is missing.
- The package is immutable, so nobody can ship code that mints permits.
- Still open by the founder's choice: the AdminCap stays on the founder's
  laptop key, the same machine that has the spender and guardian keys in
  web/.env.local. A laptop compromise could pause/unpause and rotate passes to
  itself. Cold custody (hardware wallet or multisig) closes that.

## Build and test

Needs Sui CLI 1.83+ (older CLIs ship a framework without `sui::allowance`).

```sh
sui move test   # 29 tests: the kill switch, what a pass must be, and end to end
```

`agent_pass_tests` checks `check_terms` and the admin paths directly;
`agent_pass_e2e_tests` runs the real grant path (`allowance::propose_for_app`
then `issue`), spends, limits, expiry, pause, rotate and revoke.
