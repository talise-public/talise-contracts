#!/usr/bin/env node
/**
 * Upgrade pre-flight: will Sui ACCEPT this as a `compatible` upgrade?
 *
 * A `compatible` upgrade may add functions and structs and change function
 * bodies. It may NOT remove a public function, change a published
 * signature, or change a struct's fields or abilities. Sui checks this at
 * publish time and rejects the whole transaction — after you have already
 * paid gas and, worse, during whatever maintenance window you booked.
 *
 * This catches the cheapest and most common rejection cause before you
 * get there: a public function that exists ON-CHAIN but no longer exists
 * in the source you are about to publish.
 *
 * It reads the live package over GraphQL (JSON-RPC is dead on public
 * fullnodes) and greps the local sources for each on-chain name.
 *
 * WHAT THIS DOES NOT DO — read this before trusting a PASS:
 *   • It matches NAMES, not signatures. A function kept but with a changed
 *     parameter list still breaks the upgrade and will read as present here.
 *   • It does not compare struct fields or abilities.
 *   • It does not follow `public(package)` vs `public` distinctions.
 * So a PASS means "not obviously broken", never "certain to be accepted".
 * The authoritative check is Sui's own, at publish time.
 *
 *   node scripts/upgrade-preflight.mjs
 */

import fs from "node:fs";
import path from "node:path";

const GQL = "https://graphql.mainnet.sui.io/graphql";
const ROOT = path.resolve(import.meta.dirname, "..");

/** package dir → live mainnet id. Ids verified against Published.toml. */
const PACKAGES = {
  talise: "0x8a807f533d9f2308b498c56eedb13dccfef12117742f300d385ca5a3975eb9f3",
  "talise-pay": "0x097a9560a34766d4556f98881672e81f33c1c0c35188728813595cd05fb160a8",
  "talise-yield": "0xa58f2dee1dd01ac655ef2d9180a96228ab4667219049cfc1286752b3923ad730",
};

async function gql(query) {
  const r = await fetch(GQL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ query }),
  });
  const j = await r.json();
  if (j.errors) throw new Error(JSON.stringify(j.errors).slice(0, 300));
  return j.data;
}

/** Every module name in the live package. Page size caps at 50. */
async function liveModules(addr) {
  const d = await gql(`{ object(address: "${addr}") { asMovePackage {
    modules(first: 50) { nodes { name } } } } }`);
  const p = d?.object?.asMovePackage;
  if (!p) throw new Error("package not found on chain");
  return p.modules.nodes.map((n) => n.name);
}

async function liveFunctions(addr, mod) {
  const d = await gql(`{ object(address: "${addr}") { asMovePackage {
    module(name: "${mod}") { functions(first: 50) { nodes { name visibility } } } } } }`);
  return d?.object?.asMovePackage?.module?.functions?.nodes ?? [];
}

/** All source text for a package, concatenated. */
function sourceOf(pkgDir) {
  const dir = path.join(ROOT, pkgDir, "sources");
  let out = "";
  const walk = (d) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) walk(f);
      else if (e.name.endsWith(".move")) out += fs.readFileSync(f, "utf8") + "\n";
    }
  };
  try {
    walk(dir);
  } catch {
    return null;
  }
  return out;
}

let hardFail = 0;

for (const [pkg, addr] of Object.entries(PACKAGES)) {
  console.log(`\n═══ ${pkg}  (${addr.slice(0, 10)}…) ═══`);
  const src = sourceOf(pkg);
  if (src === null) {
    console.log("  ! no sources/ directory — skipped");
    continue;
  }

  let mods;
  try {
    mods = await liveModules(addr);
  } catch (e) {
    console.log(`  ! could not read the live package: ${e.message}`);
    hardFail++;
    continue;
  }

  let checked = 0;
  const missing = [];
  for (const m of mods) {
    const fns = await liveFunctions(addr, m);
    for (const f of fns) {
      // Only `public` matters for compatibility. `public(package)` and
      // private are not part of the published surface.
      if (f.visibility !== "PUBLIC") continue;
      checked++;
      // Word-boundary match on `fun <name>` so `pause` does not match
      // `pause_v2`.
      const re = new RegExp(`fun\\s+${f.name}\\s*(<|\\()`);
      if (!re.test(src)) missing.push(`fun ${m}::${f.name}`);
    }
  }

  // Published STRUCTS matter as much as functions. Renaming an event is
  // removing a published datatype, and `compatible` rejects it. A lint
  // pass renamed seven of them here and the function-name check sailed
  // straight past it.
  for (const m of mods) {
    const d = await gql(`{ object(address: "${addr}") { asMovePackage {
      module(name: "${m}") { datatypes(first: 50) { nodes { name } } } } } }`);
    for (const t of d?.object?.asMovePackage?.module?.datatypes?.nodes ?? []) {
      checked++;
      if (!new RegExp(`struct\\s+${t.name}\\b`).test(src)) {
        missing.push(`struct ${m}::${t.name}`);
      }
    }
  }

  console.log(`  live modules: ${mods.length}   public functions + datatypes checked: ${checked}`);
  if (missing.length === 0) {
    console.log(`  ✓ every on-chain public function still exists by name in source`);
  } else {
    hardFail++;
    console.log(`  ✗ ${missing.length} on-chain public function(s) MISSING from source —`);
    console.log(`    a compatible upgrade WILL BE REJECTED until these are restored:`);
    for (const n of missing) console.log(`      ${n}`);
  }
}

console.log("");
if (hardFail > 0) {
  console.log(`${hardFail} package(s) would be rejected or could not be checked.`);
  process.exit(1);
}
console.log("No missing public functions. Note the limitations in the header:");
console.log("this checks NAMES only — parameter ORDER, struct fields and abilities");
console.log("are NOT verified. `sui client upgrade --dry-run` is authoritative.");
