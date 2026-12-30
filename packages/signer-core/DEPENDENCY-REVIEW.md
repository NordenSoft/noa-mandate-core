# Dependency review: @noble/ciphers, @noble/curves, @noble/hashes

`scripts/apply-dependency-hardening.mjs` refuses to run after its review date. This file records what each
renewal of that date is based on.

## 2026-12-28

Policy `NOA-NOBLE-POSTLOAD-STATE-ISOLATION-2026-08-24`. Next review by 2027-03-27; installation is refused
from 2027-03-28T00:00:00Z.

Read, from the npm registry archives after checking their integrity values:

- the three packages at 2.4.0, the pinned versions;
- `@noble/ciphers` 2.5.0, `@noble/curves` 2.5.0, 2.5.1 and 2.5.2, `@noble/hashes` 2.5.0 and 2.5.1.

Result:

- The condition for removing the patches is not met. The versions stay at 2.4.0 and the 41 existing
  replacements stay as they are.
- One replacement is new, the 42nd: the X25519 calculation in `abstract/montgomery.js` follows upstream
  2.5.0 (`const x_1 = P + u;`). That line is the same in 2.5.0, 2.5.1 and 2.5.2. It is another
  representative of the same field element, so every accepted input keeps its output.
- The recorded digests of `abstract/montgomery.js` and of the complete `@noble/curves` tree move with it.
  No other file of the three packages changes.

Review earlier when an advisory names one of these packages, or when this package starts to call another
part of them.
