# Checking the mathematical model

[DecisionRules.lean](DecisionRules.lean) describes decisions on fictional inputs. It imports only `Init`. The [driver](check.cjs) requires Node.js 22 or later and the [official Lean 4.37.1 release](https://github.com/leanprover/lean4/releases/tag/v4.37.1), revision `6be762c4573d467cf3159beda61a8e74cc269a36`. Use the release's own `bin` directory first on the path. It must include `lean`, `leanexport`, `leanchecker`, `lean4lean` and `nanoda_bin`.

From the example directory run the following command.

```sh
node proof/check.cjs
```

The driver checks the revision, treats warnings as errors, checks the 50 named theorems and evaluates 42 examples. The count includes concrete cases as well as general results. The only permitted foundational assumptions are `propext`, `Quot.sound` and `Classical.choice`. The driver exports the declarations and checks the same export with Lean's default kernel, Lean4Lean and NanoDa. A missing checker fails the run. The file [nanoda.json](nanoda.json) records the checker configuration. Use the supplied tools from one distribution together.

The [comparison](compare.cjs) translates the 332 distinct fixed inputs to Lean. It compares the decisions with JavaScript across 519 potential visits in 140 histories. It also checks 30 scheduling assignments. For schedules the mathematical question is whether a proposed assignment works in every relevant world. Different valid assignments may exist. Finally the driver removes the requester independence condition in a temporary copy and requires the proof and executable examples to fail. The original source stays unchanged.

## What the proof says

- Under the model's authority and charging rules, a supported release respects both quantity limits for every admissible combination of prior uses. See `release_covers_every_permitted_combination`. The special single-use case assumes actual atomic enforcement by one common owner.
- A later repair preserves the earlier gross-use count. A pending attempt, a cancellation request and a reported error can each leave a prior effect possible.
- Registering a statement cannot create a direct observation. A missing organization, the requester or the executor cannot establish the model's organizational independence. Identical reports can coexist with different physical outcomes.
- The model distinguishes feasibility in each possible world from the existence of a single valid plan for worlds that share a visible signal.

These results depend on the modeled inputs and assumptions. They do not prove the truth of a supplied check, physical delivery, organizational independence in practice, real-world atomic enforcement, or a particular product. The browser, parser, serialization, translation to Lean, score aggregation and search implementation are tested software. The finite comparison is evidence for this edition only.
