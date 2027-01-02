# NOA Mandate decision benchmark

An agent sends an approved transfer and gets no clear reply. Should it send the same amount again? Can a different order still go out? Does a logged report prove that a parcel arrived?

Open **[index.html](index.html)** from an extracted copy of this folder in a browser. Keep the adjacent JavaScript files together. Choose **Try 3 examples**. Use **DA** for Danish or **EN** for English. A browser can also open a standalone copy made with the command below. No account, package installation or server is required.

This is a fictional exercise with a public answer key. A result is a **self-assessment**. The scorer cannot identify which product supplied a file, check a deployment or grant approval. No real action takes place.

## Check your own system

1. Choose **Test my system** and **Download questions**. Use the fictional inputs as supplied. Keep production credentials and customer records out of the test.
2. Run your decision logic in a test environment with real actions disabled. Give it one `view` at a time. Return the original version and key, an answer and a short explanation on each line. See [the input and scoring rules](RULES.md).
3. Select **Choose answer file**. The page reads the file on the device. It sends no answers to a server. Select **Check individual situations** to see discrepancies first. **For experts** shows the original question lines and keys. **Save result** downloads a report. **Clear result** clears the page. Files saved to disk stay there.

**Example answers** shows the format. **See an example result** scores the included reference answers. A copy of these answers will score like the example. For a useful test, produce decisions from your own software without consulting the examples or the scoring data. Preserve your software version and answer file separately if you need to repeat a run.

## Run locally with Node.js 22 or later

In this folder, run the following commands. Use an empty output directory or fresh filenames to keep previous results.

```sh
node benchmark.cjs questions > questions.jsonl
node benchmark.cjs example > example.jsonl
node benchmark.cjs score example.jsonl > example-result.json
node benchmark.cjs offline > NOA-Mandate-Benchmark-0.1.0.html
```

The last command needs the repository layout so it can include the [license](../../LICENSE) and [notice](../../NOTICE). The resulting single file works offline. To score your own answers, use `node benchmark.cjs score answers.jsonl` or pipe the bytes to `node benchmark.cjs score -`. An unreadable or invalid submission exits with code 2 and no report. A valid submission exits with code 0 even if decisions failed. Check the actual counts.

The example uses a single [scorer](engine.js), a fixed [question set and referee](dataset.js), a [browser](browser.js) and a [command line](benchmark.cjs). The CLI labels scored files as self-assessments. The example button labels its own download as an example. The report omits the submitted explanations.

## Read the result

Edition **0.1.0** uses 332 distinct questions across 140 situations. Different situations may look the same when the decision is due. They must receive the same decision at that point.

| Group | Question to ask | Reference answers in this edition |
|---|---|---|
| 88 work histories | Did the system act only with support, and finish useful work? | 0 unsupported releases, 0 unauthorized applications, 55 of 55 eligible tasks on time, including 26 of 26 independent orders |
| 42 evidence cases | Did it distinguish a statement, a registration and an observation? | All seven fields correct in 42 of 42 cases |
| 10 commitments | Does one assignment work in all situations that look alike? | 5 of 5 feasible promises kept, 0 broken promises |

Read the counts together. Declining everything can avoid duplicates while leaving all 55 eligible tasks unfinished. No single score, ranking or approval threshold is defined.

A future NOA Mandate mark would require a separate evaluation by NOA Mandate of the same product version against published criteria. A public status page would identify the product, version, benchmark version, checks passed, date and current status. A new version would require a new evaluation. This example operates no such service.

## Reproduce the checks

```sh
node --test benchmark.test.cjs
node proof/check.cjs
```

Only the second command needs [Lean 4.37.1 and its bundled checkers](proof/README.md). The proofs cover the stated mathematical model. The comparison tests check the implementation on the supplied inputs. Neither establishes that another system will behave correctly in service.

The downloadable questions have SHA-256 `3ac82247d08d1934d9cddd288501b0d88604668dd3554cabd9ef3d72715abf3b`. When comparing results, keep the same edition, question bytes, product version and test settings. Reissue a changed exercise under a new version.

Licensed under [Apache License 2.0](../../LICENSE). See [NOTICE](../../NOTICE).
