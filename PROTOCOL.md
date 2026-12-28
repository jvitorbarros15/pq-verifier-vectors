# Protocol for the second set of blind tests

Written on 27 December 2026 (local time), before any mutant of the four verifiers below was compiled or run. The commit that adds this file to the public repository dates it. Vector rounds 1 to 3 and their adaptation to these verifiers (`scripts/census_new.py`) were public before it, in commit 0f979c8, and do not change.

## What was known before

The original verifiers had been run on the vectors (the census), and their source had been read to write notices to the maintainers. No edit of them had been made. `holdout.py original` ran the vectors on the unmodified code to test the harness, and `holdout.py list` counted the edit sites.

## Targets

| Name | Verifier | Edited code | Sites |
|---|---|---|---:|
| atlas | Atlas3DSS/atlas-omni-wallet bf6cdfb, `LmsVerifier.verify` | the contract without its HSS wrapper | 245 |
| coldai | ColdAI-org/quantum-safe-hbar 98e0c6d, `LMS.verify` | the library without `leafOf` | 236 |
| quantum | Cointrol-Limited/QuantumAccount b3aa4ae, `Falcon512` | constants, `verifySignature`, `loadPublicKey`; not the NTT | 88 |
| tetration | Tetration-Lab/falcon-solidity cd7957d, `Falcon.sol` | the whole file | 70 |

Every site is run; there is no sample. The five kinds of edit are those of `auto_mutants.py`. An edit that does not compile or gives the original's bytecode is dropped. Edits that give the same bytecode as each other are reported.

## Detectors

1. Valid signatures: 20 honest ones made with a fixed seed, plus published valid ones that fit. They select the survivors.
2. Round 1, rounds 1 and 2, rounds 1 to 3, as adapted in `census_new.py`. `PIN` in `holdout.py` gives the round of the checks that have another name there.
3. Failing vectors by others that fit: Atlas's own for atlas, SKALE's for quantum, none for coldai and tetration.
4. The blind fuzzer and the field fuzzer, ten seeds each, with ten times as many cases per seed as rounds 1 and 2 have failing vectors for the target.
5. The repository's own tests, where it has tests that call this code.

A detector catches a mutant when the mutant's answer (accept or not) differs from the original's on at least one of its inputs. For the vectors the original's answer is used even where the original is wrong.

## Which survivors count

The rule is the one in the paper: can the edit change accept or reject at the entry point for some input? `false`, a revert and running out of gas are the same answer.

- A survivor that any detector catches counts.
- Each other survivor is judged by three language models from three vendors (Claude Fable, GPT Astra, Gemini). They see the source, the edit and the rule. They do not see which detectors caught what, and they do not see each other's answers. The majority decides. All answers are published.
- To measure the judges, the caught survivors are mixed in without being marked. We report how often the judges call one of those "cannot change".
- The same three judges read a random sample of 100 of the 411 survivors of the first four verifiers (seed 2028). We report their agreement with the earlier judgement, and we do not change the earlier one because of it.

## What we report

For each target and in total: compiled mutants, survivors, survivors that count, and the share of those caught by each detector. The main number is rounds 1 to 3 against the field fuzzer and against the repository's tests, with the overlap. We expect rounds 1 to 3 to catch at least 70% in total. If they catch less, or the field fuzzer catches as many, the paper says so in the abstract.

Mutants that count and that neither the vectors nor the ten runs of the field fuzzer catch get one more run of 20,000 field-fuzzer cases. This run is reported apart.

## Real faults

We read the public history of the verifiers in the paper's tables and take every commit that changes which inputs an LMS, HSS or Falcon verifier accepts. Two were known before: Tetration's unchecked salt length and sign (fixed in cd7957d) and ZKNOX's missing key range check (fixed in 488da0b). For each we run the vectors on the code before the fix and report caught or missed. A commit that cannot be built is listed with the reason.

## Deviations

All dated 27 December 2026.

- **Bug in `census_new.py`, not in what the four targets use.** `shapes()`, which adapts five vectors to ZKNOX's packed format, sent 512 coefficients of s2 in place of 32 words, so those vectors were refused for their length. The bug came in before commit 63d8b58 and touched one row of the census, the two verifiers of ETHFALCON's main branch. With the fix two of 447 answers change, both from a revert to `false` on the key field x + q, and no row of the paper changes. We found it because the real-fault runs reverted where the fixed code answers `false`. The vectors are the same, and the four targets do not call `shapes()`.
- **Judges, wording.** The first wording asked for an input that shows the difference. GPT Astra refused it. We stopped all three judges, threw their answers away before reading the result, asked for a verdict and a reason only, and started again with one wording for all. GPT Astra still refused some batches; each batch gets up to three tries with the same text.
- **Judges, clarifications in the prompt.** The call has far more gas than the original needs, the helper contract is the genuine one, and an input that takes a hash collision or a preimage to find does not count.
- **All survivors are judged**, the caught ones too, not only a sample of them.
- **Repository tests.** ColdAI has none for its verifier and Atlas's cases are already among the vectors by others. QuantumAccount's test file does not build at the commit we use: one of its three tests calls functions that its mock file no longer has. We ran the other two.
- **Real faults.** Commits of format changes, of code before the first version that verifies a signature, of the key recovery mode, and of a decoder that only tests call are left out.

## Additions

Written on 27 December 2026, after the results above were known and in answer to reviews of the paper. They change neither the vectors nor the counts above.

- **Coverage-guided fuzzer.** Medusa 1.5.1 (`holdout_medusa.py`), on the 55 mutants that can change an answer. Every call takes one of five honest signatures, makes one or two edits to its fields (set, add or subtract one, add q or 256, flip a bit, a small value, longer, shorter) and compares each mutant with the original. Medusa chooses the arguments and keeps the calls that reach new code. One hour per target with five workers, one run, no settings changed after it starts. We tried the harness for 40 seconds per target to make it work: it found 11 on Atlas, 10 on ColdAI, 1 on QuantumAccount and 0 on Tetration. We report whatever the hour gives.
- **Witnesses.** `holdout_witness.py` holds an input for each of the nine mutants that only the judges had called able to change an answer. They were written after reading the mutants and count as no detector's catch.
- **Excluded mutants.** `holdout_excluded.py` gives an argument for each of the 60, checkable on the source.
- **Repairs.** Three of the 41 catches are edits that repair a fault of the original (the strict bound of QuantumAccount and Tetration). The rule above counts them, because the answer changes. The paper gives the count without them too.
- **Correction.** The Tetration faults named under "Real faults" were fixed in d115297; cd7957d is the version the vectors run on.

Written on 28 December 2026, after everything above was known.

- **Fuzzer with its own Falcon keys** (`holdout_ownkey.py`), on QuantumAccount and Tetration: it draws s1 and s2, sets the squared norm within 3 of the bound in half of the cases and between 0.5 and 1.5 times the bound in the others, and solves for the key; one case in four then gets one edit of the field fuzzer. Same number of cases per run and the same ten seeds as the other fuzzers. It was written to answer a review of the paper, knowing which mutants had been missed. Two mutants of Tetration ran out of time while the computer was busy and were run again alone with the same cases.
- **Type-code generator for Atlas's verifier** (`lms_codes.py`): signatures under every pair of type codes in key and signature, 258 vectors, 10 to accept.
- **Other ways to count** (`holdout_lines.py`, `holdout_together.py`): per source line, without one verifier at a time, and all fuzzers together. They run nothing.
- **Falcon-1024** (`census_1024.py`): the four vectors of round 3 that fit ZKNOX's packed key, on its Falcon-1024 verifier.
- **Searches** (`census_search.py`): the GitHub searches run again with a record.
