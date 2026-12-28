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

None yet. Any change is listed here with its reason.
