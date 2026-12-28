# Negative and boundary test vectors for LMS, HSS and Falcon

Vectors, scripts and raw results for the paper "Negative and Boundary Test Vectors for LMS, HSS and Falcon: What Valid Signatures Miss in Ethereum Verifiers" by João Vitor Barros da Silva. Draft: numbers and files may change until the paper is out. MIT license.

A verifier that accepts every valid signature can still accept an invalid one. These vectors target the checks in RFC 8554, SP 800-208 and the Falcon v1.2 specification.

## Use the vectors

| File | Records | Contents |
|---|---:|---|
| `vectors/check_vectors.json` | 69 | round 1, written from the checks of the standards |
| `vectors/check_vectors_2.json` | 35 | round 2, written after reading which mutants survived |
| `vectors/check_vectors_3.json` | 10 | round 3, written last: four for LMS and HSS, six for Falcon-1024 |
| `vectors/negative_vectors.json` | 20 | earlier set: LMS, HSS, Falcon-512, ETHFALCON (Keccak) and ML-DSA-44 |

`vectors/adapted/` holds the cases exactly as the registered test ran them on its four verifiers, remade for the parameter set, hash and byte format of each: `source` is the round (`r1`, `r2`, `r3`), `others` for published cases or `honest` and `official` for valid signatures.

Each file is a JSON list. A record has `scheme`, `check` (what it targets; `id` and `note` in the earlier set) and `expected`, which is `reject` or `accept`. Bytes are hex with a `0x` prefix.

| Scheme | Input fields |
|---|---|
| `LMS`, `HSS` | `publicKey`, `message`, `signature` as in RFC 8554 |
| `Falcon-512 encoded`, `Falcon-1024 encoded` | `publicKey`, `message`, `signature` in the standard byte encoding |
| `Falcon-512`, `Falcon-512 packed`, `ETHFALCON` | `message`, `salt`, `s2` and the key as `h` (512 decimal coefficients) or `ntth` (after six layers of the NTT, as ZKNOX's falcon8 stores it); `s2` and `ntth` are 32 words of sixteen 16-bit coefficients, lowest first; `Falcon-512` records in rounds 1 and 2 also carry the standard bytes |
| `ML-DSA-44` | `publicKey`, `message`, `signature`, `context` |

A verifier passes if it accepts every `accept` record and returns false or reverts on every `reject` record. Skip records for parameters or encodings it does not take. The `Falcon-512 packed` records follow the format of one verifier (ZKNOX's falcon8), not a standard. For ML-DSA, use [Wycheproof](https://github.com/C2SP/wycheproof).

Passing does not show that a verifier is correct: the vectors cover the checks we listed, and single edits exist that they miss.

## Main result: a test registered in advance

`PROTOCOL.md` was public (commit `72b5a7b`) before any mutant of these four verifiers was run. The vectors did not change after that. Its section "Deviations" lists what went differently.

| | Atlas LMS | ColdAI LMS | QuantumAccount Falcon | Tetration Falcon | Total |
|---|---:|---:|---:|---:|---:|
| Mutants that compile | 245 | 234 | 88 | 64 | 631 |
| Survive the valid vectors | 50 | 33 | 13 | 19 | 115 |
| can change an answer | 24 | 13 | 9 | 9 | 55 |
| caught by failing vectors of others | 4 | – | 0 | – | 4 |
| caught by the repository's own tests | – | – | 0 | 2 | 2 |
| caught by a blind fuzzer, mean of 10 runs | 9.2 | 4.0 | 1.0 | 2.0 | 16.2 |
| caught by a fuzzer that knows the fields, mean of 10 runs | 15.5 | 9.4 | 0.1 | 0.2 | 25.2 |
| caught by Medusa, one hour (run after the results were known) | 16 | 10 | 1 | 3 | 30 |
| caught by round 1 | 15 | 9 | 3 | 7 | 34 |
| caught by rounds 1 and 2 | 15 | 10 | 6 | 7 | 38 |
| **caught by rounds 1, 2 and 3** | **15** | **13** | **6** | **7** | **41 (75%)** |

Three of the 41 catches (two on Tetration, one on QuantumAccount) are edits that repair the original: it refuses a valid signature whose norm is exactly on the bound, the edited code accepts it. The registered rule counts any changed answer. Without them the vectors catch 38 of 55 (69%), or 38 of 52 if these edits leave both counts (73%).

Three language models (Claude Fable, GPT Astra, Gemini) judged which survivors can change an answer; all answers are in `results/holdout_judge.csv`. Of the 55, 46 are shown by an input that some detector found. For the other nine, `results/holdout_witness.csv` names an input written after reading the edit. `results/holdout_excluded.csv` gives an argument for each of the 60 survivors left out; no person has checked them yet. On Atlas the vectors do no better than the fuzzer that knows the fields.

Medusa is a coverage-guided fuzzer. It ran on these 55 mutants only, once, for one hour per verifier. It catches 25 of the 41 that the vectors catch and five edits to Atlas's verifier that they miss; the other fuzzers find those five too. Vectors and fuzzers together catch 46. On the two Falcon verifiers it made few calls (12,410 and 1,985), because each call runs the original and nine mutants.

Two more generators were written after the results were known, so their scores are fitted. A fuzzer that makes its own Falcon keys and aims at the norm bound catches 3.2 of 9 mutants of QuantumAccount and 7.0 of 9 of Tetration on average, 12 of 18 in its ten runs together (the vectors: 13). With it the four fuzzers together also reach 41 of the 55, though not the same ones; vectors and fuzzers together catch 49. A generator that signs under every pair of type codes for Atlas's verifier (258 vectors) catches the nine edits there that the 114 vectors miss, because we had remade each check for one parameter set only. If you port the vectors, make each check for every parameter set and with a wrong code in the key alone, in the signature alone and in both.

The vectors were also run on old versions of public verifiers: they show seven of the eight published faults we found in the histories (`results/real_faults.csv`). They miss a sign fault in Tetration's Falcon. Three of the eight were known before the vectors were written.

## Earlier results

Every single edit of five kinds was made to the decision code of three Solidity verifiers. A fourth, KBryan's for LMS and HSS, was mutated only after rounds 1 and 2 were fixed. `scripts/judged.py` says which surviving mutants can change an answer, and `scripts/auto_tables.py` prints the counts below them.

| | LMS/HSS | ZKNOX falcon8 | SKALE Falcon | KBryan |
|---|---:|---:|---:|---:|
| Mutants that compile | 515 | 307 | 296 | 458 |
| Survive the valid vectors | 136 | 66 | 96 | 113 |
| can change an answer | 40 | 30 | 55 | 36 |
| caught by failing vectors of others | 11 | 0 | 14 | 9 |
| caught by a blind fuzzer, mean of 10 runs | 10.4 | 4.0 | 10.6 | 8.4 |
| caught by a fuzzer that knows the fields, mean of 10 runs | 17.1 | 7.8 | 24.6 | 15.7 |
| caught by round 1 | 25 | 22 | **33** | **18** |
| caught by rounds 1 and 2 | 40 | 29 | 44 | **29** |
| caught by rounds 1, 2 and 3 | 40 | 29 | 51 | 36 |

Bold numbers are blind tests: the vectors were fixed before those mutants were run. The others show only what can be caught. In the two blind tests the repositories' own tests catch 29 (SKALE, against 33 for round 1) and 17 (KBryan, against 18). The judgement of which mutants count was made by a Claude model working with the author. `results/trace.csv` maps every vector to its clause and to the mutants it catches.

The expected answers were checked on Cisco's `hash-sigs` and on the reference code of the Falcon submission: 96 of the 114 vectors fit one of them, and all 96 agree (`results/cref_check.csv`).

## Run it again

Needs Python 3.10 or later with numpy, [Foundry](https://github.com/foundry-rs/foundry), git, curl, and OpenSSL 3.5 for ML-DSA. `halmos` 0.3.3 is needed only for `auto_halmos.py`.

    ./fetch.sh
    python scripts/check_vectors.py            # writes round 1 again and checks each answer with the Python models
    python scripts/check_vectors_2.py          # round 2
    python scripts/check_vectors_3.py          # round 3
    python scripts/falcon_oracle.py            # Falcon answers against decoders transcribed from the reference C code
    python scripts/auto_mutants.py lms         # or fndsa, falcon8, kbryan: valid and existing failing vectors on every mutant
    python scripts/auto_mutants.py lms --checks            # round 1 on the survivors
    python scripts/auto_mutants.py lms --checks --round2
    python scripts/auto_fuzz.py lms blind                  # or fields: ten runs of a fuzzer on the survivors
    python scripts/auto_mutants.py lms --acvp              # NIST's ACVP cases
    python scripts/auto_mutants.py lms --atlas             # the Atlas wallet's LMS cases
    python scripts/auto_suite.py lms                       # the repository's own tests
    python scripts/judged.py && python scripts/auto_tables.py    # the tables
    python scripts/holdout.py atlas mutants    # registered test: atlas, coldai, quantum or tetration; then blind and fields
    python scripts/holdout_suite.py            # the repositories' own tests
    python scripts/holdout_witness.py          # inputs for the nine mutants no detector shows
    python scripts/holdout_excluded.py         # arguments for the 60 left out
    python scripts/holdout_medusa.py atlas 3600 5    # needs Medusa 1.5.1 and solc 0.8.30 (as solc-real.exe) in tools/medusa
    python scripts/holdout_medusa_summary.py   # what Medusa finds, against the others
    python scripts/holdout_ownkey.py quantum   # or tetration: the fuzzer with its own Falcon keys
    python scripts/lms_codes.py                # the type-code generator for Atlas's verifier
    python scripts/holdout_together.py         # all detectors together
    python scripts/holdout_lines.py            # per source line, and without one verifier at a time
    python scripts/holdout_summary.py          # the first table above
    python scripts/cref_check.py                           # reference code in C; needs `ziglang` from PyPI in tools/zig-env

`PQ_TOOLS`, `FORGE` and `HALMOS` set the tool folder and the programs. `MUTANT_WORKERS` sets the number of parallel forge runs (default 2). The scripts were written and run on Windows with Git Bash. From an empty folder, `fetch.sh` followed by `holdout.py coldai mutants` gave the same file as `results/holdout_coldai.csv`; the other three registered targets were checked there on the original code only.

`holdout_judge.py` calls the command line programs of the three models and needs an account for each. `real_faults.py` needs full clones of the verifiers under `tools/src/history`.

The `census_*.py` scripts run the vectors on other public verifiers. They expect work copies prepared under `tools/build/census`, so they show the method and do not run after `fetch.sh` alone.

## Third-party code

No verifier is copied here. `fetch.sh` clones SKALE's `lms-solidity`, `mldsa-solidity` and `fndsa-solidity`, ZKNOX's `ETHFALCON` KBryan's `post-quantum-agent-authority`, Atlas's `atlas-omni-wallet`, ColdAI's `quantum-safe-hbar`, Cointrol's `QuantumAccount` and Tetration's `falcon-solidity` at fixed commits, and downloads test files of NIST's ACVP server, Wycheproof, Botan and Atlas, each under its own license. All mutants are edits to local copies. `falcon_signer.py` makes test keys only; it is not safe for real ones.
