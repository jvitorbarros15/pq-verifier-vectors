# Negative and boundary test vectors for LMS, HSS and Falcon

Vectors, scripts and raw results for the paper "Negative and Boundary Test Vectors for LMS, HSS and Falcon: What Valid Signatures Miss in Ethereum Verifiers" by João Vitor Barros da Silva. Draft: numbers and files may change until the paper is out. MIT license.

A verifier that accepts every valid signature can still accept an invalid one. These vectors target the checks in RFC 8554, SP 800-208 and the Falcon v1.2 specification.

## Use the vectors

| File | Records | Contents |
|---|---:|---|
| `vectors/check_vectors.json` | 69 | round 1, written from the checks of the standards |
| `vectors/check_vectors_2.json` | 35 | round 2, written after reading which mutants survived |
| `vectors/check_vectors_3.json` | 4 | round 3, written after a test on a fourth verifier |
| `vectors/negative_vectors.json` | 20 | earlier set: LMS, HSS, Falcon-512, ETHFALCON (Keccak) and ML-DSA-44 |

Each file is a JSON list. A record has `scheme`, `check` (what it targets; `id` and `note` in the earlier set) and `expected`, which is `reject` or `accept`. Bytes are hex with a `0x` prefix.

| Scheme | Input fields |
|---|---|
| `LMS`, `HSS` | `publicKey`, `message`, `signature` as in RFC 8554 |
| `Falcon-512 encoded` | `publicKey`, `message`, `signature` in the standard byte encoding |
| `Falcon-512`, `Falcon-512 packed`, `ETHFALCON` | `message`, `salt`, `s2` and the key as `h` (512 decimal coefficients) or `ntth` (after six layers of the NTT, as ZKNOX's falcon8 stores it); `s2` and `ntth` are 32 words of sixteen 16-bit coefficients, lowest first; `Falcon-512` records in rounds 1 and 2 also carry the standard bytes |
| `ML-DSA-44` | `publicKey`, `message`, `signature`, `context` |

A verifier passes if it accepts every `accept` record and returns false or reverts on every `reject` record. Skip records for parameters or encodings it does not take. The `Falcon-512 packed` records follow the format of one verifier (ZKNOX's falcon8), not a standard. For ML-DSA, use [Wycheproof](https://github.com/C2SP/wycheproof).

Passing does not show that a verifier is correct: the vectors cover the checks we listed, and single edits exist that they miss.

## Main result

Every single edit of five kinds was made to the decision code of three Solidity verifiers. A fourth verifier, KBryan's for LMS and HSS, was mutated only after rounds 1 and 2 were fixed. Counts come from `results/auto_*.csv`: `scripts/auto_summary.py` prints them, `scripts/auto_random.py` the blind changes, `scripts/kbryan_summary.py` the last column. NIST's ACVP cases, which add 3 to the LMS row of existing vectors, are in `results/auto_lms_acvp.csv`.

| | LMS/HSS | SKALE Falcon | ZKNOX falcon8 | All three | KBryan |
|---|---:|---:|---:|---:|---:|
| Mutants that compile | 515 | 296 | 307 | 1,118 | 458 |
| Survive the valid vectors | 136 | 96 | 66 | 298 | 113 |
| caught by failing vectors that already existed | 12 | 14 | 2 | 28 | 9 |
| caught by blind changes to valid signatures | 9 | 13 | 4 | 26 | 10 |
| caught by round 1 | 25 | 33 | 22 | 80 | 18 |
| caught by rounds 1 and 2 | 40 | 44 | 29 | 113 | 29 |

Round 1 is a blind test on SKALE's Falcon library, and rounds 1 and 2 are on KBryan's verifier. There, 77 of the 113 survivors were judged equivalent or redundant, and round 3 catches the seven others that rounds 1 and 2 miss. Of the 298, 122 were judged equivalent or redundant by one person reading the code; only two of those are proved.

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
    python scripts/auto_mutants.py lms --random            # blind changes
    python scripts/auto_mutants.py lms --acvp              # NIST's ACVP cases
    python scripts/auto_mutants.py lms --atlas             # the Atlas wallet's LMS cases
    python scripts/auto_suite.py lms                       # the repository's own tests

`PQ_TOOLS`, `FORGE` and `HALMOS` set the tool folder and the programs. `MUTANT_WORKERS` sets the number of parallel forge runs (default 2). The scripts were written and run on Windows with Git Bash. `fetch.sh` has been checked for its commits, file hashes and copies, but not run from an empty folder yet.

The `census_*.py` scripts run the vectors on other public verifiers. They expect work copies prepared under `tools/build/census`, so they show the method and do not run after `fetch.sh` alone.

## Third-party code

No verifier is copied here. `fetch.sh` clones SKALE's `lms-solidity`, `mldsa-solidity` and `fndsa-solidity`, ZKNOX's `ETHFALCON` and KBryan's `post-quantum-agent-authority` at fixed commits, and downloads test files of NIST's ACVP server, Wycheproof, Botan and Atlas, each under its own license. All mutants are edits to local copies. `falcon_signer.py` makes test keys only; it is not safe for real ones.
