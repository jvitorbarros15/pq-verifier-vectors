#!/usr/bin/env bash
# Clones the verifiers under test at fixed commits into tools/src and makes the three base copies the scripts edit.
set -euo pipefail
cd "$(dirname "$0")"
src=${PQ_TOOLS:-tools}/src
get() {
  [ -d "$src/$1/.git" ] || git clone --quiet -c core.autocrlf=false "https://github.com/$2" "$src/$1"
  git -C "$src/$1" checkout --quiet "$3"
  git -C "$src/$1" submodule update --quiet --init
}
raw() { mkdir -p "$(dirname "$src/$1")"; [ -f "$src/$1" ] || curl -fsSL "https://raw.githubusercontent.com/$2" -o "$src/$1"; echo "$3  $src/$1" | sha256sum -c -; }

get lms skalenetwork/lms-solidity a83e0d6
get skale skalenetwork/mldsa-solidity 088fee2
get falcon8 ZKNoxHQ/ETHFALCON 78e591f
get census-ext/fndsa-solidity skalenetwork/fndsa-solidity 54a14f2
get census-ext/post-quantum-agent-authority KBryan/post-quantum-agent-authority 3744fc8
get census-ext/atlas-omni-wallet Atlas3DSS/atlas-omni-wallet bf6cdfb  # also holds the copy of hash-sigs that cref_check.py builds
get census-ext/quantum-safe-hbar ColdAI-org/quantum-safe-hbar 98e0c6d
get census-ext/QuantumAccount Cointrol-Limited/QuantumAccount b3aa4ae
get census-ext/falcon-solidity Tetration-Lab/falcon-solidity cd7957d

for f in LMS-sigVer-1.0:298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd LMS-sigVer-SP800-208:015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf; do
  raw "acvp-lms/${f%%:*}.json" "usnistgov/ACVP-Server/3adf083/gen-val/json-files/${f%%:*}/internalProjection.json" "${f##*:}"
done
for f in 44:f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e 65:1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034 87:54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14; do
  raw "wycheproof/mldsa_${f%%:*}_verify_test.json" "C2SP/wycheproof/cb2308f/testvectors_v1/mldsa_${f%%:*}_verify_test.json" "${f##*:}"
done
raw botan/hss_lms_invalid.vec randombit/botan/eef647f/src/tests/data/pubkey/hss_lms_invalid.vec 2e27060a58900e337183190cea32bdd8fc8050ff96816f0da6169c449af3e42f
raw census-ext/atlas-omni-wallet/torture/onchain_verify/results/onchain_verify.json Atlas3DSS/atlas-omni-wallet/bf6cdfb/torture/onchain_verify/results/onchain_verify.json bede42cc94812088caa8767bb0ae7c3a86279f2a651d34a340f9bef75bc51f91

mkdir -p lms_base falcon_base/test mldsa_base/test
cp -r "$src"/lms/{LICENSE,foundry.toml,remappings.txt,lib,py,src,test} lms_base/
cp -r "$src"/falcon8/{LICENSE.txt,foundry.toml,lib,src} falcon_base/
cp "$src"/falcon8/test/{f1600_170.hex,f1600_zknox.hex,falcon512_vectors.json,falcon8.t.sol} falcon_base/test/
cp -r "$src"/skale/{LICENSE,foundry.toml,remappings.txt,src} mldsa_base/
cp -r "$src"/skale/test/{MLDSA.t.sol,mldsa} mldsa_base/test/
