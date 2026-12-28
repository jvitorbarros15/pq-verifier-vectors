"""Runs the 86 Falcon-512 vectors of skalenetwork/fndsa-solidity 54a14f2 on ZKNOX's falcon8 and our nine mutants of it.

falcon8 takes unpacked input, so each vector is decoded first. One that the decoder refuses (header,
padding, truncation, coefficient encoding) never reaches the verifier and cannot tell a mutant apart.
Usage: python skale_falcon_vectors.py
"""
from config import TOOLS
import csv
import json
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import falcon_mutants as F
from falcon_signer import _words, onchain_key

SRC = TOOLS / "src/census-ext/fndsa-solidity/test/vectors/falcon.json"
WORK = TOOLS / "build/mutants_falcon_skale"
TEST = F.TESTS.split("    function test_vectors")[0] + """    function test_skale() public {
        string memory j = vm.readFile("test/skale.json");
        uint256 n = vm.parseJsonUint(j, ".n");
        for (uint256 k; k < n; k++) {
            string memory p = string.concat(".c", vm.toString(k));
            emit log_named_string(string.concat("RESULT ", vm.toString(k)), this.ok(j, p) ? "accepts" : "rejects");
        }
    }
    function ok(string memory j, string memory p) external view returns (bool) { return _ok(j, p); }
}
"""


def decode_sig(sig, n=512):
    if sig[0] != 0x39 or len(sig) < 42:
        return None
    bits = "".join(format(b, "08b") for b in sig[41:])
    i, out = 0, []
    while len(out) < n:
        if i + 9 > len(bits):
            return None
        neg, low = bits[i] == "1", int(bits[i + 1:i + 8], 2)
        end = bits.find("1", i + 8)
        if end < 0 or end - i - 8 > 15:
            return None
        v = low + 128 * (end - i - 8)
        if neg and v == 0:
            return None
        out.append(-v if neg else v)
        i = end + 1
    if "1" in bits[i:] or len(sig) != 666 and len(bits) - i > 7:
        return None
    return [x % F.Q for x in out]


def decode_key(pk, n=512):
    bits = "".join(format(b, "08b") for b in pk[1:])
    h = [int(bits[14 * i:14 * i + 14], 2) for i in range(n)]
    return h if pk[0] == 9 and len(pk) == 897 and max(h) < F.Q else None


def run(m):
    mid, old, new = m
    d = WORK / mid
    shutil.copytree(F.BASE, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache"))
    s = (F.BASE / F.CORE).read_text()
    for o, n in old if isinstance(old, list) else [(old, new)] if old else []:
        assert s.count(o) == 1, mid
        s = s.replace(o, n)
    (d / F.CORE).write_text(s)
    (d / "test/Skale.t.sol").write_text(TEST)
    (d / "test/skale.json").write_text(DOC)
    _, log = F.run([F.FORGE, "test", "--threads", "1", "--match-test", "test_skale", "--gas-limit", "1000000000000", "-vv"], d, 270)
    got = [o == "accepts" for _, o in re.findall(r"RESULT (\d+): (\w+)", log)]
    return mid, got if len(got) == len(CASES) else log[-1500:]


u = lambda b: [hex(int.from_bytes(b[i:i + 32], "big")) for i in range(0, len(b), 32)]
CASES, refused = [], []
for v in json.loads(SRC.read_text())["vectors"]:
    if v["logn"] == 9:
        pk, sig = bytes.fromhex(v["pk"][2:]), bytes.fromhex(v["sig"][2:])
        s2, h = decode_sig(sig), decode_key(pk)
        if s2 and h:
            CASES.append((v["tag"], v["valid"], dict(msg=v["msg"], salt="0x" + sig[1:41].hex(), s2=u(_words(s2)), ntth=u(onchain_key(h)))))
        else:
            refused.append((v["tag"], v["valid"]))
DOC = json.dumps(dict(n=len(CASES), **{f"c{i}": c[2] for i, c in enumerate(CASES)}))

if __name__ == "__main__":
    from collections import Counter
    print("refused by the decoder:", dict(Counter(refused)))
    print("run on the verifier:   ", dict(Counter(c[:2] for c in CASES)))
    muts = [(m[0], m[2], m[3]) for m in F.MUTANTS + F.MUTANTS_P3[1:]]
    rows = []
    with ThreadPoolExecutor(2) as ex:
        for mid, got in ex.map(run, muts):
            if isinstance(got, str):
                print(mid, "FAILED", got)
                continue
            wrong = [c[0] for c, g in zip(CASES, got) if g != c[1]]
            row = dict(mutant=mid, run=len(got), wrong=len(wrong), wrong_tags=" ".join(sorted(set(wrong))))
            rows.append(row)
            print(row, flush=True)
    with open(F.HERE / "results/skale_falcon_vectors.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["mutant", "run", "wrong", "wrong_tags"])
        w.writeheader()
        w.writerows(rows)
