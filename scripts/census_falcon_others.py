"""Runs the Falcon-512 negative cases against four verifiers in other repositories.

  skalenetwork/fndsa-solidity 54a14f2       standard encoding
  partylikeits1983/falcon512-sol 7d7739d    packed s2 and transformed key; core taken from ZKNOX ETHFALCON
  Cointrol-Limited/QuantumAccount b3aa4ae   raw 16-bit s2, 32-byte messages only
  Tetration-Lab/falcon-solidity cd7957d     Keccak-256 hash to point, so its cases are signed for it here
Each target also gets an honest signature, that signature with another message and another key, and format probes.
salt_shift moves one salt byte into the message, the case ZKNOX published as CVETH-2025-080201.
Usage: python census_falcon_others.py
"""
from config import ROOT, TOOLS
import csv
import json
import random
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np

import falcon_mutants as F
from falcon_encoding import bits_to_bytes, compress

FS, Q, HERE = F.FS, F.Q, ROOT
EXT = TOOLS / "src/census-ext"
WORK = TOOLS / "build/census/falcon_others"
FORGE_STD = TOOLS / "src/skale/lib/forge-std"
BOUND = 34034726
HEAD = "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\nimport {Test} from \"forge-std/Test.sol\";\nimport {console2} from \"forge-std/console2.sol\";\n"
LOOP = """
contract CensusTest is %s {
    H h;
    function setUp() public %s { h = new H(%s); }
    function test_census() public {
        string memory j = vm.readFile("test/census.json");
        string[] memory ids = vm.parseJsonStringArray(j, ".ids");
        for (uint256 i; i < ids.length; ++i) {
            string memory p = string.concat(".c", vm.toString(i));
            string memory r = "reverts";
            try h.run(%s) returns (bool ok) { r = ok ? "accepts" : "rejects"; } catch {}
            console2.log(string.concat("RESULT ", ids[i], " ", r));
        }
    }
}
"""
B = lambda k: f'vm.parseJsonBytes(j, string.concat(p, ".{k}"))'
U = lambda k: f'vm.parseJsonUintArray(j, string.concat(p, ".{k}"))'
hx = lambda b: "0x" + bytes(b).hex()


def keccak(data):
    M, rc, r = 2**64 - 1, 1, [0] * 25
    data = bytearray(data) + b"\x01"
    data += bytes(-len(data) % 136)
    data[-1] |= 0x80
    rol = lambda x, k: ((x << k) | (x >> (64 - k))) & M if k else x
    for o in range(0, len(data), 136):
        for i in range(17):
            r[i] ^= int.from_bytes(data[o + 8 * i:o + 8 * i + 8], "little")
        lfsr = 1
        for _ in range(24):
            c = [r[x] ^ r[x + 5] ^ r[x + 10] ^ r[x + 15] ^ r[x + 20] for x in range(5)]
            r = [v ^ c[(i % 5 - 1) % 5] ^ rol(c[(i % 5 + 1) % 5], 1) for i, v in enumerate(r)]
            x, y, cur = 1, 0, r[1]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                r[x + 5 * y], cur = rol(cur, (t + 1) * (t + 2) // 2 % 64), r[x + 5 * y]
            r = [r[i] ^ (~r[i // 5 * 5 + (i + 1) % 5] & M & r[i // 5 * 5 + (i + 2) % 5]) for i in range(25)]
            for k in range(7):
                if lfsr & 1:
                    r[0] ^= 1 << (2**k - 1)
                lfsr = (lfsr << 1) ^ (0x171 if lfsr >> 7 else 0)
    return b"".join(v.to_bytes(8, "little") for v in r[:4])


def ethfalcon_stream(salt, msg):
    """Candidates of ZKNOX's Keccak variant: a counter after the Keccak-256 of salt || message."""
    state, i = keccak(salt + msg), 0
    while True:
        t = keccak(state + i.to_bytes(8, "big"))
        yield from (int.from_bytes(t[k:k + 2], "big") for k in range(0, 32, 2))
        i += 1


def tetration_stream(salt, msg):
    t = keccak(msg + salt)
    while True:
        yield from (int.from_bytes(t[k:k + 2], "big") for k in range(0, 32, 2))
        t = keccak(t)


def point(stream, salt, msg, limit=5 * Q - 1, n=512):
    out = []
    for x in stream(salt, msg):
        if x <= limit:
            out.append(x % Q)
            if len(out) == n:
                return out


def hits(stream, salt, msg, n=512):
    got = 0
    for x in stream(salt, msg):
        if x == 5 * Q:
            return True
        got += x < 5 * Q
        if got == n:
            return False


def keccak_cases(stream, a, b, msg, evil):
    """(id, message, salt, s2 mod q, h): controls and vectors, signed for a hash that reads this stream."""
    keep = FS.hash_to_point
    try:
        FS.hash_to_point = lambda n, salt, m: point(stream, salt, m)
        sig = a.sign(msg)
        ts, t2 = sig[:40], unpack(sig)
        ev, inv, mul = F.ring(512)
        hinv = inv @ np.array([pow(int(x), -1, Q) for x in ev @ (np.array(a.h) % Q) % Q]) % Q
        cancel = [int(x) for x in mul(point(stream, ts, evil), hinv)]
        wt, wrap = small_wrap(a.h, evil)
        rng = random.Random(5)
        s5 = next(s for s in iter(lambda: rng.randbytes(40), None) if hits(stream, s, evil))
        FS.hash_to_point = lambda n, salt, m: point(stream, salt, m, 5 * Q)
        kept = unpack(a.sign(evil, s5))
    finally:
        FS.hash_to_point = keep
    plus = [x + Q if i == next(k for k, v in enumerate(t2) if 0 < v < 1000) else x for i, x in enumerate(t2)]
    shift = (msg + ts[:1], ts[1:]) if stream is tetration_stream else (ts[39:] + msg, ts[:39])
    return [("control_valid", msg, ts, t2, a.h), ("other_message", evil, ts, t2, a.h), ("other_key", msg, ts, t2, b.h),
            ("norm_wrap32", evil, wt, wrap, a.h), ("s2_norm_dropped", evil, ts, cancel, a.h),
            ("reject_5q", evil, s5, kept, a.h), ("salt_shift", *shift, t2, a.h), ("probe_field_plus_q", msg, ts, plus, a.h)]


fields = lambda words: [w >> (16 * i) & 0xFFFF for w in words for i in range(16)]
words = lambda f: [sum(int(x) << (16 * i) for i, x in enumerate(f[j:j + 16])) for j in range(0, len(f), 16)]
unpack = lambda sig: fields([int.from_bytes(sig[i:i + 32], "big") for i in range(40, len(sig), 32)])


def make():
    """(id, message, salt, s2 mod q, h) for the shared cases."""
    a, b = FS.FalconSigner(512, bytes(32)), FS.FalconSigner(512, b"\x01" * 32)
    msg, evil = b"pay the owner".ljust(32, b"\0"), b"pay the attacker".ljust(32, b"\0")
    sig = a.sign(msg)
    salt, s2 = sig[:40], unpack(sig)
    cases = [("control_valid", msg, salt, s2, a.h), ("other_message", evil, salt, s2, a.h), ("other_key", msg, salt, s2, b.h)]
    for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()):
        if v["scheme"] == "Falcon-512":
            w = [int(x, 16) if isinstance(x, str) else x for x in v["s2"]]
            cases.append((v["id"], bytes.fromhex(v["message"][2:]), bytes.fromhex(v["salt"][2:]), fields(w), a.h))
    return a, b, cases, evil


def small_wrap(h, evil):
    """norm_wrap32 with |s2| = 2047 throughout, so the standard encoding can carry it."""
    rng, mul = random.Random(2047), F.ring(512)[2]
    salt = rng.randbytes(40)
    point = FS.hash_to_point(512, salt, evil)
    for _ in range(5000):
        s2 = [rng.choice((2047, Q - 2047)) for _ in range(512)]
        if 0 <= F.norm(s2, h, point, mul) - (2 << 32) <= BOUND:
            return salt, s2
    raise SystemExit("no small wrap")


def project(name, files, toml, test, cases, ids):
    d = WORK / name
    for src, dst in files:
        (d / dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(EXT / src, d / dst)
        if dst.endswith("Falcon512Verifier.t.sol"):
            (d / dst).write_text((d / dst).read_text(encoding="utf-8").replace("function setUp() public {", "function setUp() public virtual {"), encoding="utf-8")
    if not (d / "lib/forge-std").exists():
        shutil.copytree(FORGE_STD, d / "lib/forge-std")
    (d / "foundry.toml").write_text('[profile.default]\nremappings = ["forge-std/=lib/forge-std/src/"]\n'
                                    'fs_permissions = [{ access = "read", path = "./test" }]\n' + toml)
    (d / "test").mkdir(exist_ok=True)
    (d / "test/Census.t.sol").write_text(test)
    (d / "test/census.json").write_text(json.dumps(dict(ids=ids, **{f"c{i}": c for i, c in enumerate(cases)})))
    p = subprocess.run([F.FORGE, "test", "--threads", "1", "--match-path", "test/Census.t.sol", "--gas-limit", "1000000000000",
                        "--memory-limit", "2000000000", "-vv"], cwd=d, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=270)
    log = p.stdout + p.stderr
    (HERE / f"results/census_falcon_{name}.log").write_text(log, encoding="utf-8")
    got = re.findall(r"RESULT (\S+) (\S+)", log)
    return name, got if len(got) == len(ids) else log[-1800:]


def main():
    a, b, cases, evil = make()
    pk = lambda h: b"\x09" + bits_to_bytes("".join(format(int(x), "014b") for x in h))
    cen = lambda s2: [x - Q if x > Q // 2 else x for x in s2]
    std = lambda salt, s2: b"\x39" + salt + compress(cen(s2))
    raw = lambda f: b"".join(int(x).to_bytes(2, "big") for x in f)
    _, msg, salt, s2, h = cases[0]
    plus_q = [x + Q if i == next(k for k, v in enumerate(s2) if 0 < v < 1000) else x for i, x in enumerate(s2)]
    jobs = []

    ws, wrap = small_wrap(a.h, evil)
    sk = [c for c in cases if len(c[2]) == 40 and max(map(abs, cen(c[3]))) <= 2047] + [("norm_wrap32", evil, ws, wrap, a.h)]
    doc = [dict(pk=hx(pk(c[4])), m=hx(c[1]), s=hx(std(c[2], c[3]))) for c in sk] + [
        dict(pk=hx(pk(h)), m=hx(msg), s=hx(std(salt, s2) + b"\0"))]
    jobs.append(("skale_fndsa", [(f"fndsa-solidity/src/{f}.sol", f"src/{f}.sol") for f in ("FNDSA", "FNDSAKeccak")],
                 'solc_version = "0.8.37"\noptimizer = true\nvia_ir = true\n',
                 HEAD + 'import {FNDSA} from "../src/FNDSA.sol";\ncontract H { function run(bytes memory pk, bytes memory m, bytes memory s) external pure returns (bool) '
                 "{ return FNDSA.verify(pk, m, s); } }" + LOOP % ("Test", "", "", f"{B('pk')}, {B('m')}, {B('s')}"),
                 doc, [c[0] for c in sk] + ["probe_trailing_byte"]))

    qa = [c for c in cases if len(c[1]) == 32]
    doc = [dict(pk=hx(b"\x09\x01" + raw(c[4])), m=hx(c[1]), s=hx(c[2] + raw(c[3]))) for c in qa] + [
        dict(pk=hx(b"\x09\x01" + raw(h)), m=hx(msg), s=hx(salt + raw(s2) + b"\0")),
        dict(pk=hx(b"\x09\x01" + raw(h)), m=hx(msg), s=hx(salt + raw(plus_q)))]
    qf = ["Falcon512", "FalconConstants", "FalconHelperFunctions", "ZKNOX_shake"]
    jobs.append(("quantumaccount", [(f"QuantumAccount/src/{f}.sol", f"src/{f}.sol") for f in qf], "",
                 HEAD + 'import {Falcon} from "../src/Falcon512.sol";\ncontract H { Falcon f = new Falcon(); function run(bytes calldata pk, bytes calldata m, bytes calldata s) '
                 "external view returns (bool) { return f.verifySignature(s, bytes32(m), f.loadPublicKey(pk)); } }"
                 + LOOP % ("Test", "", "", f"{B('pk')}, {B('m')}, {B('s')}"),
                 doc, [c[0] for c in qa] + ["probe_trailing_byte", "probe_field_plus_q"]))

    doc = [dict(m=hx(c[1]), t=hx(c[2]), s=[hex(x) for x in words(c[3])], h=[hex(int(x)) for x in c[4]]) for c in cases] + [
        dict(m=hx(msg), t=hx(salt), s=[hex(x) for x in words(plus_q)], h=[hex(int(x)) for x in h])]
    pf = [f"src/{p.name}" for p in (EXT / "falcon512-sol/src").glob("*.sol")] + ["test/Falcon512Verifier.t.sol", "test/fixtures/f1600_resident.hex"]
    jobs.append(("falcon512_sol", [(f"falcon512-sol/{f}", f) for f in pf],
                 'solc_version = "0.8.36"\nevm_version = "shanghai"\noptimizer = true\noptimizer_runs = 1000000\nvia_ir = true\nffi = true\n',
                 HEAD + 'import {Falcon512Verifier} from "../src/Falcon512Verifier.sol";\nimport {Falcon512VerifierTest as Base} from "./Falcon512Verifier.t.sol";\nimport "../src/FalconUtils.sol";\n'
                 "contract H { Falcon512Verifier f; constructor(address a) { f = Falcon512Verifier(a); } function run(bytes calldata m, bytes calldata t, uint256[] calldata s, "
                 "uint256[] calldata k) external view returns (bool) { return f.verifyPrepared(m, t, s, k); } }"
                 + LOOP % ("Base", "override", "address(new Falcon512Verifier(_deployF1600Helper()))",
                           f"{B('m')}, {B('t')}, {U('s')}, _nttPublicKey({U('h')})"),
                 doc, [c[0] for c in cases] + ["probe_field_plus_q"]))

    te = keccak_cases(tetration_stream, a, b, msg, evil)
    doc = [dict(m=hx(c[1]), t=hx(c[2]), s=[hex(int(x)) for x in c[3]], h=[hex(int(x)) for x in c[4]]) for c in te]
    jobs.append(("tetration_falcon", [(f"falcon-solidity/src/{f}.sol", f"src/{f}.sol") for f in ("Falcon", "NTT")], "",
                 HEAD + 'import {Falcon} from "../src/Falcon.sol";\ncontract H { Falcon f = new Falcon(); function run(bytes memory m, bytes memory t, uint256[] memory s, uint256[] memory k) '
                 "external view returns (bool) { int256[] memory c; assembly { c := s } f.verify(m, Falcon.Signature(t, c), k); return true; } }"
                 + LOOP % ("Test", "", "", f"{B('m')}, {B('t')}, {U('s')}, {U('h')}"),
                 doc, [c[0] for c in te]))

    with ThreadPoolExecutor(2) as ex:
        res = list(ex.map(lambda j: project(*j), jobs))
    rows = []
    for name, got in res:
        print("==", name)
        print(got if isinstance(got, str) else "\n".join(f"   {v:22} {o}" for v, o in got))
        if not isinstance(got, str):
            rows += [dict(target=name, vector=v, outcome=o) for v, o in got]
    with open(HERE / "results/census_falcon_others.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    assert keccak(b"").hex().startswith("c5d2460186f7233c927e7db2dcc703c0")
    main()
