"""Mutants made by a script, not by hand, on three verifiers, and which vector sets notice them.

Operators: guard deleted, comparison moved by one or swapped, integer constant plus or minus one, + for -, && for ||.
Sites come from regular expressions over the verification code (hash permutation, NTT and constant tables left out);
a fixed seed picks the sample. A mutant that does not compile, or compiles to the original bytecode, is dropped.
Our vectors were fixed before this script existed.
--checks uses only vectors/check_vectors.json, on the mutants of a finished run that no valid vector rejects; --hand uses it on our
hand-written mutants.
--checks --rejects leaves out the vectors that must be accepted. --random uses failing vectors made without looking at any check: a valid
official vector with one bit flipped, cut, or extended, ten times as many as our own failing vectors for that target. --acvp (lms only) uses NIST's ACVP cases, --atlas (lms, kbryan) those of atlas-omni-wallet.
Usage: python auto_mutants.py lms|fndsa|falcon8|kbryan [--n 60] [--list] [--checks [--round2 | --round3] [--rejects] | --random | --acvp | --atlas] [--hand]
"""
from config import ROOT, TOOLS
import os
import csv
import hashlib
import json
import random
import re
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue

import census_falcon_others as K
import falcon_mutants as F
import lms_mutants as L

HERE = ROOT
ROUND = "_2" if "--round2" in sys.argv else "_3" if "--round3" in sys.argv else ""
WORK = Path(os.environ.get("MUTANT_BUILD", TOOLS / "build/auto_mutants"))
WORKERS = int(os.environ.get("MUTANT_WORKERS", "2"))
SRC = TOOLS / "src"
hx = K.hx

HARNESS = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;
import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
%s
contract Detect is Test {
    H h;
    %s
    function test_detect() public {
        string memory j = vm.readFile("test/vectors/auto.json");
        uint256 n = vm.parseJsonUint(j, ".n");
        bytes memory out = new bytes(n);
        uint256 valid = vm.parseJsonUint(j, ".valid");
        bool dead;
        for (uint256 i; i < n; ++i) {
            if (i == valid && dead) break;
            string memory p = string.concat(".c", vm.toString(i));
            bytes memory c = abi.encodeCall(H.run, (%s));
            (bool ok, bytes memory r) = address(h).staticcall{gas: %d}(c);
            bool yes = ok && r.length == 32 && abi.decode(r, (bool));
            out[i] = yes ? bytes1("1") : ok ? bytes1("0") : bytes1("r");
            if (i < valid && !yes) { dead = true; break; }
        }
        console2.log(string.concat("BITS ", string(out), " END"));
        console2.log(string.concat("CODE ", vm.toString(address(h).codehash)));
    }
}
"""
B, U = K.B, K.U


def lms_target():
    lp, lm, ls, hp, hm, hs = L.vectors()
    case = lambda s, i, ok, hss, p, m, g: (s, i, ok, dict(hss=hss, p=hx(p), m=hx(m), s=hx(g)))
    cs = [case("official", f"lms{i}", True, False, *x) for i, x in enumerate(zip(lp, lm, ls))]
    cs += [case("official", f"hss{i}", True, True, *x) for i, x in enumerate(zip(hp, hm, hs))]
    for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()):
        if v["scheme"] in ("LMS", "HSS"):
            cs.append(("ours", v["id"], False, dict(hss=v["scheme"] == "HSS", p=v["publicKey"], m=v["message"], s=v["signature"])))
    rec, k = {}, 0
    for line in (SRC / "botan/hss_lms_invalid.vec").read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            a, b = (x.strip() for x in line.split("=", 1))
            rec[a] = "0x" + b.lower()
            if a == "InvalidSignature":
                name = ("root_level_only", "unknown_ots_type", "empty", "too_long")[k]
                cs.append(("botan", name, False, dict(hss=True, p=rec["PublicKey"], m=rec["Msg"], s=rec[a])))
                k += 1
    h = ('import {LMS} from "../src/LMS.sol";\ncontract H { function run(bool hss, bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool) '
         "{ return hss ? LMS.verifyHSS(p, m, s) : LMS.verifyLMS(p, m, s); } }")
    return dict(base=HERE / "lms_base", file="src/LMS.sol", lo="Parameter sets", hi="Memory helpers", cases=cs, gas=60_000_000,
                test=HARNESS % (h, "function setUp() public { h = new H(); }", f'vm.parseJsonBool(j, string.concat(p, ".hss")), {B("p")}, {B("m")}, {B("s")}', 60_000_000),
                extra=[])


def fndsa_target():
    d = SRC / "census-ext/fndsa-solidity"
    vs = json.loads((d / "test/vectors/falcon.json").read_text())["vectors"]
    cs = [("skale", f"{v['logn']}:{v['tag']}", v["valid"], dict(p=v["pk"], m=v["msg"], s=v["sig"])) for v in vs]
    a, b, cases, evil = K.make()
    from falcon_encoding import bits_to_bytes, compress
    pk = hx(b"\x09" + bits_to_bytes("".join(format(int(x), "014b") for x in a.h)))
    cen = lambda s2: [x - F.Q if x > F.Q // 2 else x for x in s2]
    std = lambda salt, s2: b"\x39" + salt + compress(cen(s2))
    ws, wrap = K.small_wrap(a.h, evil)
    for mid, m, t, s, _ in cases:
        if mid in ("pad_overwrite", "reject_5q"):
            cs.append(("ours", mid, False, dict(p=pk, m=hx(m), s=hx(std(t, s)))))
    cs.append(("ours", "norm_wrap32", False, dict(p=pk, m=hx(evil), s=hx(std(ws, wrap)))))
    _, m, t, s, _ = cases[0]
    cs.append(("control", "honest", True, dict(p=pk, m=hx(m), s=hx(std(t, s)))))
    h = ('import {FNDSA} from "../src/FNDSA.sol";\ncontract H { function run(bytes calldata p, bytes calldata m, bytes calldata s) external pure returns (bool) '
         "{ return FNDSA.verify(p, m, s); } }")
    return dict(base=d, file="src/FNDSA.sol", lo="library FNDSA", hi="Arithmetic in Z_q", cases=cs, forge_std=True,
                test=HARNESS % (h, "function setUp() public { h = new H(); }", f"{B('p')}, {B('m')}, {B('s')}", 200_000_000), extra=[])


def falcon8_target():
    import skale_falcon_vectors as S
    kat = json.loads((F.BASE / "test/falcon512_vectors.json").read_text())["kat"]
    cs = [("official", f"kat{i}", True, dict(m=k["msg"], t=k["salt"], s=k["s2"], h=k["ntth"])) for i, k in enumerate(kat)]
    cs += [("skale", tag, ok, dict(m=c["msg"], t=c["salt"], s=c["s2"], h=c["ntth"])) for tag, ok, c in S.CASES]
    for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()):
        if v["scheme"] == "Falcon-512":
            cs.append(("ours", v["id"], False, dict(m=v["message"], t=v["salt"], s=v["s2"], h=v["ntth"])))
    h = ('import "../src/ZKNOX_falcon8.sol";\ncontract H { ZKNOX_falcon8 f; constructor(address a) { f = new ZKNOX_falcon8(a); } function run(bytes calldata m, bytes calldata t, '
         "uint256[] calldata s, uint256[] calldata k) external view returns (bool) { return f.verify(m, t, s, k); } }")
    setup = """function setUp() public {
        string[] memory c = new string[](2);
        c[0] = "cat";
        c[1] = "test/f1600_zknox.hex";
        bytes memory rt = vm.ffi(c);
        bytes memory init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
        address a;
        assembly { a := create(0, add(init, 32), mload(init)) }
        h = new H(a);
    }"""
    test = HARNESS % (h, setup, f"{B('m')}, {B('t')}, {U('s')}, {U('h')}", 60_000_000)
    test = test.replace("address(h).codehash", "address(uint160(uint256(vm.load(address(h), 0)))).codehash")
    return dict(base=F.BASE, file="src/ZKNOX_falcon_core8.sol", lo="function _permuteState", hi=None, cases=cs, test=test, extra=["src/ZKNOX_falcon8.sol"])


def kbryan_target():
    """KBryan/post-quantum-agent-authority 3744fc8, not mutated or used for any vector before rounds 1 and 2 were frozen.
    verifySingleLevel is left out: it only wraps verifyHss, and the harness calls verifyHss."""
    t = lms_target()
    small = lambda c: int(c[3]["p"][10:18] if c[3]["hss"] else c[3]["p"][2:10], 16) >= 10     # a 24-byte set, which this verifier does not take
    t["cases"] = [c for c in t["cases"] if not (c[2] and small(c))]
    d = WORK / "kbryan_base"
    (d / "src").mkdir(parents=True, exist_ok=True)
    shutil.copy(SRC / "census-ext/post-quantum-agent-authority/contracts/src/LmsVerifier.sol", d / "src/LmsVerifier.sol")
    (d / "foundry.toml").write_text('[profile.default]\nsolc_version = "0.8.30"\nevm_version = "osaka"\noptimizer = true\noptimizer_runs = 10000\nvia_ir = true\n'
                                    'fs_permissions = [{ access = "read", path = "./test/vectors" }]\n')
    h = ('import {LmsVerifier} from "../src/LmsVerifier.sol";\ncontract H { function run(bool hss, bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool ok) '
         "{ if (hss) (ok,) = LmsVerifier.verifyHss(p, s, m); else (ok,) = this.one(abi.encodePacked(uint32(1), p), abi.encodePacked(uint32(0), s), m); } "
         "function one(bytes calldata p, bytes calldata s, bytes calldata m) external view returns (bool, uint256) { return LmsVerifier.verifyHss(p, s, m); } }")
    return dict(t, base=d, file="src/LmsVerifier.sol", lo="library LmsVerifier", hi=None, skip=("function verifySingleLevel", "/// @dev One HSS level"), forge_std=True,
                test=HARNESS % (h, "function setUp() public { h = new H(); }", f'vm.parseJsonBool(j, string.concat(p, ".hss")), {B("p")}, {B("m")}, {B("s")}', 60_000_000))


def checks(name):
    """The per-check vectors in the input form of a target."""
    out = []
    for v in json.loads((HERE / f"vectors/check_vectors{ROUND}.json").read_text()):
        s, hss = v["scheme"], v["scheme"] == "HSS"
        if name in ("lms", "kbryan") and s in ("LMS", "HSS"):
            c = dict(hss=hss, p=v["publicKey"], m=v["message"], s=v["signature"])
        elif name == "fndsa" and s in ("Falcon-512", "Falcon-512 encoded", "Falcon-1024 encoded"):
            c = dict(p=v["publicKey"], m=v["message"], s=v["signature"])
        elif name == "falcon8" and s in ("Falcon-512", "Falcon-512 packed"):
            c = dict(m=v["message"], t=v["salt"], s=v["s2"], h=v["ntth"])
        else:
            continue
        out.append(("checks", v["check"].replace(" ", "_"), v["expected"] == "accept", c))
    return out


def randoms(name, valid):
    """Failing vectors made blindly from the valid official ones: a third each of one flipped bit, cut, and extended inputs."""
    rng, out = random.Random(2027), []
    for k in range({"lms": 470, "fndsa": 380, "falcon8": 210, "kbryan": 470}[name]):
        c = dict(valid[rng.randrange(len(valid))][3])
        f = rng.choice([x for x in c if x != "hss" and c[x] not in ("0x", [])])
        words = isinstance(c[f], list)
        b = b"".join(int(x, 16).to_bytes(32, "big") for x in c[f]) if words else bytes.fromhex(c[f][2:])
        u = 32 if words else 1
        kind = ("flip", "cut", "extend")[k % 3]
        if kind == "flip":
            i = rng.randrange(8 * len(b))
            b = b[:i // 8] + bytes([b[i // 8] ^ 1 << i % 8]) + b[i // 8 + 1:]
        elif kind == "cut":
            b = b[:u * rng.randrange(len(b) // u)]
        else:
            b += rng.randbytes(u * rng.randint(1, 4))
        c[f] = ["0x" + b[i:i + 32].hex() for i in range(0, len(b), 32)] if words else "0x" + b.hex()
        out.append(("random", f"{k}_{kind}_{f}", False, c))
    return out


def acvp():
    """The LMS cases of two ACVP signature verification files: 24-byte SHA-256 sets, 12 failing and 4 valid."""
    out = []
    for f in ("LMS-sigVer-1.0", "LMS-sigVer-SP800-208"):
        for g in json.loads((SRC / f"acvp-lms/{f}.json").read_text())["testGroups"]:
            for c in g["tests"]:
                out.append(("acvp", f"{f}:{c['tcId']}:{c['reason']}".replace(" ", "_").replace(":", "/"), c["testPassed"],
                            dict(hss=False, p="0x" + g["publicKey"].lower(), m="0x" + c["message"].lower(), s="0x" + c["signature"].lower())))
    return out


def atlas():
    """The LMS cases of Atlas3DSS/atlas-omni-wallet bf6cdfb, as sent on chain: 33 failing and 6 valid, 32-byte sets, W8, heights 10 and 15."""
    f = SRC / "census-ext/atlas-omni-wallet/torture/onchain_verify/results/onchain_verify.json"
    return [("atlas", c["name"], c["expected_accept"], dict(hss=False, p="0x" + c["public_key_hex"], m="0x" + c["message_hex"], s="0x" + c["signature_hex"]))
            for c in json.loads(f.read_text(encoding="utf-8"))["cases"] if c["scheme"] == "LMS"]


def by_hand(name, t):
    out = []
    if name == "fndsa":
        return out
    lists = L.MUTANTS + L.MUTANTS_P3 if name == "lms" else F.MUTANTS + F.MUTANTS_P3 + F.MUTANTS_ENTRY
    for mid, _, old, new in lists:
        if old:
            f = t["extra"][0] if mid == "salt_shift" else t["file"]
            text = (t["base"] / f).read_text(encoding="utf-8")
            for a, b in old if isinstance(old, list) else [(old, new)]:
                assert text.count(a) == 1, mid
                i = text.index(a)
                text = text[:i] + b + text[i + len(a):]
            out.append((f, mid, text.count("\n", 0, i) + 1, a, b, text))
    return out


TARGETS = dict(lms=lms_target, fndsa=fndsa_target, falcon8=falcon8_target, kbryan=kbryan_target)


def mask_comments(s):
    return re.sub(r"//[^\n]*|/\*.*?\*/|\"[^\"\n]*\"", lambda m: re.sub(r"[^\n]", " ", m.group()), s, flags=re.S)


def matching(s, i):
    d = 0
    for k in range(i, len(s)):
        d += {"(": 1, ")": -1}.get(s[k], 0)
        if d == 0:
            return k


def sites(text, lo, hi):
    """(operator, start, end, replacement) for every site between the markers."""
    a = text.index(lo) if lo else 0
    z = text.index(hi) if hi else len(text)
    s = mask_comments(text)
    out = []
    add = lambda op, i, j, new: a <= i < z and out.append((op, i, j, new))
    for m in re.finditer(r"\bif \(", s):
        e = matching(s, m.end() - 1)
        t = re.match(r"\)\s*(return\b[^;]*;|revert\b[^;]*;)", s[e:])
        if t:
            add("guard deleted", m.start(), e + t.end(), "")
    for m in re.finditer(r"\{ ok := 0 \}", s):
        add("guard deleted", m.start(), m.end(), "{ }")
    for m in re.finditer(r"(?<=\n)\s*ok := 0(?=\n)", s):
        add("guard deleted", m.start(), m.end(), "")
    for m in re.finditer(r" (==|!=|<=|>=|<|>) ", s):
        for new in {"<": ("<=",), "<=": ("<",), ">": (">=",), ">=": (">",), "==": ("<=", ">="), "!=": ("<", ">")}[m[1]]:
            add("comparison", m.start(1), m.end(1), new)
    for m in re.finditer(r"\b(lt|gt|eq)\(", s):
        e = matching(s, m.end() - 1)
        body = text[m.end():e]
        for new in {"lt": (f"iszero(gt({body}))",), "gt": (f"iszero(lt({body}))",), "eq": (f"iszero(gt({body}))", f"iszero(lt({body}))")}[m[1]]:
            add("comparison", m.start(), e + 1, new)
    for m in re.finditer(r"(?<![\w.])(\d+|0x[0-9a-f]{1,8})(?![\w.])", s):
        if s[max(0, m.start() - 9):m.start()].rstrip().endswith(("pragma", "^")):
            continue
        v = int(m[1], 0)
        for new in (v + 1, v - 1):
            if new >= 0:
                add("constant", m.start(), m.end(), hex(new) if m[1].startswith("0x") else str(new))
    for m in re.finditer(r" (\+|-) ", s):
        add("arithmetic", m.start(1), m.end(1), {"+": "-", "-": "+"}[m[1]])
    for m in re.finditer(r"&&|\|\|", s):
        add("logic", m.start(), m.end(), {"&&": "||", "||": "&&"}[m[0]])
    for m in re.finditer(r"\b(add|sub)\(", s):
        add("arithmetic", m.start(1), m.end(1), {"add": "sub", "sub": "add"}[m[1]])
    return out


def mutants(t):
    """(file, operator, line, old, new, text of the mutant, id) for every site of a target."""
    pool = []
    for f in [t["file"], *t["extra"]]:
        text = (t["base"] / f).read_text(encoding="utf-8")
        skip = range(text.index(t["skip"][0]), text.index(t["skip"][1])) if "skip" in t else ()
        for op, i, j, new in sites(text, t["lo"] if f == t["file"] else None, t["hi"] if f == t["file"] else None):
            if i not in skip:
                pool.append((f, op, text.count("\n", 0, i) + 1, text[i:j], new, text[:i] + new + text[j:], hashlib.sha256(f"{f}{i}{new}".encode()).hexdigest()[:6]))
    return pool


def main():
    name = sys.argv[1]
    n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 60
    t = TARGETS[name]()
    files = [t["file"], *t["extra"]]
    pool = mutants(t)
    from collections import Counter
    print(name, "sites", len(pool), dict(Counter(p[1] for p in pool)), "cases", dict(Counter((c[0], c[2]) for c in t["cases"])), flush=True)
    if "--list" in sys.argv:
        return
    guards = [p for p in pool if p[1] == "guard deleted"]                 # all of them: these are the checks
    rest = [p for p in pool if p[1] != "guard deleted"]
    random.Random(2026).shuffle(rest)
    picked = guards + rest[:max(0, n - len(guards))]
    tag = ""
    if "--checks" in sys.argv:
        t["cases"], tag = checks(name), "_checks" + ROUND
        if "--rejects" in sys.argv:
            t["cases"], tag = [c for c in t["cases"] if not c[2]], tag + "_rejects"
    if "--random" in sys.argv:
        t["cases"], tag = randoms(name, [c for c in t["cases"] if c[2]]), "_random"
    if "--acvp" in sys.argv:
        t["cases"], tag = acvp(), "_acvp"
    if "--atlas" in sys.argv:
        t["cases"], tag = atlas(), "_atlas"
    if {"--checks", "--random", "--acvp", "--atlas"} & set(sys.argv) and "--hand" not in sys.argv:
        keep = {r["id"] for r in csv.DictReader(open(HERE / f"results/auto_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and not r["failed_valid"]}
        if "--rejects" in sys.argv:
            keep &= {r["id"] for r in csv.DictReader(open(HERE / f"results/auto_{name}{tag[:-8]}.csv", encoding="utf-8")) if r["failed_valid"]}
        picked = [p for p in pool if f"{name}-{p[6]}" in keep]
        assert len(picked) == len(keep)
    if "--hand" in sys.argv:
        tag = tag + "_hand"
        picked = [(*p, p[1]) for p in by_hand(name, t)]
    cases = sorted(t["cases"], key=lambda c: not c[2])
    valid = sum(c[2] for c in cases)
    doc = json.dumps(dict(n=len(cases), valid=valid, **{f"c{i}": c[3] for i, c in enumerate(cases)}))
    free = Queue()
    for w in range(WORKERS):
        d = WORK / f"{name}{w}"
        shutil.copytree(t["base"], d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("out", "cache", ".git", "*.t.sol", "__pycache__", "script", "FNDSAVerifier.sol"))
        if t.get("forge_std"):
            shutil.copytree(K.FORGE_STD, d / "lib/forge-std", dirs_exist_ok=True)
        (d / "test/vectors").mkdir(parents=True, exist_ok=True)
        (d / "test/Detect.t.sol").write_text(t["test"])
        (d / "test/vectors/auto.json").write_text(doc)
        free.put(d)

    def run(p):
        d = free.get()
        try:
            for f in files:
                shutil.copy(t["base"] / f, d / f)
            if p:
                (d / p[0]).write_text(p[5], encoding="utf-8")
            _, log = F.run([F.FORGE, "test", "--threads", "1", "--match-path", "test/Detect.t.sol", "--gas-limit", "100000000000000",
                            "--memory-limit", "2000000000", "-vv"], d, 200)
        finally:
            free.put(d)
        bits, code = re.search(r"BITS (.*?) END", log), re.search(r"CODE (\w+)", log)
        if not bits:
            return "timeout" if log == "TIMEOUT" else "does not compile" if "Compiler run failed" in log else "no answer: " + log[-300:], "", ""
        return "ran", bits[1].rstrip("\0"), code[1]

    st, bits0, code0 = run(None)
    want = "1" * valid
    assert st == "ran" and bits0[:valid] == want and "1" not in bits0[valid:], (st, bits0[-400:])
    rows = []
    if not picked:
        return print("original answers all", len(cases))
    with ThreadPoolExecutor(WORKERS) as ex:
        for k, (p, (st, bits, code)) in enumerate(zip(picked, ex.map(run, picked))):
            f, op, line, old, new, _, pid = p
            row = dict(target=name, id=f"{name}-{pid}", file=f, line=line, operator=op, old=re.sub(r"\s+", " ", old)[:80], new=re.sub(r"\s+", " ", new)[:80], status=st, failed_valid="", accepted="")
            if st == "ran":
                if code == code0:
                    row["status"] = "same bytecode"
                bad = next((c for c, b in zip(cases[:valid], bits) if b != "1"), None)
                row["failed_valid"] = f"{bad[0]}:{bad[1]}" if bad else ""
                if not bad:
                    row["accepted"] = " ".join(f"{c[0]}:{c[1]}" for c, b in zip(cases[valid:], bits[valid:]) if b == "1")
            rows.append(row)
            print(k, row["id"], line, op, "|", row["old"][:50], "->", row["new"][:50], "|", row["status"][:60], "|", row["failed_valid"], "|", row["accepted"], flush=True)
    with open(HERE / f"results/auto_{name}{tag}.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.DictWriter(fo, rows[0].keys())
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
