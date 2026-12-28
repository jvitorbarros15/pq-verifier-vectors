"""Four verifiers mutated for the first time after rounds 1 to 3 were public (commit 0f979c8 of pq-verifier-vectors): Atlas3DSS and ColdAI (LMS),
QuantumAccount and Tetration (Falcon-512). PROTOCOL.md fixes what is run and how it is read.

The vectors are the ones census_new.py already made for these verifiers, captured without running it. Same operators, fuzzers and harness as
auto_mutants.py and auto_fuzz.py.
Usage: python holdout.py atlas|coldai|quantum|tetration list|mutants|blind|fields
Writes results/holdout_<target>.csv and results/holdout_<target>_<fuzzer>.csv"""
import csv
import json
import random
import re
import shutil
import sys
import types
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

import auto_fuzz as Z
import auto_mutants as A
import census_new as N

HERE, K, F, SRC, hx, Q = A.HERE, A.K, A.F, A.SRC / "census-ext", A.hx, 12289
WORK = A.WORK.parent / "holdout"
unhex = Z.unhex
SUITE = {v["check"]: v["round"] for v in reversed(N.SUITE)}
raw = lambda f: b"".join(int(x).to_bytes(2, "big") for x in f)
# checks that census_new.py names in another way, with the round of the vector they adapt
PIN = {"message, last byte": 1, "signature one byte shorter": 1, "513 coefficients of s2": 1, "513 key coefficients": 1, "one-time type 0": 2, "511 coefficients of s2": 2,
       "511 key coefficients": 2, "accept: salt and message of 135 bytes": 2, "accept: salt and message of 136 bytes": 2, "leaf number 2^h, path of h nodes": 3}


def captured(make):
    """The cases census_new.py writes for a verifier: (check, fields)."""
    keep, N.forge = N.forge, lambda d, path, labels, env=(): (d, labels)
    try:
        d, labels = make()
    finally:
        N.forge = keep
    f = d / "test/new.json"
    if not f.exists() or make is N.lms:
        doc = json.loads((d / "test/vectors/new.json").read_text())
        return [(who, name, dict(p=doc["pk"][i], m=doc["m"][i], s=doc["s"][i])) for i, (who, name) in enumerate(labels)]
    doc = json.loads(f.read_text())
    return [(who, name, doc[f"c{i}"]) for i, (who, name) in enumerate(labels)]


def ours(cases):
    out = []
    for name, c in cases:
        if name != "accept: control":
            out.append((f"r{SUITE.get(name) or PIN.get(name, 0)}", name.replace(" ", "_"), name.startswith("accept"), c))
    return out


def frozen(name, make):
    """The cases of a target, from vectors/adapted/<name>.json. The file was written once from make()."""
    f = HERE / f"vectors/adapted/{name}.json"
    if not f.exists():
        f.parent.mkdir(exist_ok=True)
        f.write_text(json.dumps([dict(source=g, check=n, expected="accept" if ok else "reject", input=c) for g, n, ok, c in make()], indent=0), encoding="utf-8", newline="\n")
    return [(v["source"], v["check"], v["expected"] == "accept", v["input"]) for v in json.loads(f.read_text(encoding="utf-8"))]


def project(name, files, toml):
    d = WORK / f"{name}_base"
    for a, b in files:
        (d / b).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(SRC / a, d / b)
    (d / "foundry.toml").write_text('[profile.default]\nremappings = ["forge-std/=lib/forge-std/src/"]\nfs_permissions = [{ access = "read", path = "./test/vectors" }]\n' + toml)
    return d


def lms_valid(types_, ots, count=20):
    rng, out = random.Random(77), []
    for i in range(count):
        t = types_[i % len(types_)]
        m = rng.randbytes(rng.choice((0, 1, 32, 64, 200)))
        p, s = N.C.key(t, ots, rng.randrange(2 ** N.L.LMS[t][1]), m, rng)
        out.append(("honest", str(i), True, dict(p=hx(p), m=hx(m), s=hx(s))))
    lp, lm, ls = A.L.vectors()[:3]
    return out + [("official", str(i), True, dict(p=hx(p), m=hx(m), s=hx(s))) for i, (p, m, s) in enumerate(zip(lp, lm, ls))
                  if int.from_bytes(p[:4], "big") in types_ and int.from_bytes(p[4:8], "big") == ots]


BYTES = lambda *k: ", ".join(A.B(x) for x in k)
IR = "optimizer = true\nvia_ir = true\n"


def atlas():
    h = 'import {LmsVerifier} from "../src/LmsVerifier.sol";\ncontract H { LmsVerifier f = new LmsVerifier(); function run(bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool) { return f.verify(p, m, s); } }'
    others = lambda: [("others", n, ok, {k: v for k, v in c.items() if k != "hss"}) for _, n, ok, c in A.atlas()]
    cs = frozen("atlas", lambda: lms_valid([5, 6, 7, 8, 9], 4) + others() + ours([(n, c) for w, n, c in captured(N.lms) if w == "Atlas3DSS"]))
    return dict(base=project("atlas", [("atlas-omni-wallet/torture/onchain_verify/contracts/LmsVerifier.sol", "src/LmsVerifier.sol")], 'solc_version = "0.8.30"\nevm_version = "osaka"\n' + IR),
                file="src/LmsVerifier.sol", lo="contract LmsVerifier", hi="/// @notice Single-level HSS wrapper", cases=cs, h=h, args=BYTES("p", "m", "s"), slot=True)


def coldai():
    h = ('import {LMS} from "../src/LMS.sol";\ncontract H { function run(bytes calldata p, bytes calldata m, bytes calldata s) external view returns (bool) '
         "{ return LMS.verify(bytes16(p[8:24]), bytes32(p[24:56]), m, s); } }")
    cs = frozen("coldai", lambda: lms_valid([6], 3) + ours([(n, c) for w, n, c in captured(N.lms) if w == "ColdAI"]))
    return dict(base=project("coldai", [("quantum-safe-hbar/contracts/src/LMS.sol", "src/LMS.sol")], 'solc_version = "0.8.30"\nevm_version = "cancun"\noptimizer_runs = 1000000\n' + IR),
                file="src/LMS.sol", lo="library LMS", hi=None, skip=("/// @notice The one-time key index", "/// @notice Whether `sig`"), cases=cs, h=h, args=BYTES("p", "m", "s"))


def honest_falcon(stream, count=20):
    """(message, salt, s2 mod q, h) signed by two keys, for a verifier that hashes with this stream (None: SHAKE256)."""
    a, b, _, _ = K.make()
    rng, keep = random.Random(78), K.FS.hash_to_point
    try:
        if stream:
            K.FS.hash_to_point = lambda n, salt, m: K.point(stream, salt, m)
        out = []
        for i in range(count):
            m, key = rng.randbytes(32), (a, b)[i % 2]
            sig = key.sign(m)
            out.append((m, sig[:40], K.unpack(sig), key.h))
        return out
    finally:
        K.FS.hash_to_point = keep


def skale_raw():
    """SKALE's Falcon-512 vectors with 32-byte messages whose bytes decode, as raw 16-bit fields."""
    out = []
    for v in json.loads((SRC / "fndsa-solidity/test/vectors/falcon.json").read_text())["vectors"]:
        p, m, s = (unhex(v[k]) for k in ("pk", "msg", "sig"))
        if v["logn"] != 9 or len(m) != 32 or len(p) != 897 or p[0] != 9 or not s or s[0] not in (0x29, 0x39):
            continue
        try:
            s2, used = Z.decompress(s[41:], 512)
        except (ValueError, IndexError):
            continue
        if any(s[41 + used:]) or max(map(abs, s2)) > 2047:
            continue
        b = int.from_bytes(p[1:], "big")
        h = [b >> 14 * (511 - i) & 0x3FFF for i in range(512)]
        out.append(("others", v["tag"], v["valid"], dict(p=hx(b"\x09\x01" + raw(h)), m=hx(m), s=hx(s[1:41] + raw(x % Q for x in s2)))))
    return out


def quantum():
    h = ('import {Falcon} from "../src/Falcon512.sol";\ncontract H { Falcon f = new Falcon(); function run(bytes calldata p, bytes calldata m, bytes calldata s) '
         "external view returns (bool) { return f.verifySignature(s, bytes32(m), f.loadPublicKey(p)); } }")
    honest = lambda: [("honest", str(i), True, dict(p=hx(b"\x09\x01" + raw(k)), m=hx(m), s=hx(t + raw(s)))) for i, (m, t, s, k) in enumerate(honest_falcon(None))]
    cs = frozen("quantum", lambda: honest() + skale_raw() + ours([(n, dict(p=c["pk"], m=c["m"], s=c["s"])) for _, n, c in captured(N.quantumaccount)]))
    files = [(f"QuantumAccount/src/{f}.sol", f"src/{f}.sol") for f in ("Falcon512", "FalconConstants", "FalconHelperFunctions", "ZKNOX_shake")]
    return dict(base=project("quantum", files, ""), file="src/Falcon512.sol", lo="contract Falcon is", hi=None, skip=("// Private NTT helpers", "function verifySignature"),
                cases=cs, h=h, args=BYTES("p", "m", "s"), slot=True)


def tetration():
    h = """import {Falcon} from "../src/Falcon.sol";
contract H { Falcon f = new Falcon();
    function wide(bytes calldata b) internal pure returns (uint256[] memory r) { r = new uint256[](b.length / 2); for (uint256 i; i < r.length; ++i) r[i] = uint16(bytes2(b[2 * i:2 * i + 2])); }
    function run(bytes calldata p, bytes calldata m, bytes calldata t, bytes calldata s) external view returns (bool) {
        return ask(m, t, wide(s), wide(p)); }
    function ask(bytes memory m, bytes memory t, uint256[] memory w, uint256[] memory k) internal view returns (bool) {
        int256[] memory c; assembly { c := w } f.verify(m, Falcon.Signature(t, c), k); return true; } }"""
    pack = lambda m, t, s, k: dict(p=hx(raw(k)), m=m, t=t, s=hx(raw(s)))
    honest = lambda: [("honest", str(i), True, pack(hx(m), hx(t), s, k)) for i, (m, t, s, k) in enumerate(honest_falcon(K.tetration_stream))]
    cs = frozen("tetration", lambda: honest() + ours([(n, pack(c["m"], c["t"], [int(x, 16) for x in c["s"]], [int(x, 16) for x in c["h"]])) for _, n, c in captured(N.tetration)]))
    return dict(base=project("tetration", [(f"falcon-solidity/src/{f}.sol", f"src/{f}.sol") for f in ("Falcon", "NTT")], ""), file="src/Falcon.sol", lo="contract Falcon", hi=None,
                cases=cs, h=h, args=BYTES("p", "m", "t", "s"), slot=True)


TARGETS = dict(atlas=atlas, coldai=coldai, quantum=quantum, tetration=tetration)


def ready(name):
    t = TARGETS[name]()
    t["extra"], t["forge_std"] = [], True
    t["test"] = A.HARNESS % (t["h"], "function setUp() public { h = new H(); }", t["args"], 200_000_000)
    if t.get("slot"):
        t["test"] = t["test"].replace("address(h).codehash", "address(uint160(uint256(vm.load(address(h), 0)))).codehash")
    assert all(c[0] != "r0" for c in t["cases"]), sorted({c[1] for c in t["cases"] if c[0] == "r0"})
    return t


# ── fuzzers ──

def raw_fields(name, c):
    """Fields of the format: [is a number, bits, value], per input."""
    num = lambda b: [[True, 16, int.from_bytes(b[i:i + 2], "big")] for i in range(0, len(b), 2)]
    s, p = unhex(c["s"]), unhex(c["p"])
    if name == "quantum":
        return dict(p=[[True, 8, p[0]], [True, 8, p[1]]] + num(p[2:]), m=[[False, 0, unhex(c["m"])]], s=[[False, 0, s[:40]]] + num(s[40:]))
    return dict(p=num(p), m=[[False, 0, unhex(c["m"])]], t=[[False, 0, unhex(c["t"])]], s=num(s))


def field_case(name, rng, c):
    if name in ("atlas", "coldai"):
        r = Z.lms_case(rng, dict(c, hss=False))
        return {k: r[k] for k in c}
    d = raw_fields(name, c)
    kind = rng.choice(("number", "number", "string", "structure"))
    if kind == "number":
        part = rng.choice("ps")
        f = rng.choice(d[part][:2]) if part == "p" and name == "quantum" and rng.random() < .25 else rng.choice([f for f in d[part] if f[0]])
        f[2] = Z.number(rng, f[2], 2 ** f[1] - 1, Q if f[1] == 16 else None)
        out = Z.join(d[part])
    elif kind == "string":
        part = rng.choice([k for k in d if any(not f[0] for f in d[k])])
        f = next(f for f in d[part] if not f[0])
        f[2] = Z.string(rng, f[2])
        out = Z.join(d[part])
    else:
        part = rng.choice([k for k in d if k != "m"])
        out = b"".join(Z.structure(rng, [Z.join([f]) for f in d[part]]))
    if name == "quantum" and part == "m":
        out = out[:32].ljust(32, b"\0")
    return dict(c, **{part: hx(out)})


def fuzz_cases(name, mode, t):
    valid = [c[3] for c in t["cases"] if c[2] and c[0] in ("honest", "official", "others")]
    size = 10 * sum(not c[2] and c[0] in ("r1", "r2") for c in t["cases"])
    out = []
    for seed in Z.SEEDS:
        rng = random.Random(f"{mode}{seed}")
        for k in range(size):
            c = rng.choice(valid)
            r = Z.blind_case(rng, c, k) if mode == "blind" else field_case(name, rng, c)
            if name == "quantum":
                r["m"] = hx(unhex(r["m"])[:32].ljust(32, b"\0"))
            out.append(r)
    return out, size


def fuzz_doc(name, t, cases):
    order = [k for k in ("p", "m", "t", "s") if k in cases[0]]
    sel = K.keccak(("run(" + ",".join(["bytes"] * len(order)) + ")").encode())[:4]
    w = lambda x: x.to_bytes(32, "big")
    data = [sel + Z.encode([c[o] for o in order]) for c in cases]
    parts = [w(len(d)) + d + bytes(-len(d) % 32) for d in data]
    off, at = [], 32 * len(parts)
    for p in parts:
        off.append(w(at))
        at += len(p)
    return "0x" + (w(32) + w(len(parts)) + b"".join(off) + b"".join(parts)).hex()


FUZZ = """    function test_detect() public {
        bytes[] memory c = abi.decode(vm.parseBytes(vm.readFile("test/vectors/auto.json")), (bytes[]));
        bytes memory out = new bytes(c.length);
        for (uint256 i; i < c.length; ++i) {
            (bool ok, bytes memory r) = address(h).staticcall{gas: 200000000}(c[i]);
            out[i] = ok && r.length == 32 && abi.decode(r, (bool)) ? bytes1("1") : bytes1("0");
        }
        console2.log(string.concat("BITS ", string(out), " END"));
        console2.log("CODE 0");
    }
}
"""


def workers(name, tag, t, doc):
    free = Queue()
    for w in range(A.WORKERS):
        d = WORK / f"{name}_{tag}{w}"
        shutil.copytree(t["base"], d, dirs_exist_ok=True)
        shutil.copytree(K.FORGE_STD, d / "lib/forge-std", dirs_exist_ok=True)
        (d / "test/vectors").mkdir(parents=True, exist_ok=True)
        (d / "test/Detect.t.sol").write_text(t["test"])
        (d / "test/vectors/auto.json").write_text(doc)
        free.put(d)

    def run(p):
        d = free.get()
        try:
            (d / t["file"]).write_text(p[5] if p else (t["base"] / t["file"]).read_text(encoding="utf-8"), encoding="utf-8")
            _, log = F.run([F.FORGE, "test", "--threads", "1", "--match-path", "test/Detect.t.sol", "--gas-limit", "100000000000000", "--memory-limit", "4000000000", "-vv"], d, 500)
        finally:
            free.put(d)
        bits, code = re.search(r"BITS (.*?) END", log), re.search(r"CODE (\w+)", log)
        if not bits:
            return "timeout" if log == "TIMEOUT" else "does not compile" if "Compiler run failed" in log and p else "no answer: " + log[-600:], "", ""
        return "ran", bits[1].rstrip("\0"), code[1]
    return run


def main():
    name, mode = sys.argv[1:3]
    t = ready(name)
    pool = A.mutants(t)
    print(name, "sites", len(pool), dict(Counter(p[1] for p in pool)), "cases", dict(Counter((c[0], c[2]) for c in t["cases"])), flush=True)
    if mode == "list":
        return
    cases = sorted(t["cases"], key=lambda c: (c[0] not in ("honest", "official") and not (c[0] == "others" and c[2]), not c[2]))
    valid = sum(c[0] in ("honest", "official") or c[0] == "others" and c[2] for c in cases)
    if mode == "mutants" or mode == "original":
        doc = json.dumps(dict(n=len(cases), valid=valid, **{f"c{i}": c[3] for i, c in enumerate(cases)}))
        run = workers(name, "m", t, doc)
        st, base, code0 = run(None)
        assert st == "ran" and base[:valid] == "1" * valid, (st, base)
        print("original: wrong answers", [cases[i][1] for i in range(valid, len(cases)) if (base[i] == "1") != cases[i][2]], flush=True)
        if mode == "original":
            return
        with open(HERE / f"results/holdout_{name}.csv", "w", newline="", encoding="utf-8") as fo, ThreadPoolExecutor(A.WORKERS) as ex:
            w = csv.writer(fo)
            w.writerow(["id", "line", "operator", "old", "new", "status", "failed_valid", "caught_by"])
            for p, (st, bits, code) in zip(pool, ex.map(run, pool)):
                bad = st == "ran" and any(b != "1" for b in bits[:valid])
                # a vector catches a mutant when the mutant's answer differs from the original's
                hit = [] if st != "ran" or bad else [f"{cases[i][0]}:{cases[i][1]}" for i in range(valid, len(cases)) if (bits[i] == "1") != (base[i] == "1")]
                if st == "ran" and code == code0:
                    st = "same bytecode"
                one = lambda x: re.sub(r"\s+", " ", x)[:80]
                w.writerow([f"{name}-{p[6]}", p[2], p[1], one(p[3]), one(p[4]), st, int(bad), " ".join(hit)])
                fo.flush()
                print(p[6], p[2], p[1], one(p[3])[:40], "->", one(p[4])[:40], "|", st[:300], bad, len(hit), flush=True)
        return
    keep = {r["id"] for r in csv.DictReader(open(HERE / f"results/holdout_{name}.csv", encoding="utf-8")) if r["status"] == "ran" and r["failed_valid"] == "0"}
    picked = [p for p in pool if f"{name}-{p[6]}" in keep]
    fz, size = fuzz_cases(name, mode, t)
    t["test"] = t["test"][:t["test"].index("    function test_detect()")] + FUZZ
    run = workers(name, mode, t, fuzz_doc(name, t, fz))
    st, base, _ = run(None)
    assert st == "ran" and len(base) == len(fz), (st, len(base))
    print(mode, "cases per seed", size, "accepted by the original", base.count("1"), "of", len(fz), "mutants", len(picked), flush=True)
    with open(HERE / f"results/holdout_{name}_{mode}.csv", "w", newline="", encoding="utf-8") as fo, ThreadPoolExecutor(A.WORKERS) as ex:
        w = csv.writer(fo)
        w.writerow(["id", "status", "cases_per_seed", "seeds"])
        for p, (st, bits, _) in zip(picked, ex.map(run, picked)):
            wrong = sorted({k // size + 1 for k in range(len(fz)) if bits[k] != base[k]}) if len(bits) == len(fz) else []
            w.writerow([f"{name}-{p[6]}", st[:200] if st != "ran" or len(bits) != len(fz) else "ran", size, " ".join(map(str, wrong))])
            fo.flush()
            print(p[6], st[:200], wrong, flush=True)


if __name__ == "__main__":
    main()
