"""The vectors of rounds 1 and 2 on the public verifiers of the census.

As they are: KBryan (LMS and HSS), falcon512-sol and four ZKNOX Falcon-512 verifiers. Made again, check by check, for a
verifier with a fixed parameter set, message length, hash or degree: Atlas (H5/W8), ColdAI (H10/W4), QuantumAccount
(32-byte messages, raw 16-bit fields), Tetration and ZKNOX_ethfalcon (Keccak), ZKNOX_falcon1024. The encoded vectors need the
standard byte format, which only SKALE's library, a mutation target, takes.
Usage: python census_new.py [target ...]   Writes results/census_new.csv
"""
from config import TOOLS
import csv
import json
import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import numpy as np

import census_falcon_others as K
import census_lms_others as O
import check_vectors as C
from check_vectors_3 import h_steps
import check_vectors_2 as D
import falcon_mutants as F
from falcon_signer import PARAMS, onchain_key

HERE, Q, L, hx, u32 = C.HERE, C.Q, C.L, C.hx, C.u32
BUILD = TOOLS / "build/census"
SUITE = [dict(v, round=k + 1) for k, f in enumerate(("check_vectors.json", "check_vectors_2.json", "check_vectors_3.json")) for v in json.loads((HERE / "vectors" / f).read_text())]
unhex = lambda s: bytes.fromhex(s[2:])
MSG = b"pay the owner".ljust(200, b".")


# ── LMS ──

def single(t, o):
    """The LMS checks for a verifier that takes one parameter set and one level."""
    rng, flip = random.Random(100 * t + o), C.flip
    p = L.LMOTS[o][2]
    pub, sig = C.key(t, o, 9, MSG, rng)
    z_pub, z_sig = C.key(t, o, 9, MSG, rng, last_zero=True)
    h = L.LMS[t][1]
    over_pub, over_sig = C.key(t, o, 2 ** h, MSG, rng, extra=1)
    edge_pub, edge_sig = C.key(t, o, 2 ** h - 1, MSG, rng)
    climb, L.lms_root_from = L.lms_root_from, h_steps
    over_h = C.key(t, o, 2 ** h, MSG, rng)
    L.lms_root_from = climb
    at, k = 8 + 32 * (p + 1), 32 * (p + 1)
    v = [("message, first byte", pub, flip(MSG, 0), sig), ("message, last byte of a long one", pub, flip(MSG, -1), sig),
         ("root, first byte", flip(pub, 24), MSG, sig), ("root, last byte", flip(pub, -1), MSG, sig), ("key identifier I", flip(pub, 8), MSG, sig),
         ("randomizer C", pub, MSG, flip(sig, 8)), ("first chain value", pub, MSG, flip(sig, 40)), ("last chain value", pub, MSG, flip(sig, at - 1)),
         ("first path node", pub, MSG, flip(sig, at + 4)), ("last path node", pub, MSG, flip(sig, -1)), ("leaf number changed, in range", pub, MSG, flip(sig, 3)),
         ("leaf number 2^h", over_pub, MSG, over_sig), ("leaf number 2^h, path of h nodes", over_h[0], MSG, over_h[1]), ("one-time type differs from the key's", pub, MSG, sig[:4] + u32(o % 4 + 1) + sig[8:]),
         ("tree type differs from the key's", pub, MSG, sig[:at] + u32(t + 1) + sig[at + 4:]),
         ("unknown one-time type", pub[:4] + u32(9) + pub[8:], MSG, sig[:4] + u32(9) + sig[8:]),
         ("unknown tree type", u32(4) + pub[4:], MSG, sig[:at] + u32(4) + sig[at + 4:]),
         ("one-time type 0", pub[:4] + u32(0) + pub[8:], MSG, sig[:4] + u32(0) + sig[8:]),
         ("signature one byte longer", pub, MSG, sig + b"\0"), ("signature one byte shorter, the byte was zero", z_pub, MSG, z_sig[:-1]),
         ("public key one byte longer", pub + b"\0", MSG, sig), ("public key one byte shorter, the byte was zero", z_pub[:-1], MSG, z_sig),
         ("empty signature", pub, MSG, b""), ("empty public key", b"", MSG, sig), ("accept: last leaf", edge_pub, MSG, edge_sig), ("accept: control", pub, MSG, sig)]
    for n, a, m, s in v:
        assert L.lms_verify(m, s, a) == n.startswith("accept"), n
    return v


def lms():
    cases = []
    for v in SUITE:
        if v["scheme"] in ("LMS", "HSS"):
            p, m, s = (unhex(v[k]) for k in ("publicKey", "message", "signature"))
            if v["scheme"] == "LMS":
                p, s = u32(1) + p, u32(0) + s
            cases.append(("KBryan", v["check"], 0, p, m, s))
    cases += [("Atlas3DSS", n, 1, p, m, s) for n, p, m, s in single(5, 4)]
    cases += [("ColdAI", n, 2, p, m, s) for n, p, m, s in single(6, 3) if not any(x in n for x in ("public key one byte", "empty public key"))]
    d = BUILD / "lms_others"
    test = O.TEST.replace("contract CensusTest", "contract NewTest").replace("test_census", "test_new").replace("census.json", "new.json")
    (d / "test/New.t.sol").write_text(test)
    (d / "test/vectors/new.json").write_text(json.dumps(dict(ids=[str(i) for i in range(len(cases))], t=[c[2] for c in cases], pk=[hx(c[3]) for c in cases],
                                                             m=[hx(c[4]) for c in cases], s=[hx(c[5]) for c in cases])))
    return forge(d, "test/New.t.sol", [(c[0], c[1]) for c in cases])


def forge(d, path, labels, env=()):
    p = subprocess.run([F.FORGE, "test", "--threads", "1", "--match-path", path, "--gas-limit", "1000000000000", "--memory-limit", "4000000000", "-vv", *env], cwd=d,
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=590)
    log = p.stdout + p.stderr
    got = re.findall(r"RESULT (\d+) (\S+)", log)
    if [int(i) for i, _ in got] != list(range(len(labels))):
        raise SystemExit(f"{d.name}: {len(got)} answers for {len(labels)} vectors\n" + log[-2500:])
    return [(*labels[int(i)], o) for i, o in got]


# ── Falcon ──

def shake(salt, msg, n=512):
    return F.stream(salt, msg, n)


def keccak_list(stream, count=1100):
    def f(salt, msg, n=512):
        it = stream(salt, msg)
        return [next(it) for _ in range(count)]
    return f


def remade(n, samples, msg, fixed=False):
    """(check, message, salt, s2 mod q, h) for every common check, for any degree and hash. fixed: only this message length."""
    rng, (ev, inv, mul), bound = random.Random(n + len(msg)), F.ring(n), PARAMS[n][2]
    g = lambda sd: [round(rng.gauss(0, sd)) for _ in range(n)]
    point = lambda salt, m, lim=5 * Q: [x % Q for x in samples(salt, m, n) if x < lim][:n]
    small = lambda s: [max(-60, min(60, x)) for x in s]

    def make(a, b, m=msg, top=None):
        """a, b: functions that draw s1 (from s2) and s2. top: the largest sample the hash keeps."""
        while True:
            s2 = b()
            s1 = a(s2)
            e2 = ev @ (np.array(s2) % Q) % Q
            if s1 is None or (e2 == 0).any():
                continue
            salt = rng.randbytes(40)
            lim = 5 * Q + (top == 5 * Q)
            if top is not None and max([x for x in samples(salt, m, n) if x < lim][:n]) != top:
                continue
            c = np.array(point(salt, m, lim))
            h = inv @ ((ev @ ((c - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q
            return m, salt, [int(x) % Q for x in s2], [int(x) for x in h]

    sd = (0.75 * bound / (2 * n)) ** .5
    s2, s1 = (lambda: g(sd)), (lambda b: g(sd))

    def total(t, scale, x=None):
        def f(b):
            a = ([x] if x is not None else []) + g(scale)[x is not None:]
            room = t - sum(y * y for y in b)
            return C.exact(room, a) if room - sum(y * y for y in a[:-4]) > 400 else None
        return f

    def wide(b):
        r = int((3 * (2 ** 32 + 5_000_000) / n) ** .5)
        a = [rng.randint(-min(r, 6100), min(r, 6100)) for _ in range(n)]
        rest = 2 ** 32 + 5_000_000 - sum(x * x for x in b)
        left = rest - sum(x * x for x in a[:-4])
        return C.exact(rest, a) if 400 < left < 9e7 else None

    big = round((1.15 * bound / (n // 25)) ** .5)
    ok = make(s1, s2)
    m, t, s, h = ok
    flip = C.flip
    out = [("message, first byte", flip(m, 0), t, s, h), ("message, last byte", flip(m, -1), t, s, h), ("salt, first byte", m, flip(t, 0), s, h),
           ("salt, last byte", m, flip(t, -1), s, h), ("s2, one coefficient", m, t, s[:7] + [(s[7] + 1) % Q] + s[8:], h),
           ("public key, one coefficient", m, t, s, [(h[0] + 1) % Q] + h[1:]),
           ("norm one above the bound", *make(total(bound + 1, sd), s2)), ("norm twice the bound", *make(total(2 * bound, 1.4 * sd), s2)),
           ("only the s2 half is too long", *make(lambda b: [0] * n, lambda: [min(big, 2047)] * (n // 25 + 1) + small(g(sd))[n // 25 + 1:])),
           ("only the s1 half is too long", *make(total(2 * bound, 1.35 * sd), lambda: small(g(30)))),
           ("norm just above 2^32", *make(wide, s2)), ("a sample of 5q kept", *make(s1, s2, top=5 * Q)),
           ("accept: control", *ok), ("accept: norm on the bound", *make(total(bound, sd), s2)),
           ("accept: largest coefficient, 2047", *make(s1, lambda: [2047] + g(sd * .9)[1:])), ("accept: a sample of 5q - 1", *make(s1, s2, top=5 * Q - 1))]
    if not fixed:
        out += [("accept: empty message", *make(s1, s2, b"")), ("accept: salt and message of 135 bytes", *make(s1, s2, MSG[:95])),
                ("accept: salt and message of 136 bytes", *make(s1, s2, MSG[:96]))]
    for x in (5800, -5800):
        for d, word in ((0, "accept: norm on the bound"), (1, "norm one above the bound")):
            r = (0.8 * (bound - x * x) / (2 * n - 1)) ** .5
            out.append((f"{word}, one coefficient of s1 is {x}", *make(total(bound + d, r, x), lambda r=r: g(r))))
    for name, mm, tt, ss, hh in out:
        got = F.norm(ss, hh, point(tt, mm), mul) <= bound
        assert got == name.startswith("accept"), (name, F.norm(ss, hh, point(tt, mm), mul) / bound)
    return out


def plus_q(v):
    i = next(i for i, x in enumerate(v) if 0 < x < 1000)
    return v[:i] + [v[i] + Q] + v[i + 1:]


def shapes(ok, n=512):
    """Packed-format checks from one honest case: (check, m, t, words of s2, key edit). Key edits: 1 field + q, 2 one word more, 3 one word less."""
    m, t, s, _ = ok
    w = s                                                  # this verifier takes the coefficients one by one
    return [("s2 field written as x + q", m, t, K.words(plus_q(s)), 0), ("key field written as x + q", m, t, w, 1), (f"{n // 16 + 1} words of s2", m, t, w + [0], 0),
            (f"{n // 16 + 1} words of key", m, t, w, 2), (f"{n // 16 - 1} words of key", m, t, w, 3),
            ("salt byte moved to the message", t[39:] + m, t[:39], w, 0), ("message byte moved to the salt", m[1:], t + m[:1], w, 0)]


def short_s2(n, samples, msg):
    """An honest case whose last word of s2 is 32, given without it: the next calldata word may complete it."""
    rng, (ev, inv, _) = random.Random(31), F.ring(n)
    point = lambda salt: [x % Q for x in samples(salt, msg, n) if x < 5 * Q][:n]
    while True:
        s2 = [round(rng.gauss(0, 140)) for _ in range(n - 16)] + [n // 16] + [0] * 15
        e2 = ev @ (np.array(s2) % Q) % Q
        if (e2 != 0).all():
            salt = rng.randbytes(40)
            s1 = [round(rng.gauss(0, 140)) for _ in range(n)]
            h = inv @ ((ev @ ((np.array(point(salt)) - np.array(s1)) % Q) % Q) * np.array([pow(int(x), -1, Q) for x in e2]) % Q) % Q
            return f"{n // 16 - 1} words of s2, the next calldata word completes it", msg, salt, K.words([x % Q for x in s2])[:-1], [int(x) for x in h]


PACKED = K.HEAD + """%s
contract NewTest is %s {
    %s
    function edit(uint256[] memory k, uint256 e) internal pure returns (uint256[] memory r) {
        if (e == 0) return k;
        r = new uint256[](e == 2 ? k.length + 1 : e == 3 ? k.length - 1 : k.length);
        for (uint256 i; i < r.length && i < k.length; ++i) r[i] = k[i];
        if (e == 1) for (uint256 i; i < k.length; ++i) for (uint256 b; b < 256; b += 16)
            if ((k[i] >> b) & 0xffff < 1000) { r[i] += uint256(12289) << b; return r; }
    }
    function test_new() public {
        string memory j = vm.readFile("test/new.json");
        uint256 n = vm.parseJsonUint(j, ".n");
        for (uint256 i; i < n; ++i) {
            string memory p = string.concat(".c", vm.toString(i));
            uint256[] memory k = edit(key(vm.parseJsonUintArray(j, string.concat(p, ".h"))), vm.parseJsonUint(j, string.concat(p, ".e")));
            bytes memory m = vm.parseJsonBytes(j, string.concat(p, ".m"));
            bytes memory t = vm.parseJsonBytes(j, string.concat(p, ".t"));
            uint256[] memory s = vm.parseJsonUintArray(j, string.concat(p, ".s"));
            for (uint256 v; v < V; ++v) {
                string memory r = "reverts";
                try this.ask(v, m, t, s, k) returns (bool ok) { r = ok ? "accepts" : "rejects"; } catch {}
                console2.log(string.concat("RESULT ", vm.toString(i * V + v), " ", r));
            }
        }
    }
}
"""
NTT = "function key(uint256[] memory h) internal pure returns (uint256[] memory) { return %s; }"
IV = "interface IV { function verify(bytes memory h, bytes memory salt, uint256[] memory s2, uint256[] memory k) external view returns (bool); }\n"
HELPER = """function _helper(string memory path) internal returns (address a) {
        string[] memory c = new string[](2); c[0] = "cat"; c[1] = path;
        bytes memory rt = vm.ffi(c); bytes memory init = abi.encodePacked(hex"61", uint16(rt.length), hex"8061000b5f395ff3", rt);
        assembly { a := create(0, add(init, 32), mload(init)) }
    }
    """
ASK = "function ask(uint256 v, bytes memory m, bytes memory t, uint256[] memory s, uint256[] memory k) external view returns (bool) { return IV(a[v]).verify(m, t, s, k); }"


def packed_run(d, names, body, cases):
    """cases: (check, m, t, words of s2, h or key words, key edit)."""
    (d / "test/New.t.sol").write_text(body)
    doc = {f"c{i}": dict(m=hx(m), t=hx(t), s=[hex(x) for x in s], h=[hex(x) for x in h], e=e) for i, (_, m, t, s, h, e) in enumerate(cases)}
    (d / "test/new.json").write_text(json.dumps(dict(n=len(cases), **doc)))
    return forge(d, "test/New.t.sol", [(t, c[0]) for c in cases for t in names])


def suite_packed():
    ok = lambda v: K.fields([int(x, 16) for x in v["s2"]])
    com = [v for v in SUITE if v["scheme"] == "Falcon-512"]
    cases = [(v["check"], unhex(v["message"]), unhex(v["salt"]), [int(x, 16) for x in v["s2"]], v["h"], 0) for v in com]
    a = next(v for v in com if v["check"] == "accept: norm on the bound")
    base = (unhex(a["message"]), unhex(a["salt"]), ok(a), a["h"])
    return cases + [(*x[:4], a["h"], x[4]) for x in shapes(base)] + [(*short_s2(512, shake, MSG), 0)]


def zknox():
    names = ["ZKNOX_falcon", "ZKNOX_falcon_fast", "ZKNOX_falcon_turbo", "ZKNOX_falcon_fused"]
    imp = "".join(f'import "../src/{n}.sol";\n' for n in names) + 'import "../src/ZKNOX_NTT_falcon.sol";\n' + IV
    setup = (HELPER + "uint256 constant V = 4; address[4] a; function setUp() public { address h = _helper(\"test/f1600_170.hex\"); "
             "a = [address(new ZKNOX_falcon()), address(new ZKNOX_falcon_fast(h)), address(new ZKNOX_falcon_turbo(h)), address(new ZKNOX_falcon_fused(h))]; }\n    "
             + NTT % "_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h))" + ASK)
    return packed_run(BUILD / "zknox_falcon", names, PACKED % (imp, "Test", setup), suite_packed())


def party():
    imp = 'import {Falcon512Verifier} from "../src/Falcon512Verifier.sol";\nimport {Falcon512VerifierTest as Base} from "./Falcon512Verifier.t.sol";\nimport "../src/FalconUtils.sol";\n'
    setup = ("uint256 constant V = 1; Falcon512Verifier f; function setUp() public override { f = new Falcon512Verifier(_deployF1600Helper()); }\n    "
             "function key(uint256[] memory h) internal pure returns (uint256[] memory) { return _nttPublicKey(h); }\n    "
             "function ask(uint256, bytes memory m, bytes memory t, uint256[] memory s, uint256[] memory k) external view returns (bool) { return f.verifyPrepared(m, t, s, k); }")
    return packed_run(BUILD / "falcon_others/falcon512_sol", ["falcon512-sol"], PACKED % (imp, "Base", setup), suite_packed())


def ethfalcon(d=BUILD / "zknox_falcon", tag=""):
    sm = keccak_list(K.ethfalcon_stream)
    com = remade(512, sm, MSG)
    ok = next(c for c in com if c[0] == "accept: control")[1:]
    cases = [(n, m, t, K.words(s), h, 0) for n, m, t, s, h in com] + [(*x[:4], ok[3], x[4]) for x in shapes(ok)] + [(*short_s2(512, sm, MSG), 0)]
    setup = ("uint256 constant V = 1; address[1] a; function setUp() public { a = [address(new ZKNOX_ethfalcon())]; }\n    "
             + NTT % "_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h))" + ASK)
    imp = 'import "../src/ZKNOX_ethfalcon.sol";\nimport "../src/ZKNOX_NTT_falcon.sol";\n' + IV
    return packed_run(d, ["ZKNOX_ethfalcon" + tag], PACKED % (imp, "Test", setup), cases)


def zknox_main():
    """The two verifiers that ETHFALCON keeps on its main branch, at 70ba38a."""
    src, d = TOOLS / "src/falcon", BUILD / "zknox_falcon_main"
    shutil.copytree(src, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".git", "out", "cache", "*.t.sol", "node_modules", "*.py", "script"))
    shutil.copytree(BUILD / "zknox_falcon/lib", d / "lib", dirs_exist_ok=True)
    shutil.copy(BUILD / "zknox_falcon/foundry.toml", d / "foundry.toml")
    setup = ("uint256 constant V = 1; address[1] a; function setUp() public { a = [address(new ZKNOX_falcon())]; }\n    "
             + NTT % "_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h))" + ASK)
    imp = 'import "../src/ZKNOX_falcon.sol";\nimport "../src/ZKNOX_NTT_falcon.sol";\n' + IV
    return packed_run(d, ["ZKNOX_falcon main"], PACKED % (imp, "Test", setup), suite_packed()) + ethfalcon(d, " main")


def falcon1024():
    com = remade(1024, shake, MSG)
    ok = next(c for c in com if c[0] == "accept: control")[1:]
    kw = lambda h: [int.from_bytes(onchain_key(h)[i:i + 32], "big") for i in range(0, 2048, 32)]
    cases = [(n, m, t, K.words(s), kw(h), 0) for n, m, t, s, h in com] + [(*x[:4], kw(ok[3]), x[4]) for x in shapes(ok, 1024)]
    x = short_s2(1024, shake, MSG)
    cases.append((*x[:4], kw(x[4]), 0))
    setup = HELPER + "uint256 constant V = 1; address[1] a; function setUp() public { a = [address(new ZKNOX_falcon1024(_helper(\"test/f1600_zknox.hex\")))]; }\n    " + NTT % "h" + ASK
    return packed_run(BUILD / "zknox_falcon1024", ["ZKNOX_falcon1024"], PACKED % ('import "../src/ZKNOX_falcon1024.sol";\n' + IV, "Test", setup), cases)


BYTES = K.HEAD + """%s
contract NewTest is Test {
    H h;
    function setUp() public { h = new H(); }
    function test_new() public {
        string memory j = vm.readFile("test/new.json");
        uint256 n = vm.parseJsonUint(j, ".n");
        for (uint256 i; i < n; ++i) {
            string memory p = string.concat(".c", vm.toString(i));
            string memory r = "reverts";
            try h.run(%s) returns (bool ok) { r = ok ? "accepts" : "rejects"; } catch {}
            console2.log(string.concat("RESULT ", vm.toString(i), " ", r));
        }
    }
}
"""


def quantumaccount():
    raw = lambda f: b"".join(int(x).to_bytes(2, "big") for x in f)
    com = remade(512, shake, b"pay the owner".ljust(32, b"\0"), fixed=True)
    m, t, s, h = next(c for c in com if c[0] == "accept: control")[1:]
    pk = lambda h, head=b"\x09\x01": head + raw(h)
    cases = [(n, pk(hh), mm, tt + raw(ss)) for n, mm, tt, ss, hh in com]
    cases += [("s2 field written as x + q", pk(h), m, t + raw(plus_q(s))), ("key field written as x + q", pk(plus_q(h)), m, t + raw(s)),
              ("signature one byte longer", pk(h), m, t + raw(s) + b"\0"), ("signature one byte shorter", pk(h), m, (t + raw(s))[:-1]),
              ("key one byte longer", pk(h) + b"\0", m, t + raw(s)), ("key one byte shorter", pk(h)[:-1], m, t + raw(s)),
              ("empty signature", pk(h), m, b""), ("empty key", b"", m, t + raw(s)), ("key header for degree 1024", pk(h, b"\x0a\x01"), m, t + raw(s))]
    d = BUILD / "falcon_others/quantumaccount"
    head = ('import {Falcon} from "../src/Falcon512.sol";\ncontract H { Falcon f = new Falcon(); function run(bytes calldata pk, bytes calldata m, bytes calldata s) '
            "external view returns (bool) { return f.verifySignature(s, bytes32(m), f.loadPublicKey(pk)); } }")
    (d / "test/New.t.sol").write_text(BYTES % (head, f"{K.B('pk')}, {K.B('m')}, {K.B('s')}"))
    (d / "test/new.json").write_text(json.dumps(dict(n=len(cases), **{f"c{i}": dict(pk=hx(p), m=hx(mm), s=hx(ss)) for i, (_, p, mm, ss) in enumerate(cases)})))
    return forge(d, "test/New.t.sol", [("QuantumAccount", c[0]) for c in cases])


def tetration():
    com = remade(512, keccak_list(K.tetration_stream), MSG)
    m, t, s, h = next(c for c in com if c[0] == "accept: control")[1:]
    w = s                                                  # this verifier takes the coefficients one by one
    cases = list(com)
    cases += [("s2 field written as x + q", m, t, plus_q(s), h), ("key field written as x + q", m, t, w, plus_q(h)), ("513 coefficients of s2", m, t, w + [0], h),
              ("513 key coefficients", m, t, w, h + [0]), ("511 key coefficients", m, t, w, h[:-1]), ("511 coefficients of s2", m, t, w[:-1], h),
              ("salt byte moved to the message", m + t[:1], t[1:], w, h), ("message byte moved to the salt", m[:-1], m[-1:] + t, w, h)]
    d = BUILD / "falcon_others/tetration_falcon"
    head = ('import {Falcon} from "../src/Falcon.sol";\ncontract H { Falcon f = new Falcon(); function run(bytes memory m, bytes memory t, uint256[] memory s, uint256[] memory k) '
            "external view returns (bool) { int256[] memory c; assembly { c := s } f.verify(m, Falcon.Signature(t, c), k); return true; } }")
    (d / "test/New.t.sol").write_text(BYTES % (head, f"{K.B('m')}, {K.B('t')}, {K.U('s')}, {K.U('h')}"))
    (d / "test/new.json").write_text(json.dumps(dict(n=len(cases), **{f"c{i}": dict(m=hx(mm), t=hx(tt), s=[hex(x) for x in ss], h=[hex(x) for x in hh])
                                                                      for i, (_, mm, tt, ss, hh) in enumerate(cases)})))
    return forge(d, "test/New.t.sol", [("Tetration", c[0]) for c in cases])


ALL = dict(lms=lms, zknox=zknox, party=party, ethfalcon=ethfalcon, zknox_main=zknox_main, falcon1024=falcon1024, quantumaccount=quantumaccount, tetration=tetration)

if __name__ == "__main__":
    path = HERE / "results/census_new.csv"
    rows = list(csv.DictReader(open(path, encoding="utf-8"))) if path.exists() else []
    for name in sys.argv[1:] or ALL:
        got = [dict(run=name, target=t, check=c, outcome=o, wrong="yes" if (o == "accepts") != c.startswith("accept") else "") for t, c, o in ALL[name]()]
        rows = [r for r in rows if r["run"] != name] + got
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, ["run", "target", "check", "outcome", "wrong"])
            w.writeheader()
            w.writerows(rows)
        for t in dict.fromkeys(r["target"] for r in got):
            r = [x for x in got if x["target"] == t]
            print(t, len(r), "vectors, wrong:", [(x["check"], x["outcome"]) for x in r if x["wrong"]], flush=True)
