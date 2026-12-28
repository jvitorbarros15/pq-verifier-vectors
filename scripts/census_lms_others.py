"""Runs the LMS and HSS negative cases against three LMS verifiers by other authors.

  KBryan/post-quantum-agent-authority 3744fc8   HSS and LMS, all SHA-256/32 sets: the five vectors as they are
  Atlas3DSS/atlas-omni-wallet bf6cdfb           one level, W8 only
  ColdAI-org/quantum-safe-hbar 98e0c6d          one level, H10/W4 only
The last two accept one parameter set each, so the same changes are applied to LMS signatures taken from
the RFC 8554 test cases in that set. Usage: python census_lms_others.py
"""
from config import FORGE, ROOT, TOOLS
import csv
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

HERE = ROOT
EXT = TOOLS / "src/census-ext"
WORK = TOOLS / "build/census/lms_others"
P = {1: 265, 2: 133, 3: 67, 4: 34}
W = {1: 1, 2: 2, 3: 4, 4: 8}
LS = {1: 7, 2: 6, 3: 4, 4: 0}
u32 = lambda n: n.to_bytes(4, "big")
sha = lambda b: hashlib.sha256(b).digest()

TEST = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;
import {Test} from "forge-std/Test.sol";
import {console2} from "forge-std/console2.sol";
import {LmsVerifier as KBryan} from "../src/KBryan.sol";
import {LmsVerifier as Atlas} from "../src/Atlas.sol";
import {LMS as ColdAI} from "../src/ColdAI.sol";
contract H {
    Atlas a = new Atlas();
    function run(uint256 t, bytes calldata pk, bytes calldata m, bytes calldata sig) external view returns (bool ok) {
        if (t == 0) (ok,) = KBryan.verifyHss(pk, sig, m);
        else if (t == 1) ok = a.verify(pk, m, sig);
        else ok = ColdAI.verify(bytes16(pk[8:24]), bytes32(pk[24:56]), m, sig);
    }
}
contract CensusTest is Test {
    function test_census() public {
        string memory j = vm.readFile("test/vectors/census.json");
        string[] memory ids = vm.parseJsonStringArray(j, ".ids");
        uint256[] memory t = vm.parseJsonUintArray(j, ".t");
        bytes[] memory pk = vm.parseJsonBytesArray(j, ".pk");
        bytes[] memory m = vm.parseJsonBytesArray(j, ".m");
        bytes[] memory s = vm.parseJsonBytesArray(j, ".s");
        H h = new H();
        for (uint256 i; i < ids.length; ++i) {
            string memory r = "reverts";
            try h.run(t[i], pk[i], m[i], s[i]) returns (bool ok) { r = ok ? "accepts" : "rejects"; } catch {}
            console2.log(string.concat("RESULT ", ids[i], " ", r));
        }
    }
}
"""


def lms_len(pk):
    return 40 + 32 * P[pk[7]] + 4 + 32 * 5 * (pk[3] - 4)


def root(pk, msg, sig):
    """RFC 8554 Algorithm 6a: the root a signature leads to, and the leaf input for grinding."""
    ots, h, I, q = pk[7], 5 * (pk[3] - 4), pk[8:24], int.from_bytes(sig[:4], "big")
    w, p = W[ots], P[ots]
    Q = sha(I + u32(q) + b"\x81\x81" + sig[8:40] + msg)
    dig = [int.from_bytes(Q, "big") >> (256 - w * (i + 1)) & (2**w - 1) for i in range(256 // w)]
    ck = (sum(2**w - 1 - d for d in dig) << LS[ots]) & 0xFFFF
    dig += [ck >> (16 - w * (i + 1)) & (2**w - 1) for i in range(p - len(dig))]
    k = hashlib.sha256(I + u32(q) + b"\x80\x80")
    for i, a in enumerate(dig):
        t = sig[40 + 32 * i:72 + 32 * i]
        for j in range(a, 2**w - 1):
            t = sha(I + u32(q) + i.to_bytes(2, "big") + bytes([j]) + t)
        k.update(t)
    r, t, path = 2**h + q, None, sig[44 + 32 * p:]
    t = sha(I + u32(r) + b"\x82\x82" + k.digest())
    nodes = [(r, t)]
    for i in range(h):
        s = path[32 * i:32 * i + 32]
        t = sha(I + u32(r >> 1) + b"\x83\x83" + (s + t if r & 1 else t + s))
        r >>= 1
        nodes.append((r, t))
    return t, nodes


def grind(pk, msg, sig, bits=16):
    """Another message, last path node ground until the root agrees on its first 16 bits."""
    _, nodes = root(pk, msg, sig)
    r, t = nodes[-2]
    I, want = pk[8:24], pk[24:26]
    for n in range(1 << 22):
        s = n.to_bytes(32, "big")
        if sha(I + u32(r >> 1) + b"\x83\x83" + (s + t if r & 1 else t + s))[:2] == want:
            return sig[:-32] + s
    raise SystemExit("no path found")


def single_level(t, pk, msg, sig):
    """The LMS cases for a one-level verifier, from one honest signature."""
    assert root(pk, msg, sig)[0] == pk[24:56] and len(sig) == lms_len(pk)
    evil = b"pay the attacker".ljust(32, b"\0")
    h, typ = 5 * (pk[3] - 4), 40 + 32 * P[pk[7]]
    put = lambda at, n: sig[:at] + u32(n) + sig[at + 4:]
    return [("control_valid", t, pk, msg, sig), ("msg_unbound", t, pk, evil, sig),
            ("root_16bit", t, pk, evil, grind(pk, evil, sig)), ("siglen_ge", t, pk, msg, sig + b"\0"),
            ("probe_truncated", t, pk, msg, sig[:-1]), ("probe_leaf_out_of_range", t, pk, msg, put(0, int.from_bytes(sig[:4], "big") + 2**h)),
            ("probe_ots_type", t, pk, msg, put(4, pk[7] % 4 + 1)), ("probe_lms_type", t, pk, msg, put(typ, pk[3] + 1))]


def main():
    hx = lambda s: bytes.fromhex(s[2:])
    d = json.loads((HERE / "lms_base/test/vectors/lms.json").read_text())
    # every LMS signature inside the published HSS signatures: the upper ones sign the next public key
    found = {}
    for pk, msg, sig in zip(d["hss_pub"], d["hss_msg"], d["hss_sig"]):
        pk, msg, sig = hx(pk), hx(msg), hx(sig)
        cur, off = pk[4:], 4
        for lvl in range(pk[3]):
            if not (5 <= cur[3] <= 9 and 1 <= cur[7] <= 4):
                break                                  # a 24-byte or SHAKE set
            end = off + lms_len(cur)
            nxt = sig[end:end + 56] if lvl < pk[3] - 1 else msg
            found.setdefault((cur[3], cur[7]), (cur, nxt, sig[off:end]))
            cur, off = nxt, end + 56
    print("parameter sets (LMS type, OTS type) with a published signature:", sorted(found))
    cases = []
    for v in json.loads((HERE / "vectors/negative_vectors.json").read_text()):
        if v["scheme"] in ("LMS", "HSS"):
            pk, m, s = hx(v["publicKey"]), hx(v["message"]), hx(v["signature"])
            if v["scheme"] == "LMS":
                pk, s = u32(1) + pk, u32(0) + s
            cases.append((v["id"], 0, pk, m, s))
    i = next(i for i, p in enumerate(d["hss_pub"]) if hx(p)[3] == 2)
    pk, m, s = hx(d["hss_pub"][i]), hx(d["hss_msg"][i]), hx(d["hss_sig"][i])
    cases += [("control_valid_hss", 0, pk, m, s), ("control_valid_lms", 0, u32(1) + found[5, 4][0], found[5, 4][1], u32(0) + found[5, 4][2])]
    cases += single_level(1, *found[5, 4])
    cases += single_level(2, *found[6, 3])
    names = {0: "KBryan LmsVerifier 3744fc8", 1: "Atlas3DSS LmsVerifier bf6cdfb", 2: "ColdAI LMS 98e0c6d"}
    (WORK / "src").mkdir(parents=True, exist_ok=True)
    (WORK / "test/vectors").mkdir(parents=True, exist_ok=True)
    if not (WORK / "lib/forge-std").exists():
        shutil.copytree(str(TOOLS / "src/skale/lib/forge-std"), WORK / "lib/forge-std")
    for src, dst in (("post-quantum-agent-authority/contracts/src/LmsVerifier.sol", "KBryan"),
                     ("atlas-omni-wallet/torture/onchain_verify/contracts/LmsVerifier.sol", "Atlas"),
                     ("quantum-safe-hbar/contracts/src/LMS.sol", "ColdAI")):
        shutil.copy(EXT / src, WORK / f"src/{dst}.sol")
    (WORK / "foundry.toml").write_text('[profile.default]\nsolc_version = "0.8.30"\nevm_version = "osaka"\noptimizer = true\n'
                                       'via_ir = true\nfs_permissions = [{ access = "read", path = "./test/vectors" }]\n')
    (WORK / "test/Census.t.sol").write_text(TEST)
    x = lambda b: "0x" + b.hex()
    (WORK / "test/vectors/census.json").write_text(json.dumps(dict(ids=[f"{c[1]}:{c[0]}" for c in cases], t=[c[1] for c in cases],
        pk=[x(c[2]) for c in cases], m=[x(c[3]) for c in cases], s=[x(c[4]) for c in cases])))
    r = subprocess.run([FORGE, "test", "--threads", "2", "--gas-limit", "100000000000", "-vv"], cwd=WORK, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=280)
    log = r.stdout + r.stderr
    (HERE / "results/census_lms_others.log").write_text(log, encoding="utf-8")
    rows = [dict(target=names[int(t)], vector=v, outcome=o) for t, v, o in re.findall(r"RESULT (\d):(\S+) (\S+)", log)]
    if len(rows) != len(cases):
        raise SystemExit(log[-3000:])
    with open(HERE / "results/census_lms_others.csv", "w", newline="") as f:
        w = csv.DictWriter(f, ["target", "vector", "outcome"])
        w.writeheader()
        w.writerows(rows)
    for row in rows:
        print(row["target"], "|", row["vector"], "|", row["outcome"])


if __name__ == "__main__":
    main()
