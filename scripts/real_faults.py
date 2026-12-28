"""The vectors of rounds 1 to 3 on verifiers as they were before a published fix ("Real faults" in PROTOCOL.md).

Each version comes from the public history of the project. The cases are the ones census_new.py makes for the fixed version.
Usage: python real_faults.py [name ...]
Writes results/real_faults.csv"""
from config import TOOLS
import csv
import json
import shutil
import subprocess
import sys
from pathlib import Path

import census_new as N

HIST, WORK = TOOLS / "src/history", TOOLS / "build/history"
Z4 = N.BUILD / "zknox_falcon_main"
CALL = N.NTT % "_ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(h))" + N.ASK
# the entry point that takes bytes: salt || 32 words of s2, and the address where setKey stored the key
ENTRY = """interface IW { function setKey(bytes memory k) external returns (bytes memory); function verify(bytes calldata p, bytes32 d, bytes calldata s) external view returns (bytes4); }
contract EntryTest is Test {
    %s
    function test_entry() public {
        string memory j = vm.readFile("test/entry.json");
        IW f = IW(address(new %s()));
        uint256[] memory k = _ZKNOX_NTT_Compact(_ZKNOX_NTTFW_vectorized(vm.parseJsonUintArray(j, ".h")));
        bytes memory p = f.setKey(abi.encode(k));
        bytes32 m = vm.parseJsonBytes32(j, ".m");
        bytes memory s = vm.parseJsonBytes(j, ".s");
        bytes memory cut = new bytes(s.length - 1);
        for (uint256 i; i < cut.length; ++i) cut[i] = s[i];
        ask(0, f, p, m, s);
        ask(1, f, p, m, abi.encodePacked(s, hex"00"));
        ask(2, f, p, m, cut);
        ask(3, f, abi.encodePacked(p, hex"00"), m, s);
    }
    function ask(uint256 i, IW f, bytes memory p, bytes32 m, bytes memory s) internal view {
        string memory r = "reverts";
        try f.verify(p, m, s) returns (bytes4 a) { r = a == IW.verify.selector ? "accepts" : "rejects"; } catch {}
        console2.log(string.concat("RESULT ", vm.toString(i), " ", r));
    }
}
"""
ENTRIES = ["accept: control", "padded one byte too long", "signature cut by one byte", "key one byte longer"]


def checkout(repo, commit, base):
    """The src folder of a commit inside a copy of the census project, which has the build settings and libraries."""
    d = WORK / f"{repo}_{commit}"
    if not d.exists():
        shutil.copytree(base, d, ignore=lambda at, names: {"src", "out", "cache"} & set(names) if Path(at) == base else ())
        tar = subprocess.run(["git", "-C", str(HIST / repo), "archive", commit, "src"], capture_output=True, check=True).stdout
        subprocess.run(["tar", "-x", "-C", str(d)], input=tar, check=True)
    return d


def packed(commit, name):
    d = checkout("ETHFALCON", commit, Z4)
    if name == "ZKNOX_ethfalcon":
        return [(c, o) for _, c, o in N.ethfalcon(d)]
    imp = f'import "../src/{name}.sol";\nimport "../src/ZKNOX_NTT_falcon.sol";\n' + N.IV
    setup = f"uint256 constant V = 1; address[1] a; function setUp() public {{ a = [address(new {name}())]; }}\n    " + CALL
    return [(c, o) for _, c, o in N.packed_run(d, [name], N.PACKED % (imp, "Test", setup), N.suite_packed())]


def entry(commit, name):
    d = checkout("ETHFALCON", commit, Z4)
    stream = None if name == "ZKNOX_falcon" else N.keccak_list(N.K.ethfalcon_stream)
    msg = bytes(range(32))
    _, m, t, s, h = next(c for c in N.remade(512, stream or N.shake, msg) if c[0] == "accept: control")
    words = b"".join(x.to_bytes(32, "big") for x in N.K.words(s))
    (d / "test/entry.json").write_text(json.dumps(dict(m=N.hx(m), s=N.hx(t + words), h=[hex(x) for x in h])))
    imp = f'import "../src/{name}.sol";\nimport "../src/ZKNOX_NTT_falcon.sol";\n'
    (d / "test/New.t.sol").write_text(N.K.HEAD + imp + ENTRY % ("", name))
    return [(c, o) for c, o in N.forge(d, "test/New.t.sol", [(c,) for c in ENTRIES])]


def tetration(commit):
    base = N.BUILD / "falcon_others/tetration_falcon"
    d = checkout("falcon-solidity", commit, base)
    keep, N.forge = N.forge, lambda *a, **k: a
    try:
        _, path, labels = N.tetration()
    finally:
        N.forge = keep
    for f in ("New.t.sol", "new.json"):
        shutil.copy(base / "test" / f, d / "test" / f)
    return [(c, o) for _, c, o in N.forge(d, path, labels)]


RUNS = {}
for c in ("494cf10", "d115297"):
    RUNS[f"tetration {c}"] = lambda c=c: tetration(c)
for n in ("ZKNOX_falcon", "ZKNOX_ethfalcon"):
    for c in ("03ed0d6", "7d5ecd4", "c8fe3f1", "488da0b"):
        RUNS[f"{n} {c}"] = lambda c=c, n=n: packed(c, n)
        RUNS[f"{n} {c} bytes"] = lambda c=c, n=n: entry(c, n)


def main():
    path = N.HERE / "results/real_faults.csv"
    rows = list(csv.DictReader(open(path, encoding="utf-8"))) if path.exists() else []
    for name in sys.argv[1:] or RUNS:
        got = [dict(version=name, check=c, outcome=o, wrong="yes" if (o == "accepts") != c.startswith("accept") else "") for c, o in RUNS[name]()]
        rows = [r for r in rows if r["version"] != name] + got
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, ["version", "check", "outcome", "wrong"])
            w.writeheader()
            w.writerows(rows)
        print(name, len(got), "wrong:", [(r["check"], r["outcome"]) for r in got if r["wrong"]], flush=True)


if __name__ == "__main__":
    main()
