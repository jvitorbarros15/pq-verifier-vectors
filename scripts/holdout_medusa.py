"""Medusa, a coverage-guided fuzzer, on the 55 mutants of the registered test that can change an answer ("Additions" in PROTOCOL.md).

One contract holds the original and all mutants of a target. A call takes one of the honest signatures, makes one or two edits to its fields and
compares every mutant's answer with the original's. Medusa picks the arguments, keeps the calls that reach new code and mutates them.
Usage: python holdout_medusa.py <target> <seconds> [workers]     Writes results/holdout_<target>_medusa.csv"""
import csv
import json
import os
import re
import shutil
import subprocess
import sys

import auto_mutants as A
import holdout as H

TOOL = H.WORK.parent.parent / "medusa"
CONTRACT = dict(atlas="LmsVerifier", coldai="LMS", quantum="Falcon", tetration="Falcon")
# fields of a part: (first byte, last byte, width)
FIELDS = dict(
    atlas=dict(p=[(0, 8, 4), (8, 24, 16), (24, 56, 32)], s=[(0, 8, 4), (8, 1128, 32), (1128, 1132, 4), (1132, 0, 32)]),
    coldai=dict(p=[(8, 24, 16), (24, 56, 32)], s=[(0, 8, 4), (8, 2184, 32), (2184, 2188, 4), (2188, 0, 32)]),
    quantum=dict(p=[(0, 2, 1), (2, 0, 2)], s=[(0, 40, 1), (40, 0, 2)]),
    tetration=dict(p=[(0, 0, 2)], t=[(0, 0, 1)], s=[(0, 0, 2)]))
CALL = dict(
    atlas=("LmsVerifier f = new LmsVerifier();", "return f.verify(p, m, s);"),
    coldai=("", "return LMS.verify(bytes16(p[8:24]), bytes32(p[24:56]), m, s);"),
    quantum=("Falcon f = new Falcon();", "return f.verifySignature(s, bytes32(m), f.loadPublicKey(p));"),
    tetration=("Falcon f = new Falcon();", "t; int256[] memory c = wide(s); f.verify(m, Falcon.Signature(t, c), uwide(p)); return true;"))
WIDE = """    function wide(bytes calldata b) internal pure returns (int256[] memory r) { r = new int256[](b.length / 2); for (uint256 i; i < r.length; ++i) r[i] = int256(uint256(uint16(bytes2(b[2 * i:2 * i + 2])))); }
    function uwide(bytes calldata b) internal pure returns (uint256[] memory r) { r = new uint256[](b.length / 2); for (uint256 i; i < r.length; ++i) r[i] = uint16(bytes2(b[2 * i:2 * i + 2])); }
"""
MAIN = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
%(imports)s
interface IRun { function run(bytes calldata p, bytes calldata m, bytes calldata t, bytes calldata s) external view returns (bool); }
%(data)s
contract Fuzz {
    IRun o; IRun[] v; bool[%(n)d] public different; address[] d;
    uint256 public cases; uint256 public accepted;
    constructor() payable { o = IRun(address(new R0())); %(deploy)s %(seeds)s for (uint8 i; i < d.length; ++i) require(ask(o, load(i))); }

    function ask(IRun f, bytes[4] memory x) internal view returns (bool) {
        try f.run(x[0], x[1], x[2], x[3]) returns (bool a) { return a; } catch { return false; }
    }
    function put(bytes memory b, uint256 at, uint256 w, uint256 val) internal pure {
        for (uint256 i; i < w && at + i < b.length; ++i) b[at + i] = bytes1(uint8(val >> (8 * (w - 1 - i))));
    }
    function get(bytes memory b, uint256 at, uint256 w) internal pure returns (uint256 r) {
        for (uint256 i; i < w && at + i < b.length; ++i) r |= uint256(uint8(b[at + i])) << (8 * (w - 1 - i));
    }
    function resize(bytes memory b, uint256 n) internal pure returns (bytes memory r) {
        r = new bytes(n);
        for (uint256 i; i < n && i < b.length; ++i) r[i] = b[i];
    }
    function edit(bytes[4] memory x, uint32 e, uint256 val) internal pure {
        uint256 kind = uint8(e >> 8); uint256 field = e >> 16; uint256 k = uint8(e) %% 4; bytes memory b = x[k];
        kind %%= 8;
        if (kind == 0) { x[k] = resize(b, b.length + 1 + val %% 64); return; }
        if (kind == 1) { x[k] = resize(b, b.length > 1 + val %% 64 ? b.length - 1 - val %% 64 : 0); return; }
        if (b.length == 0) return;
        (uint256 at, uint256 w) = place(k, field, b.length);
        uint256 old = get(b, at, w); uint256 top = w == 32 ? type(uint256).max : (1 << (8 * w)) - 1;
        unchecked {
            if (kind == 2) old = val; else if (kind == 3) old += 1; else if (kind == 4) old -= 1; else if (kind == 5) old += %(q)d;
            else if (kind == 6) old ^= 1 << (val %% (8 * w)); else old = val %% 16;
        }
        put(b, at, w, old & top);
    }
    function place(uint256 k, uint256 field, uint256 len) internal pure returns (uint256, uint256) {
%(places)s
        return (field %% len, 1);
    }
    // an edit: the low byte is the part, the next the kind, the high 16 bits the field
    function one(uint8 seed, uint32 e, uint256 val) public { bytes[4] memory x = load(seed); edit(x, e, val); compare(x); }
    function two(uint8 seed, uint32 e, uint256 val, uint32 e2, uint256 val2) public { bytes[4] memory x = load(seed); edit(x, e, val); edit(x, e2, val2); compare(x); }
    function load(uint8 seed) internal view returns (bytes[4] memory) { return abi.decode(ISeed(d[seed %% d.length]).get(), (bytes[4])); }
    function compare(bytes[4] memory x) internal {
%(fix)s
        bool a = ask(o, x);
        ++cases; if (a) ++accepted;
        for (uint256 i; i < %(n)d; ++i) if (!different[i] && ask(v[i], x) != a) different[i] = true;
    }
%(props)s
}
"""


def build(name):
    t = H.ready(name)
    judge = {r["id"] for r in csv.DictReader(open(H.HERE / "results/holdout_judge.csv", encoding="utf-8")) if r["majority"] == "CAN" and r["new"] == "True"}
    muts = [p for p in A.mutants(t) if f"{name}-{p[6]}" in judge]
    d = H.WORK / f"{name}_medusa"
    shutil.rmtree(d, ignore_errors=True)
    src = (t["base"] / t["file"]).read_text(encoding="utf-8")
    shutil.copytree(t["base"] / "src", d / "common")
    c, imports = CONTRACT[name], []
    for i, text in enumerate([src, *(p[5] for p in muts)]):
        (d / f"v{i}").mkdir(parents=True)
        (d / f"v{i}" / t["file"].split("/")[1]).write_text(re.sub(r'(from|import) "\./', r'\1 "../common/', text), encoding="utf-8")
        f, body = CALL[name]
        (d / f"v{i}/Run.sol").write_text(f'// SPDX-License-Identifier: MIT\npragma solidity 0.8.30;\nimport {{{c}}} from "./{t["file"].split("/")[1]}";\ncontract R{i} {{ {f}\n' + (WIDE if name == "tetration" else "")
                                         + f"    function run(bytes calldata p, bytes calldata m, bytes calldata t, bytes calldata s) external view returns (bool) {{ {'' if name == 'tetration' else 't; '}{body} }}\n}}\n")
        imports.append(f'import {{R{i}}} from "./v{i}/Run.sol";')
    honest = [x[3] for x in t["cases"] if x[0] == "honest"][:5]
    order = "pmts"
    data = ["interface ISeed { function get() external pure returns (bytes memory); }"]
    for i, x in enumerate(honest):
        arr = ", ".join(f'bytes(hex"{x.get(k, "0x")[2:]}")' for k in order)
        data.append(f"contract Seed{i} {{ function get() external pure returns (bytes memory) {{ bytes[4] memory x = [{arr}]; return abi.encode(x); }} }}")
    places = []
    for part, fs in FIELDS[name].items():
        k = order.index(part)
        size = " + ".join(f"({f'{b}' if b else 'len'} - {a}) / {w}" for a, b, w in fs)
        lines = [f"        if (k == {k} && len > {max(b or a for a, b, _ in fs)}) {{ uint256 f = field % ({size});"]
        for a, b, w in fs:
            n = f"({b if b else 'len'} - {a}) / {w}"
            lines.append(f"            if (f < {n}) return ({a} + f * {w}, {w}); f -= {n};")
        places.append("\n".join(lines) + "\n        }")
    n = len(muts)
    main = MAIN % dict(imports="\n".join(imports), data="\n".join(data), n=n, q=H.Q if name in ("quantum", "tetration") else 256, places="\n".join(places),
                       deploy=" ".join(f"v.push(IRun(address(new R{i + 1}())));" for i in range(n)), seeds=" ".join(f"d.push(address(new Seed{i}()));" for i in range(len(honest))),
                       fix="        x[1] = resize(x[1], 32);" if name == "quantum" else "",
                       props="\n".join(f"    function property_{p[6]}() public view returns (bool) {{ return !different[{i}]; }}" for i, p in enumerate(muts)))
    (d / "Fuzz.sol").write_text(main)
    if name == "tetration":
        shutil.copytree(H.K.FORGE_STD, d / "fstd")
    opt = dict(quantum="--optimize", tetration="").get(name, "--optimize --via-ir")
    (d / "bin").mkdir()
    (d / "bin/solc.bat").write_text(f'@"{TOOL}\\solc-real.exe" {opt} --evm-version prague {"forge-std/=fstd/src/" if name == "tetration" else ""} %*\n')
    return d, muts


def main():
    name, seconds, workers = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]) if len(sys.argv) > 3 else 3
    d, muts = build(name)
    subprocess.run([str(TOOL / "medusa.exe"), "init", "solc", "--out", "medusa.json"], cwd=d, capture_output=True, check=True)
    cfg = json.loads((d / "medusa.json").read_text())
    f = cfg["fuzzing"]
    f.update(workers=workers, timeout=seconds, callSequenceLength=10, workerResetLimit=1000, targetContracts=["Fuzz"], coverageFormats=[], corpusDirectory="corpus", transactionGasLimit=30_000_000_000, shrinkLimit=0)
    f["testing"].update(stopOnFailedTest=False, testViewMethods=False)
    f["testing"]["assertionTesting"]["enabled"] = f["testing"]["optimizationTesting"]["enabled"] = False
    cfg["compilation"]["platformConfig"]["target"] = "Fuzz.sol"
    cfg["slither"]["useSlither"] = False
    cfg["logging"]["noColor"] = True
    (d / "medusa.json").write_text(json.dumps(cfg, indent=1))
    env = {**os.environ, "PATH": f"{d / 'bin'};" + os.environ["PATH"]}
    p = subprocess.run([str(TOOL / "medusa.exe"), "fuzz", "--config", "medusa.json"], cwd=d, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=seconds + 1800)
    (d / "medusa.log").write_text(p.stdout + p.stderr, encoding="utf-8")
    failed = set(re.findall(r"\[FAILED\].*?property_(\w+)\(", p.stdout))
    passed = set(re.findall(r"\[PASSED\].*?property_(\w+)\(", p.stdout))
    calls = [c.replace(",", "") for c in re.findall(r"calls:\s+([\d,]+)", p.stdout)]
    print(name, "calls", calls[-1:] , "found", len(failed), "not found", len(passed), "of", len(muts), flush=True)
    if len(failed) + len(passed) != len(muts):
        print((p.stdout[-3000:] + p.stderr[-2000:]).encode("ascii", "replace").decode())
        sys.exit(1)
    with open(H.HERE / f"results/holdout_{name}_medusa.csv", "w", newline="", encoding="utf-8") as fo:
        w = csv.writer(fo)
        w.writerow(["id", "seconds", "workers", "calls", "found"])
        for q in muts:
            w.writerow([f"{name}-{q[6]}", seconds, workers, calls[-1] if calls else "", "yes" if q[6] in failed else ""])


if __name__ == "__main__":
    main()
