"""Round 3's Falcon-1024 vectors on ZKNOX_falcon1024. Four of the six fit; the other two edit a key header that this packed format does not have.
Usage: python census_1024.py     Appends to results/census_new.csv as run falcon1024_r3"""
import csv
import json

import census_new as N

Z, K, Q = __import__("auto_fuzz"), N.K, N.Q
cases = []
for v in json.loads((N.HERE / "vectors/check_vectors_3.json").read_text()):
    if v["scheme"] == "Falcon-1024 encoded" and "header" not in v["check"]:
        p, m, s = (N.unhex(v[k]) for k in ("publicKey", "message", "signature"))
        s2, used = Z.decompress(s[41:], 1024)
        b = int.from_bytes(p[1:], "big")
        h = [b >> 14 * (1023 - i) & 0x3FFF for i in range(1024)]
        c = [x % Q for x in N.shake(s[1:41], m, 1024) if x < 5 * Q][:1024]
        _, _, mul = N.F.ring(1024)
        assert p[0] == 10 and (N.F.norm([x % Q for x in s2], h, c, mul) <= N.PARAMS[1024][2]) == (v["expected"] == "accept"), v["check"]
        words = [int.from_bytes(N.onchain_key(h)[i:i + 32], "big") for i in range(0, 2048, 32)]
        cases.append((v["check"], m, s[1:41], K.words([x % Q for x in s2]), words, 0))
setup = N.HELPER + "uint256 constant V = 1; address[1] a; function setUp() public { a = [address(new ZKNOX_falcon1024(_helper(\"test/f1600_zknox.hex\")))]; }\n    " + N.NTT % "h" + N.ASK
got = N.packed_run(N.BUILD / "zknox_falcon1024", ["ZKNOX_falcon1024"], N.PACKED % ('import "../src/ZKNOX_falcon1024.sol";\n' + N.IV, "Test", setup), cases)
new = [dict(run="falcon1024_r3", target=t, check=c, outcome=o, wrong="yes" if (o == "accepts") != c.startswith("accept") else "") for t, c, o in got]
path = N.HERE / "results/census_new.csv"
rows = [r for r in csv.DictReader(open(path, encoding="utf-8")) if r["run"] != "falcon1024_r3"] + new
with open(path, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, ["run", "target", "check", "outcome", "wrong"])
    w.writeheader()
    w.writerows(rows)
print(*new, sep="\n")
