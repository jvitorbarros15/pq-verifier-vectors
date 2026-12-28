"""The LMS vectors against Python verifiers of two teams: SKALE's lms_ref.py, which made the expected answers, and KBryan's frame/lms.py (one level only).
Usage: python cross_check.py"""
from config import ROOT, TOOLS
import importlib.util
import json
from pathlib import Path

import lms_mutants as M

HERE = ROOT
sp = importlib.util.spec_from_file_location("kbryan_lms", str(TOOLS / "src/census-ext/post-quantum-agent-authority/frame/lms.py"))
B = importlib.util.module_from_spec(sp)
sp.loader.exec_module(B)
u32 = M.L.u32str
bx = lambda s: bytes.fromhex(s[2:])
for f in ("", "_2", "_3"):
    n = {"LMS": [0, 0], "HSS": [0, 0]}
    for v in json.loads((HERE / f"vectors/check_vectors{f}.json").read_text()):
        if v["scheme"] in n:
            p, m, s, want = bx(v["publicKey"]), bx(v["message"]), bx(v["signature"]), v["expected"] == "accept"
            hss = v["scheme"] == "HSS"
            assert (M.L.hss_verify if hss else M.L.lms_verify)(m, s, p) == want, v["check"]
            n[v["scheme"]][0] += 1
            if not hss:
                got = B.verify_hss(u32(1) + p, u32(0) + s, m)
                n["LMS"][1] += got == want
                if got != want:
                    print("differs:", v["check"], got)
    print("round", f[1:] or 1, {k: f"{a} vectors agree with lms_ref, {b} with KBryan's Python" for k, (a, b) in n.items()})
