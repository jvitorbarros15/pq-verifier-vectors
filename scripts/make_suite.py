"""Writes vectors/negative_vectors.json: every separating input of the mutants, as a vector a conforming verifier rejects.

Usage: python make_suite.py
"""
from config import ROOT
import json
import random
from pathlib import Path

import census_falcon_others as K
import falcon_mutants as F
import lms_mutants as L
import mldsa_mutants as M

HERE = ROOT
hexs = lambda b: "0x" + b.hex()


def main():
    out = []
    rng = random.Random(8554)
    for mid, note in [("msg_unbound", "valid signature, another message"),
                      ("root_16bit", "path ground so the root matches on its first 16 bits only"),
                      ("hss_unbound", "upper-level signature kept, lower key and signature replaced"),
                      ("levels_gt", "level count 1 under a 2-level key; message is the signed child public key"),
                      ("siglen_ge", "valid signature with one trailing byte")]:
        w = L.witness(mid, rng)
        out.append(dict(scheme="HSS" if w["hss"] else "LMS", id=mid, note=note, expected="reject",
                        publicKey=hexs(w["pub"]), message=hexs(w["msg"]), signature=hexs(w["sig"])))
    rng = random.Random(512)
    signer = F.FalconSigner(512, bytes(32))
    for mid, note in [("norm_wrap32", "squared norm above 2^32 that is small modulo 2^32"),
                      ("s2_norm_dropped", "s2 chosen so that s2*h equals the hash point"),
                      ("pad_overwrite", "signed message plus a 0x1f byte, total length 135 mod 136"),
                      ("reject_5q", "signed against a hash point that keeps a candidate equal to 5q (made with the key)"),
                      ("salt_shift", "honest signature, last salt byte moved to the front of the message (case reported by ZKNOX)")]:
        w = F.witness(mid, signer, rng)
        out.append(dict(scheme="Falcon-512", id=mid, note=note, expected="reject", message=w["msg"], salt=w["salt"],
                        s2=[hex(x) for x in w["s2"]], ntth=[hex(x) for x in w["ntth"]]))
    keccak_notes = {
        "norm_wrap32": "squared norm above 2^32 that is small modulo 2^32",
        "s2_norm_dropped": "s2 chosen so that s2*h equals the hash point",
        "reject_5q": "signed against a hash point that keeps a candidate equal to 5q (made with the key)",
        "salt_shift": "honest signature, last salt byte moved to the front of the message (case reported by ZKNOX)"}
    a, b = signer, F.FalconSigner(512, b"\x01" * 32)
    for mid, msg, salt, s2, h in K.keccak_cases(K.ethfalcon_stream, a, b, b"pay the owner".ljust(32, b"\0"),
                                                b"pay the attacker".ljust(32, b"\0")):
        if mid in keccak_notes:
            out.append(dict(scheme="ETHFALCON", id=mid, note=keccak_notes[mid], expected="reject", message=hexs(msg),
                            salt=hexs(salt), s2=[hex(x) for x in K.words(s2)], h=[int(x) for x in h]))
    ws = M.witnesses()
    for mid, note in [("ctx_dropped", "signature under the empty context, presented with another context"),
                      ("ctx_len", "256-byte context; signature is over context || message with the empty context"),
                      ("sig_len", "valid signature with one trailing byte"),
                      ("hint_order", "two hint indices of one row swapped"),
                      ("hint_dup", "one hint index repeated"),
                      ("hint_tail", "non-zero byte in the unused hint tail")]:
        w = ws[mid]
        out.append(dict(scheme="ML-DSA-44", id=mid, note=note, expected="reject", publicKey=hexs(w["pk"]),
                        context=hexs(w["ctx"]), message=hexs(w["msg"]), signature=hexs(w["sig"])))
    (HERE / "vectors").mkdir(exist_ok=True)
    (HERE / "vectors/negative_vectors.json").write_text(json.dumps(out, indent=1))
    for s in sorted({v["scheme"] for v in out}):
        print(s, sum(v["scheme"] == s for v in out))
    print("total", len(out))


if __name__ == "__main__":
    main()
