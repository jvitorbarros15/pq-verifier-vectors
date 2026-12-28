"""Runs the ML-DSA negative cases against ZKNOX ETHDILITHIUM at 742604e: ZKNOX_dilithium87 (FIPS 204 ML-DSA-87).

Same cases and harness as census_zknox_mldsa65.py, with omega = 75 and k = 8.
Usage: python census_zknox_mldsa87.py
"""
from census_zknox_mldsa65 import run

if __name__ == "__main__":
    run("ML-DSA-87", 75, 8)
