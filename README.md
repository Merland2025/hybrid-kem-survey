# Hybrid KEM Survey — Supplementary Material

**Paper:** *SoK: Why Optimal Cryptographic Combiners Do Not Get Deployed:
Security, Complexity, and Adoption of Hybrid KEMs*  
**Authors:** Anonymous (double-blind review)  
**Status:** Under review — 2026

---

## Repository Contents

| File | Description |
|---|---|
| `bench_combiners.c` | C benchmark: combiner-only latency on OpenSSL 3.x |
| `xtm_reference.c` | C reference implementation of XtM for LOC comparison |
| `github_mining_v2.py` | Python: GitHub-based combiner detection survey |
| `measure_loc.py` | Python: LOC measurement on HKDF-positive repositories |
| `github_results.csv` | Raw results of the GitHub survey (50 repos, March 2025) |
| `loc_results.csv` | LOC measurements for 9 HKDF repositories |

---

## 1. Combiner Benchmark (`bench_combiners.c`)

```bash
sudo apt install libssl-dev
gcc -O2 -o bench_combiners bench_combiners.c -lssl -lcrypto
./bench_combiners
```

### Results (Ubuntu, Intel x86-64, OpenSSL 3.0.13, 100 000 iterations)

| Combiner | φ level | µs/op | ops/s |
|---|---|---|---|
| XOR | φ₀ | <0.01 | >10⁹ |
| Concat+SHA-256 | φ₀ | 1.060 | 943,674 |
| HKDF-SHA-256 | φ₁ | 4.981 | 200,775 |
| X-Wing/HKDF | φ₂ | 5.291 | 188,987 |
| XtM (simulated) | φ₃ | 12.506 | 79,962 |

Performance is **not** the deployment barrier — implementation complexity φ is.

---

## 2. XtM Reference Implementation (`xtm_reference.c`)

Reference implementation of XtM based on Bindel et al. (PQCrypto 2019, Figure 1).

```bash
gcc -O2 -o xtm_reference xtm_reference.c -lssl -lcrypto
./xtm_reference
```

| Combiner | φ_raw | LOC | API call sites |
|---|---|---|---|
| HKDF | 9 | ~20 | 1 |
| XtM | 16 | ~65 | 4 |
| **Ratio** | **1.78×** | **~3.25×** | **4×** |

---

## 3. GitHub Mining Script (`github_mining_v2.py`)

```bash
pip install requests
python3 github_mining_v2.py --token YOUR_GITHUB_TOKEN
```

Key finding: HKDF detected in 11/50 repos (22%, lower bound). XtM: 0/50.

---

## 4. LOC Measurement Script (`measure_loc.py`)

```bash
python3 measure_loc.py
```

| Stat | LOC | API call sites |
|---|---|---|
| Median | 461 | 3 |
| Mean | 629 | 2.8 |

---

## 5. Raw Data

- `github_results.csv` — 50 repos × 5 combiner detection columns  
- `loc_results.csv` — 9 repos × LOC + API call measurements

---

## Reproducing Figure 2 (φ vs adoption)

| Construction | φ_raw | Adoption (%) |
|---|---|---|
| XOR | 2 | 0 |
| Concat+Hash | 3 | 0 |
| HKDF | 9 | 91 |
| Dual-PRF | 11 | 0 |
| X-Wing | 13 | 14 |
| XtM | 16 | 0 |
| Nested | ≥19 | 0 |

Spearman ρ = −0.77 (n=7, illustrative signal — see paper Section 9.1).

---

## Citation

```bibtex
@misc{anonymous2026hybrid,
  author = {Anonymous},
  title  = {SoK: Why Optimal Cryptographic Combiners Do Not Get Deployed},
  year   = {2026},
  note   = {Under review. Supplementary material available at
            https://anonymous.4open.science/r/hybrid-kem-survey-1B72}
}
```

---

## License

Code (`.c`, `.py`): MIT License.  
Data (`.csv`): CC BY 4.0.
