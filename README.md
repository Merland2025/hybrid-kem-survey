# Hybrid KEM Survey — Supplementary Material

**Paper:** *Why Optimal Cryptographic Combiners Do Not Get Deployed: Security, Complexity, and Adoption of Hybrid KEMs*

**Authors:**
- Anis Bkakria — ORCID [0000-0002-9758-4617](https://orcid.org/0000-0002-9758-4617)
- Merland Chrislain Chadrel Bafouetila — ORCID [0009-0002-5393-5363](https://orcid.org/0009-0002-5393-5363)

**Status:** Submitted for review — April 2026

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
| `README.md` | This file |

---

## 1. Combiner Benchmark (`bench_combiners.c`)

### Compilation and usage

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

All combiners are negligible vs ML-KEM-768 (~50–200 µs).
Performance is **not** the deployment barrier — implementation complexity φ is.

---

## 2. XtM Reference Implementation (`xtm_reference.c`)

Reference implementation of XtM (XOR-then-MAC) based on Bindel et al.
(PQCrypto 2019, Figure 1). Used for cross-combiner LOC comparison.

### Compilation and usage

```bash
gcc -O2 -o xtm_reference xtm_reference.c -lssl -lcrypto
./xtm_reference
```

### LOC comparison (paper Section 9.5)

| Combiner | φ_raw | LOC (combine function) | API call sites |
|---|---|---|---|
| HKDF | 9 | ~20 | 1 |
| XtM | 16 | ~65 | 4 |
| **Ratio** | **1.78x** | **~3.25x** | **4x** |

The measured LOC ratio (3.25x) confirms φ is a conservative lower bound,
not an overestimate.

---

## 3. GitHub Mining Script (`github_mining_v2.py`)

```bash
pip install requests
python3 github_mining_v2.py --token YOUR_GITHUB_TOKEN
```

Get a free token at https://github.com/settings/tokens (no scopes needed).

**Key finding:** HKDF detected in 11/50 repos (22%, lower bound).
XtM detected in 0/50 (0%). See paper Section 9.4.

---

## 4. LOC Measurement Script (`measure_loc.py`)

Clones the 9 HKDF-positive repositories and measures integration LOC.

```bash
python3 measure_loc.py
```

**Key results (paper Section 9.5):**

| Stat | LOC | API call sites |
|---|---|---|
| Median | 461 | 3 |
| Mean | 629 | 2.8 |

Consistent with φ_raw = 9 prediction (N_calls=2, N_keys=1, N_ctx=3).

---

## 5. Raw Data

- `github_results.csv` — 50 repos × 5 combiner detection columns
- `loc_results.csv` — 9 repos × LOC + API call measurements

---

## Reproducing Figure 2 (φ vs adoption correlation)

| Construction | φ_raw | Adoption (%) |
|---|---|---|
| XOR | 2 | 0 |
| Concat+Hash | 3 | 0 |
| HKDF | 9 | 91 |
| Dual-PRF / X-Wing | 13 | 0 / 14 |
| XtM | 16 | 0 |
| Nested | ≥19 | 0 |

Spearman ρ = −0.77 (n=7, illustrative signal — see paper Section 9.1).

---

## Citation

```bibtex
@misc{bkakria2026hybrid,
  author = {Anis Bkakria and Merland Chrislain Chadrel Bafouetila},
  title  = {Why Optimal Cryptographic Combiners Do Not Get Deployed:
            Security, Complexity, and Adoption of Hybrid {KEM}s},
  year   = {2026},
  note   = {Supplementary material:
            https://github.com/Merland2025/hybrid-kem-survey}
}
```

---

## License

Code (`.c`, `.py`): MIT License.  
Data (`.csv`): CC BY 4.0.
