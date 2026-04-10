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
| `github_mining_v2.py` | Python: GitHub-based combiner detection survey |
| `github_results.csv` | Raw results of the GitHub survey (50 repos, March 2025) |
| `measure_loc.py` | Python: LOC measurement on HKDF-positive repositories |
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
The gap HKDF/XtM is real but is **not** the deployment barrier — φ is.

---

## 2. GitHub Mining Script (`github_mining_v2.py`)

```bash
pip install requests
python3 github_mining_v2.py --token YOUR_GITHUB_TOKEN
```

Get a free token at https://github.com/settings/tokens (no scopes needed).

**Output:** `github_results.json` + `github_results.csv`

**Key finding:** HKDF detected in 11/50 repos (22%, lower bound).
XtM detected in 0/50 (0%). See paper Section 9.4.

---

## 3. LOC Measurement Script (`measure_loc.py`)

Clones the 9 HKDF-positive repositories and measures integration LOC
and API call sites to validate the φ_int component of our scoring formula.

```bash
python3 measure_loc.py
```

No token needed — reads public repos via git clone.

**Output:** `loc_results.csv` + `loc_results.json`

**Key results (paper Section 9.5):**

| Stat | LOC | API calls |
|---|---|---|
| Median | 461 | 3 |
| Mean | 629 | 2.8 |

Consistent with φ_raw = 9 prediction (N_calls=2, N_keys=1, N_ctx=3).

---

## 4. GitHub Survey Results (`github_results.csv`)

50 repositories analyzed (March 2025).

| Column | Description |
|---|---|
| `repo` | GitHub repository (owner/name) |
| `stars` | Star count at time of analysis |
| `language` | Primary programming language |
| `HKDF` | 1 if detected, 0 otherwise |
| `XtM` | 1 if detected, 0 otherwise |
| `X-Wing` | 1 if detected, 0 otherwise |
| `Concat_Hash` | 1 if detected, 0 otherwise |

---

## Reproducing Figure 2 (correlation plot)

| Construction | φ_raw | Adoption (%) |
|---|---|---|
| XOR | 2 | 0 |
| Concat+Hash | 3 | 0 |
| HKDF | 9 | 91 |
| Dual-PRF / X-Wing | 13 | 0 / 14 |
| XtM | 16 | 0 |
| Nested | ≥19 | 0 |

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
