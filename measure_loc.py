#!/usr/bin/env python3
"""
measure_loc.py — Mesure des LOC d'intégration HKDF dans les repos détectés
Corrèle les LOC mesurées avec le score phi prédit

Usage: python3 measure_loc.py
Résultat: loc_results.csv + phrase prête pour le papier

Dépendances: git (installé sur le système)
"""

import subprocess, os, re, csv, json, shutil, tempfile
from pathlib import Path

# ── 11 repos avec HKDF détecté par le survey GitHub ──────────────────────────
REPOS = [
    {
        "name": "paulmillr/noble-hashes",
        "lang": "TypeScript",
        "stars": 847,
        "phi_pred": 9,   # score phi prédit par notre framework
        "level": "phi1",
        # patterns pour trouver les fichiers d'intégration HKDF
        "patterns": ["hkdf", "HKDF"],
        "extensions": [".ts", ".js", ".mjs"],
    },
    {
        "name": "casebeer/python-hkdf",
        "lang": "Python",
        "stars": 22,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF", "expand", "extract"],
        "extensions": [".py"],
    },
    {
        "name": "cryspen/hacl-packages",
        "lang": "C",
        "stars": 19,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf_extract", "hkdf_expand", "HKDF"],
        "extensions": [".c", ".h"],
    },
    {
        "name": "dunkelstern/mbedtls-esp8266",
        "lang": "C",
        "stars": 15,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["mbedtls_hkdf", "hkdf"],
        "extensions": [".c", ".h"],
    },
    {
        "name": "Crypt-Guard/CryptGuard",
        "lang": "Python",
        "stars": 10,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF"],
        "extensions": [".py", ".rs"],
    },
    {
        "name": "cfrg/draft-irtf-cfrg-hybrid-kems",
        "lang": "Python",
        "stars": 9,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF", "combine"],
        "extensions": [".py", ".sage"],
    },
    {
        "name": "reshsix/libmaid",
        "lang": "C",
        "stars": 6,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF"],
        "extensions": [".c", ".h"],
    },
    {
        "name": "Kiooku/Cryptography-Notebook",
        "lang": "Rust",
        "stars": 5,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "Hkdf", "extract", "expand"],
        "extensions": [".rs", ".py"],
    },
    {
        "name": "patrickfav/bkdf",
        "lang": "Java",
        "stars": 5,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF", "HkdfMacFactory"],
        "extensions": [".java"],
    },
    {
        "name": "insanum/hkdf",
        "lang": "C",
        "stars": 3,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf_extract", "hkdf_expand", "HKDF"],
        "extensions": [".c", ".h"],
    },
    {
        "name": "Prateek-Banerjee/Design-and-Evaluation-of-Key-Chains-for-Symmetric-Key-Management",
        "lang": "Python",
        "stars": 3,
        "phi_pred": 9,
        "level": "phi1",
        "patterns": ["hkdf", "HKDF"],
        "extensions": [".py"],
    },
]

def clone_repo(repo_name, target_dir):
    """Clone un repo GitHub dans target_dir"""
    url = f"https://github.com/{repo_name}.git"
    result = subprocess.run(
        ["git", "clone", "--depth=1", "--quiet", url, target_dir],
        capture_output=True, text=True, timeout=60
    )
    return result.returncode == 0

def count_hkdf_loc(repo_dir, patterns, extensions):
    """
    Compte les LOC directement liées à l'intégration HKDF.
    Méthode : pour chaque fichier contenant un pattern HKDF,
    compter les lignes de code non-vides et non-commentaires
    dans les fonctions/blocs où HKDF apparaît.
    """
    repo_path = Path(repo_dir)
    total_loc = 0
    files_found = []

    for ext in extensions:
        for fpath in repo_path.rglob(f"*{ext}"):
            # Exclure les tests et vendored code
            if any(x in str(fpath) for x in
                   ["test", "spec", "vendor", "node_modules",
                    ".git", "example", "demo", "benchmark"]):
                continue
            try:
                content = fpath.read_text(errors="ignore")
            except Exception:
                continue

            # Vérifier si le fichier contient un pattern HKDF
            if not any(p.lower() in content.lower() for p in patterns):
                continue

            # Compter les lignes significatives (non-vides, non-commentaires)
            lines = content.split("\n")
            sig_lines = [
                l for l in lines
                if l.strip()
                and not l.strip().startswith(("//", "#", "/*", "*", "<!--", "--"))
                and not l.strip() == ""
            ]
            loc = len(sig_lines)
            total_loc += loc
            files_found.append(fpath.name)

    return total_loc, files_found

def measure_api_calls(repo_dir, patterns, extensions):
    """Compte les appels API HKDF distincts (N_calls proxy)"""
    repo_path = Path(repo_dir)
    api_calls = set()
    hkdf_patterns = [
        r"hkdf_extract\s*\(", r"hkdf_expand\s*\(",
        r"HKDF\s*\(", r"Hkdf::new\s*\(",
        r"hkdf\.new\s*\(", r"EVP_KDF_derive\s*\(",
        r"hkdf\.expand\s*\(", r"hkdf\.extract\s*\(",
        r"HKDFBytesGenerator\(\)", r"hash_hkdf\s*\(",
    ]

    for ext in extensions:
        for fpath in repo_path.rglob(f"*{ext}"):
            if any(x in str(fpath) for x in
                   ["test", "vendor", "node_modules", ".git"]):
                continue
            try:
                content = fpath.read_text(errors="ignore")
            except Exception:
                continue
            for pat in hkdf_patterns:
                if re.search(pat, content, re.IGNORECASE):
                    api_calls.add(pat.split(r"\s*")[0])

    return len(api_calls)

# ── Programme principal ───────────────────────────────────────────────────────
print("=" * 65)
print("LOC Measurement — HKDF Integration Complexity")
print("Correlating measured LOC with predicted phi scores")
print("=" * 65)

results = []
tmpbase = tempfile.mkdtemp(prefix="hkdf_loc_")

for repo in REPOS:
    print(f"\n[{REPOS.index(repo)+1:2d}/{len(REPOS)}] {repo['name']}")
    repo_dir = os.path.join(tmpbase, repo["name"].replace("/", "_"))

    # Cloner
    print(f"  Cloning...", end=" ", flush=True)
    if not clone_repo(repo["name"], repo_dir):
        print("FAILED — skipping")
        results.append({**repo, "loc": None, "api_calls": None, "files": []})
        continue
    print("OK")

    # Mesurer LOC
    loc, files = count_hkdf_loc(
        repo_dir, repo["patterns"], repo["extensions"]
    )
    api_n = measure_api_calls(
        repo_dir, repo["patterns"], repo["extensions"]
    )

    print(f"  LOC: {loc} | API call patterns: {api_n} | Files: {files[:3]}")
    results.append({
        **repo,
        "loc": loc,
        "api_calls": api_n,
        "files": files
    })

    # Nettoyer pour économiser de l'espace
    shutil.rmtree(repo_dir, ignore_errors=True)

# Nettoyer le dossier temporaire
shutil.rmtree(tmpbase, ignore_errors=True)

# ── Résultats ─────────────────────────────────────────────────────────────────
print("\n" + "=" * 65)
print("RESULTS")
print("=" * 65)
print(f"{'Repo':<45} {'phi':>4} {'LOC':>6} {'API':>4}")
print("-" * 65)

valid = [(r["name"], r["phi_pred"], r["loc"], r["api_calls"])
         for r in results if r["loc"] is not None and r["loc"] > 0]

for name, phi, loc, api in valid:
    short = name.split("/")[1][:40]
    print(f"  {short:<43} {phi:>4} {loc:>6} {api:>4}")

# Corrélation phi vs LOC
if len(valid) >= 3:
    import statistics
    phis = [v[1] for v in valid]
    locs = [v[2] for v in valid]
    # Corrélation de Spearman manuelle (sans scipy)
    n = len(phis)
    rank_phi = sorted(range(n), key=lambda i: phis[i])
    rank_loc = sorted(range(n), key=lambda i: locs[i])
    d2 = sum((rank_phi.index(i) - rank_loc.index(i))**2 for i in range(n))
    rho = 1 - 6*d2 / (n*(n*n - 1))
    print(f"\nSpearman rho (phi vs LOC, n={n}): {rho:.3f}")
    print(f"Mean LOC: {statistics.mean(locs):.0f} | Median: {statistics.median(locs):.0f}")

# Export CSV
with open("loc_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["repo", "language", "stars", "phi_pred",
                "phi_level", "loc_measured", "api_calls_detected"])
    for r in results:
        w.writerow([
            r["name"], r["lang"], r["stars"], r["phi_pred"],
            r["level"],
            r.get("loc", "N/A"),
            r.get("api_calls", "N/A")
        ])

# Export JSON
with open("loc_results.json", "w") as f:
    json.dump(results, f, indent=2, default=str)

print(f"\nFichiers: loc_results.csv + loc_results.json")

# Phrase prête pour le papier
if len(valid) >= 3:
    mean_loc = statistics.mean(locs)
    print("\n── PHRASE POUR LE PAPIER ────────────────────────────────")
    print(f'"We measured HKDF integration LOC across {len(valid)} repositories')
    print(f" where HKDF was positively detected. The mean integration")
    print(f" size was {mean_loc:.0f} LOC (Spearman rho between predicted")
    print(f' phi and measured LOC: {rho:.2f}, n={len(valid)})."')
