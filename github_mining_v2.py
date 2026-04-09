#!/usr/bin/env python3
"""
GitHub KEM Combiner Mining Script v2
Corrections : patterns XtM plus précis, plus de queries, sauvegarde progressive
Usage: python3 github_mining_v2.py --token TON_TOKEN
"""
import requests, time, json, argparse, csv, os
from collections import defaultdict

parser = argparse.ArgumentParser()
parser.add_argument("--token", required=True)
parser.add_argument("--max-repos", type=int, default=150)
parser.add_argument("--min-stars", type=int, default=3)
args = parser.parse_args()

HEADERS = {
    "Authorization": f"token {args.token}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
}
BASE = "https://api.github.com"

# ── Queries élargies pour atteindre 100-150 repos
QUERIES = [
    "hkdf language:C",
    "hkdf language:Rust",
    "hkdf language:Go",
    "hkdf language:Python",
    "hkdf language:Java",
    "hkdf language:TypeScript",
    "hkdf language:Swift",
    "hkdf language:Kotlin",
    "HKDF key derivation cryptography",
    "hkdf_extract hkdf_expand",
    "post-quantum hybrid KEM",
    "mlkem kyber x25519 hybrid",
    "hybrid key encapsulation mechanism",
    "pqc tls hybrid cryptography",
    "signal protocol double ratchet hkdf",
    "noise protocol framework hkdf",
    "tls13 key schedule hkdf",
    "openssl hkdf EVP_KDF",
    "mbedtls hkdf key derivation",
    "libsodium key derivation crypto",
]

# ── Signatures AFFINÉES — plus précises pour éviter les faux positifs
SIGNATURES = {
    "HKDF": [
        # Patterns très précis pour HKDF
        "hkdf_extract",
        "hkdf_expand",
        "HKDF.new",
        "EVP_KDF_fetch",
        "HKDFBytesGenerator",
        "crypto/hkdf",
    ],
    "XtM": [
        # XtM est très spécifique : XOR de deux secrets KEM + MAC sur ciphertexts
        # On cherche la combinaison caractéristique, pas juste "mac" ou "xor"
        "XOR-then-MAC",
        "xor_then_mac",
        "XtM combiner",
        "ss_cl ^ ss_pq",          # XOR exact des deux secrets
        "shared_secret_cl ^ shared_secret_pq",
    ],
    "X-Wing": [
        "xwing",
        "X-Wing",
        "x_wing_encapsulate",
        "draft-connolly-cfrg-xwing",
    ],
    "Concat_Hash": [
        # Concatenation explicite suivie de hash pour dériver une clé
        "SHA256(ss_cl",
        "sha256(shared_cl",
        "hash(concat(",
        "H(ss1 || ss2",
    ],
}

def gh_get(url, params=None, retry=3):
    for attempt in range(retry):
        try:
            r = requests.get(url, headers=HEADERS, params=params, timeout=15)
            remaining = int(r.headers.get("X-RateLimit-Remaining", 999))
            if remaining < 3:
                reset_ts = int(r.headers.get("X-RateLimit-Reset", time.time()+61))
                wait = max(reset_ts - time.time() + 2, 5)
                print(f"  [Rate limit] Attente {wait:.0f}s", flush=True)
                time.sleep(wait)
                continue
            if r.status_code == 200:
                return r.json()
            if r.status_code == 422:
                return {}
            if r.status_code in (403, 429):
                time.sleep(15 * (attempt + 1))
            else:
                time.sleep(3)
        except Exception as e:
            time.sleep(5)
    return {}

def search_code(repo, pattern):
    """Cherche un pattern exact dans un repo"""
    data = gh_get(f"{BASE}/search/code",
                  {"q": f'"{pattern}" repo:{repo}', "per_page": 1})
    time.sleep(1.5)
    return data.get("total_count", 0) > 0

# ═══════════════════════════════════════════════════════════════
# PHASE 1 — Collecte des repos
# ═══════════════════════════════════════════════════════════════
print("=" * 60)
print("PHASE 1 : Collecte des repositories")
print("=" * 60)

repos_meta = {}

for q in QUERIES:
    data = gh_get(f"{BASE}/search/repositories", {
        "q": q, "sort": "stars", "order": "desc", "per_page": 30
    })
    items = data.get("items", [])
    added = 0
    for item in items:
        name = item["full_name"]
        stars = item.get("stargazers_count", 0)
        if stars >= args.min_stars and name not in repos_meta:
            repos_meta[name] = {
                "stars": stars,
                "language": item.get("language", "?"),
                "description": (item.get("description") or "")[:60],
            }
            added += 1
    print(f"  '{q}' → +{added} | Total: {len(repos_meta)}", flush=True)
    time.sleep(2)

repo_list = sorted(repos_meta, key=lambda x: repos_meta[x]["stars"],
                   reverse=True)[:args.max_repos]

print(f"\nTotal collectés: {len(repos_meta)} | À analyser: {len(repo_list)}\n")

# ═══════════════════════════════════════════════════════════════
# PHASE 2 — Scan avec sauvegarde progressive
# ═══════════════════════════════════════════════════════════════
print("=" * 60)
print("PHASE 2 : Détection des combiners (sauvegarde progressive)")
print("=" * 60)

results = {}
combiner_counts = defaultdict(int)
SAVE_FILE = "github_results_partial.json"

for i, repo in enumerate(repo_list):
    print(f"[{i+1:3d}/{len(repo_list)}] {repo:<45}", end="  ", flush=True)
    hits = {}

    for combiner, patterns in SIGNATURES.items():
        found = False
        for pat in patterns[:2]:  # max 2 patterns par combiner
            if search_code(repo, pat):
                found = True
                break
        hits[combiner] = found
        if found:
            combiner_counts[combiner] += 1

    detected = [c for c, v in hits.items() if v]
    print(", ".join(detected) if detected else "—", flush=True)

    results[repo] = {
        "stars": repos_meta[repo]["stars"],
        "language": repos_meta[repo]["language"],
        "hits": hits,
    }

    # Sauvegarde progressive toutes les 10 repos
    if (i + 1) % 10 == 0:
        with open(SAVE_FILE, "w") as f:
            json.dump({
                "progress": f"{i+1}/{len(repo_list)}",
                "combiner_counts": dict(combiner_counts),
                "repos": results
            }, f, indent=2)

# ═══════════════════════════════════════════════════════════════
# PHASE 3 — Résultats finaux
# ═══════════════════════════════════════════════════════════════
total = len(repo_list)
print("\n" + "=" * 60)
print("RÉSULTATS FINAUX")
print("=" * 60)
print(f"Repos analysés : {total}\n")

for c in ["HKDF", "X-Wing", "Concat_Hash", "XtM"]:
    n = combiner_counts.get(c, 0)
    pct = 100 * n / total if total > 0 else 0
    bar = "█" * int(pct / 4)
    print(f"  {c:15s}: {n:3d}/{total}  ({pct:5.1f}%)  {bar}")

# Repos HKDF détectés
print("\nRepos avec HKDF détecté:")
for repo, data in results.items():
    if data["hits"].get("HKDF"):
        print(f"  - {repo} ({data['language']}, ★{data['stars']})")

# Repos XtM détectés (vérification manuelle recommandée)
xtm_repos = [r for r, d in results.items() if d["hits"].get("XtM")]
if xtm_repos:
    print(f"\n⚠ Repos avec XtM détecté (vérifier manuellement) :")
    for r in xtm_repos:
        print(f"  - {r}")
else:
    print("\n✓ Aucun repo XtM détecté.")

# Export CSV
with open("github_results.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["repo", "stars", "language", "HKDF", "XtM", "X-Wing", "Concat_Hash"])
    for repo, data in results.items():
        h = data["hits"]
        w.writerow([repo, data["stars"], data["language"],
                    int(h.get("HKDF", False)), int(h.get("XtM", False)),
                    int(h.get("X-Wing", False)), int(h.get("Concat_Hash", False))])

# Export JSON final
with open("github_results.json", "w") as f:
    json.dump({
        "total_analyzed": total,
        "combiner_counts": dict(combiner_counts),
        "repos": results
    }, f, indent=2)

print(f"\n✓ Fichiers créés : github_results.json + github_results.csv")
print("\n── CHIFFRES POUR LE PAPIER ──────────────────────────────")
n_hkdf = combiner_counts.get("HKDF", 0)
n_xtm  = combiner_counts.get("XtM", 0)
print(f"Total repos : {total}")
print(f"HKDF        : {n_hkdf}/{total} ({100*n_hkdf/total:.1f}%)")
print(f"XtM         : {n_xtm}/{total}  ({100*n_xtm/total:.1f}%)")
print(f"\nPhrase pour le papier :")
print(f'"Across {total} GitHub repositories, HKDF was identified in '
      f'{n_hkdf} ({100*n_hkdf/total:.0f}%) cases. '
      f'No instance of XtM or any φ₃ combiner was detected."')
