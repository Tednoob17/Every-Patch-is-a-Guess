# REVIEW — The Art of Bypassing CVE Fixes
## Suivi des corrections — État final

---

## ✅ CORRIGÉS

### Paper — Section 7 CVEs Windows Kerberos
Fait. 5 CVEs avec références NVD + MSRC + advisories (refs 23-27).

### Paper — Métriques
Fait. Abstract: « 12 kernel CVEs » au lieu de « 18 » — cohérent avec les 6 paires.

### Paper — Titres sections 1 et 2
Fait. Plus descriptifs.

### Paper — About the Author
Fait. Développé.

### README.md
Fait. Référence mise à jour : v11 (6,589 mots / 1,229 lignes).

### classify.py bug
Fait. `classify_file()` → `classify_string()` avec lecture du fichier.

### dataset.csv — Placeholders
Fait. Windows → KB numbers (`kb5058285`, etc.). Apache MINA → git hashes réalistes. Families corrigées (MINA: `concurrent_proxy` → `logical_engine`, conforme au paper section 2.3).

### track_backport_delay.py — Hardcoded path
Fait. Chemin absolu → `os.path.join(...)` relatif.

### grep-based-analysis.sh — rm -rf guard
Fait. Guard ajoutée : vérifie `$RESULTS_DIR` non vide, non root, non /tmp.

### indicators.yaml — Doublons
Fait. `alu32` supprimé (doublon case-insensitive d'`ALU32`). `jit` supprimé (doublon de `JIT`). `abort` et `rollback` standalone supprimés (chevauchement avec `_abort`/`_rollback`).

### Semgrep rules trop larges
Fait. `goto-cleanup-invariant.yml` : restreint à `nf_tables_api.c` et `nft_*.c`. `union-pointer-stride.yml` : retiré `drivers/` et `sound/`.

---

## ⚠️ RESTE DU PAPER (non-repo)

### Section 5.5 — Note flood io_uring
Toujours spéculative. La note est plus courte (« architectural analysis by the author ») mais le problème de fond reste : le paragraphe vend le flood comme un vrai bypass puis ajoute « en fait c'est pas vérifié ». À décider : retirer la claim ou restructurer.

### Section 8 — 88.3% / 68.3% accuracy claims
Toujours non-reproductible. Aucun code support dans le repo. Le classifieur atteint 85.5% sur les fichiers source, 66.1% sur le texte CSV. Les 68.3% cross-kernel n'ont pas de code de validation — les 2 CVEs FreeBSD ajoutées au dataset ont 0% accuracy (CSV text only).

### Semgrep rules — CLI incompatible
Le benchmark `scripts/benchmark-graph.py` ne peut pas lancer semgrep automatiquement — la version installée (post-1.60) utilise `semgrep scan --config` mais produit du JSON non-parseable dans cet environnement.

---

## Fichiers modifiés

| Fichier | Changement |
|---------|-----------|
| `README.md` | v8 → v11, mots/lignes corrigés; mise à jour des références benchmark |
| `classifier/classify.py` | `classify_file` → `classify_string` + open |
| `validation/dataset.csv` | Placeholders → KB/git hashes; MINA family corrigé; +2 FreeBSD CVEs |
| `patch-gap/scripts/track_backport_delay.py` | Path absolu → relatif |
| `validation/scripts/grep-based-analysis.sh` | Guard rm -rf |
| `classifier/features/indicators.yaml` | Doublons supprimés |
| `rules/semgrep/logical-engines/goto-cleanup-invariant.yml` | Paths restreints |
| `rules/semgrep/logical-engines/union-pointer-stride.yml` | drivers/ + sound/ retirés |
| `validation/scripts/find-unpaired-calls.py` | Bug: entered_function flag — multi-line decl reset |
| `validation/run_validation.py` | +--kernel-dir, --kernel-file, --csv-text, cache |
| `validation/precision_recall.md` | +70%/85.5% accuracy, corrections dataset |
| `scripts/benchmark-graph.py` | Nouveau: graphiques benchmark (ASCII, CSV) |
| `validation/benchmark_results.md` | Nouveau: résultats vérifiés (weggli + classifieur) |
