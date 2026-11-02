# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 74.9 ms en mode suppression, à côté du parent (p50 50.7 ms), contre 60 ms visés. Le p50 reste sous 60 ms dans ce cas. Le lancement à vide (p95 39.1 ms) et `ls` (p95 43.0 ms) ne restent pas sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 14.3 | 39.1 |
| `ls` | 18.1 | 43.0 |
| `mktemp` | 44.4 | 55.5 |
| `rm`, deletion mode, 10 files, beside the parent | 50.7 | 74.9 |
| `rm`, deletion mode, 1000 files, beside the parent | 228.7 | 285.4 |
| `rm`, deletion mode, 10000 files, beside the parent | 1091.7 | 1665.0 |
| `rm`, trash mode, 10 files | 28.0 | 32.9 |
| `rm`, trash mode, 1000 files | 35.0 | 42.7 |
| `rm`, trash mode, 10000 files | 92.6 | 155.0 |
| `rm`, deletion mode, 10 files, into the trash | 28.9 | 32.0 |
| `rm`, deletion mode, 1000 files, into the trash | 122.4 | 135.3 |
| `rm`, deletion mode, 10000 files, into the trash | 1069.2 | 3443.6 |
| `purge` of one entry of 1 000 files | 116.0 | 124.0 |
