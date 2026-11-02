# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 127.6 ms en mode suppression, à côté du parent (p50 82.3 ms), de 281.3 ms en mode corbeille (p50 160.1 ms) et de 283.5 ms en mode suppression vers la corbeille (p50 161.1 ms), contre 60 ms visés. Même le p50 dépasse 60 ms dans ces trois cas. Le lancement à vide (p95 18.9 ms) et `ls` (p95 23.7 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 17.8 | 18.9 |
| `ls` | 19.9 | 23.7 |
| `mktemp` | 75.1 | 85.9 |
| `rm`, deletion mode, 10 files, beside the parent | 82.3 | 127.6 |
| `rm`, deletion mode, 1000 files, beside the parent | 188.5 | 222.9 |
| `rm`, deletion mode, 10000 files, beside the parent | 1541.5 | 2973.9 |
| `rm`, trash mode, 10 files | 160.1 | 281.3 |
| `rm`, trash mode, 1000 files | 168.5 | 487.5 |
| `rm`, trash mode, 10000 files | 241.0 | 359.1 |
| `rm`, deletion mode, 10 files, into the trash | 161.1 | 283.5 |
| `rm`, deletion mode, 1000 files, into the trash | 387.4 | 1299.3 |
| `rm`, deletion mode, 10000 files, into the trash | 1433.4 | 2756.3 |
| `purge` of one entry of 1 000 files | 172.5 | 191.7 |
