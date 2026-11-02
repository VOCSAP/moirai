# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible n'est pas tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 143.4 ms en mode suppression, à côté du parent (p50 72.2 ms), contre 60 ms visés. Même le p50 dépasse 60 ms dans ce cas. Le lancement à vide (p95 20.4 ms) et `ls` (p95 23.3 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 16.4 | 20.4 |
| `ls` | 19.5 | 23.3 |
| `mktemp` | 54.8 | 68.1 |
| `rm`, deletion mode, 10 files, beside the parent | 72.2 | 143.4 |
| `rm`, deletion mode, 1000 files, beside the parent | 374.1 | 721.7 |
| `rm`, deletion mode, 10000 files, beside the parent | 2328.4 | 3549.8 |
| `rm`, trash mode, 10 files | 39.7 | 47.2 |
| `rm`, trash mode, 1000 files | 56.0 | 160.5 |
| `rm`, trash mode, 10000 files | 110.5 | 150.5 |
| `rm`, deletion mode, 10 files, into the trash | 33.2 | 36.9 |
| `rm`, deletion mode, 1000 files, into the trash | 140.0 | 158.2 |
| `rm`, deletion mode, 10000 files, into the trash | 1072.8 | 1274.0 |
| `purge` of one entry of 1 000 files | 103.6 | 133.6 |
| `hook PreToolUse`, Write payload | 10.8 | 11.9 |
| `hook PostToolUse`, Write payload | 10.7 | 11.8 |
