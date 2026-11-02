# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db`.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 20.0 ms en mode suppression, à côté du parent (p50 18.1 ms), de 19.7 ms en mode corbeille (p50 17.9 ms) et de 25.3 ms en mode suppression vers la corbeille (p50 23.5 ms), sous les 60 ms visés. Le lancement à vide (p95 9.4 ms) et `ls` (p95 11.4 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 8.9 | 9.4 |
| `ls` | 10.3 | 11.4 |
| `mktemp` | 14.2 | 16.0 |
| `rm`, deletion mode, 10 files, beside the parent | 18.1 | 20.0 |
| `rm`, deletion mode, 1000 files, beside the parent | 96.0 | 177.2 |
| `rm`, deletion mode, 10000 files, beside the parent | 658.1 | 727.3 |
| `rm`, trash mode, 10 files | 17.9 | 19.7 |
| `rm`, trash mode, 1000 files | 23.4 | 26.2 |
| `rm`, trash mode, 10000 files | 61.6 | 76.9 |
| `rm`, deletion mode, 10 files, into the trash | 23.5 | 25.3 |
| `rm`, deletion mode, 1000 files, into the trash | 101.3 | 107.5 |
| `rm`, deletion mode, 10000 files, into the trash | 761.0 | 822.1 |
| `purge` of one entry of 1 000 files | 89.5 | 96.3 |
| `hook PreToolUse`, Write payload | 11.4 | 13.5 |
| `hook PostToolUse`, Write payload | 11.1 | 13.1 |
| `hook PostToolUse`, Write that created a folder (right granted) | 24.6 | 26.0 |
