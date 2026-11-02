# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide et en prolonge l'échéance dans `moira.db`.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 39.3 ms en mode suppression, à côté du parent (p50 22.7 ms), de 28.7 ms en mode corbeille (p50 23.4 ms) et de 29.8 ms en mode suppression vers la corbeille (p50 24.2 ms), sous les 60 ms visés. Le lancement à vide (p95 10.2 ms) et `ls` (p95 11.0 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 8.1 | 10.2 |
| `ls` | 9.6 | 11.0 |
| `mktemp` | 18.4 | 25.0 |
| `rm`, deletion mode, 10 files, beside the parent | 22.7 | 39.3 |
| `rm`, deletion mode, 1000 files, beside the parent | 97.0 | 110.5 |
| `rm`, deletion mode, 10000 files, beside the parent | 777.2 | 878.6 |
| `rm`, trash mode, 10 files | 23.4 | 28.7 |
| `rm`, trash mode, 1000 files | 28.3 | 30.8 |
| `rm`, trash mode, 10000 files | 61.9 | 69.4 |
| `rm`, deletion mode, 10 files, into the trash | 24.2 | 29.8 |
| `rm`, deletion mode, 1000 files, into the trash | 98.9 | 108.3 |
| `rm`, deletion mode, 10000 files, into the trash | 665.6 | 786.7 |
| `purge` of one entry of 1 000 files | 74.3 | 80.2 |
| `hook PreToolUse`, Write payload | 10.8 | 13.1 |
| `hook PostToolUse`, Write payload | 10.3 | 11.5 |
| `hook PostToolUse`, Write that created a folder (right granted) | 22.3 | 23.5 |
| `hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed) | 18.1 | 21.1 |
