# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide et en prolonge l'échéance dans `moira.db`. Les lignes « Pre + Post » additionnent deux lancements : un `Write` dont rien ne change, puis un appel `Bash` (charge utile de moins de 1 Ko, `cwd` dans une zone en mode `created`) qui ne nomme aucun candidat (`ls`), en nomme un (`mkdir out`) ou dix, sans que le harnais crée quoi que ce soit entre le Pre et le Post, et un `mkdir` dont le dossier est créé entre les deux, ce qui inscrit un droit. Trois lignes ajoutent la lecture à plat : un appel Bash qui peut écrire (`cargo build`) depuis un dossier de travail de 100 entrées, un `mkdir out` depuis le même dossier, et un `mktemp -d` dont le dossier temporaire (`TEMP` du hook) compte 28 000 entrées, en plus du dossier de 100 entrées ; rien n'est créé entre le Pre et le Post. Un appel qui ne fait que lire (`ls`) ne lit aucun dossier.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 32.3 ms en mode suppression, à côté du parent (p50 19.5 ms), de 39.2 ms en mode corbeille (p50 26.1 ms) et de 33.8 ms en mode suppression vers la corbeille (p50 24.2 ms), sous les 60 ms visés. Le lancement à vide (p95 19.5 ms) et `ls` (p95 21.6 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

**La cible est tenue.** Pour un appel Bash qui ne nomme aucun candidat, le Pre et le Post réunis coûtent 24.3 ms (p50) et 28.7 ms (p95) quand il ne fait que lire (`ls` : aucun dossier lu) et 25.7 ms (p50) et 36.4 ms (p95) quand il peut écrire (`cargo build` : dossier de travail de 100 entrées lu à plat), contre 40 ms visés au p50 ; avec un candidat nommé, 24.5 ms (p50) et 27.1 ms (p95). Un Write dont rien ne change coûte 23.2 ms (p50) et 26.6 ms (p95) dans la même génération de mesures. Avec une zone de 28 000 entrées nommée (`mktemp -d`), le coût réuni est de 47.3 ms (p50) et 55.3 ms (p95), qui reste sous le plafond de 500 ms par appel.

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 8.6 | 19.5 |
| `ls` | 9.9 | 21.6 |
| `mktemp` | 16.2 | 27.0 |
| `rm`, deletion mode, 10 files, beside the parent | 19.5 | 32.3 |
| `rm`, deletion mode, 1000 files, beside the parent | 110.4 | 147.2 |
| `rm`, deletion mode, 10000 files, beside the parent | 908.4 | 1449.9 |
| `rm`, trash mode, 10 files | 26.1 | 39.2 |
| `rm`, trash mode, 1000 files | 31.2 | 36.9 |
| `rm`, trash mode, 10000 files | 62.1 | 73.4 |
| `rm`, deletion mode, 10 files, into the trash | 24.2 | 33.8 |
| `rm`, deletion mode, 1000 files, into the trash | 98.3 | 113.4 |
| `rm`, deletion mode, 10000 files, into the trash | 970.9 | 1485.2 |
| `purge` of one entry of 1 000 files | 112.0 | 173.4 |
| `hook PreToolUse`, Write payload | 12.2 | 20.6 |
| `hook PostToolUse`, Write payload | 12.0 | 18.6 |
| `hook PostToolUse`, Write that created a folder (right granted) | 28.5 | 31.7 |
| `hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed) | 21.8 | 29.2 |
| `hook` Pre + Post, Write payload, nothing changed | 23.2 | 26.6 |
| `hook` Pre + Post, Bash payload naming no candidate (`ls`) | 24.3 | 28.7 |
| `hook` Pre + Post, Bash payload naming 1 candidate, not created | 23.5 | 26.5 |
| `hook` Pre + Post, Bash payload naming 10 candidates, none created | 30.4 | 33.0 |
| `hook` Pre + Post, Bash `mkdir` that created a folder (right granted) | 41.6 | 45.3 |
| `hook` Pre + Post, Bash payload naming nothing (`cargo build`), working folder of 100 entries read flat | 25.7 | 36.4 |
| `hook` Pre + Post, Bash payload naming 1 candidate (`mkdir out`), working folder of 100 entries read flat | 24.5 | 27.1 |
| `hook` Pre + Post, Bash `mktemp -d`, zone of 28 000 entries and working folder of 100 entries read flat | 47.3 | 55.3 |
