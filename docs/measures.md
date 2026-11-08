# Mesures de lancement

Produit par `tests/measures.rs` (test ignoré), sur le binaire de release compilé avec `test-hooks`. Chaque ligne donne la médiane (p50) et le 95e centile (p95), en millisecondes, de 20 lancements par `CreateProcess`, sur un volume NTFS local. Les arbres de la suite sont créés avant le lancement mesuré. Le binaire mesuré est celui des tests, compilé avec `test-hooks` : son `startup_check` coûte 6 à 12 ms que le binaire installé ne paie pas. Les lignes `hook` lancent `moira hook <événement>` avec, sur stdin, la charge utile d'un appel `Write` (environ 4 Ko) ; le temps inclut son écriture, et `PostToolUse` ferme la fenêtre qu'un `PreToolUse` non mesuré vient d'ouvrir. La ligne « right granted » mesure un `PostToolUse` qui constate la création d'un dossier et inscrit le droit dans `moira.db` ; la ligne « right renewed » mesure un `PostToolUse` qui constate un nouveau fichier dans un dossier déjà couvert par un droit valide et en prolonge l'échéance dans `moira.db`. Les lignes « Pre + Post » additionnent deux lancements : un `Write` dont rien ne change, puis un appel `Bash` (charge utile de moins de 1 Ko, `cwd` dans une zone en mode `created`) qui ne nomme aucun candidat (`ls`), en nomme un (`mkdir out`) ou dix, sans que le harnais crée quoi que ce soit entre le Pre et le Post, et un `mkdir` dont le dossier est créé entre les deux, ce qui inscrit un droit. Trois lignes ajoutent la lecture à plat : un appel Bash qui peut écrire (`cargo build`) depuis un dossier de travail de 100 entrées, un `mkdir out` depuis le même dossier, et un `mktemp -d` dont le dossier temporaire (`TEMP` du hook) compte 28 000 entrées, en plus du dossier de 100 entrées ; rien n'est créé entre le Pre et le Post. Un appel qui ne fait que lire (`ls`) ne lit aucun dossier. Deux lignes mesurent un seul `PreToolUse` Bash qui annonce un déplacement (`mv`) vers un dossier, le fichier source étant ailleurs, sans rien exécuter : l'une vers le dossier d'un droit valide, d'où une marque `revoked` écrite dans `moira.db` à chaque lancement, l'autre vers un dossier que nul droit ne couvre, où `moira.db` est lue sans être écrite.

Cible indicative, non vérifiée par le test : `rm` de 10 fichiers en moins de 60 ms (p95) avec la résolution du scope, moins de 25 ms avec la table `sessions`.

**La cible est tenue.** Pour `rm` de 10 fichiers, le p95 mesuré est de 29.2 ms en mode suppression, à côté du parent (p50 27.4 ms), de 32.6 ms en mode corbeille (p50 20.1 ms) et de 37.7 ms en mode suppression vers la corbeille (p50 25.1 ms), sous les 60 ms visés. Le lancement à vide (p95 22.0 ms) et `ls` (p95 24.1 ms) restent sous la cible de 25 ms ; la cible de 25 ms avec la table `sessions` n'est mesurée par aucune ligne. Voir « Limites connues » dans [`plan.md`](plan.md).

**La cible est tenue.** Pour un appel Bash qui ne nomme aucun candidat, le Pre et le Post réunis coûtent 23.0 ms (p50) et 25.9 ms (p95) quand il ne fait que lire (`ls` : aucun dossier lu) et 25.2 ms (p50) et 27.1 ms (p95) quand il peut écrire (`cargo build` : dossier de travail de 100 entrées lu à plat), contre 40 ms visés au p50 ; avec un candidat nommé, 25.0 ms (p50) et 26.8 ms (p95). Un Write dont rien ne change coûte 24.1 ms (p50) et 25.6 ms (p95) dans la même génération de mesures. Avec une zone de 28 000 entrées nommée (`mktemp -d`), le coût réuni est de 51.6 ms (p50) et 63.3 ms (p95), qui reste sous le plafond de 500 ms par appel.

| Cas | p50 (ms) | p95 (ms) |
|---|---|---|
| idle launch (`paths`) | 11.3 | 22.0 |
| `ls` | 11.8 | 24.1 |
| `mktemp` | 25.3 | 36.9 |
| `rm`, deletion mode, 10 files, beside the parent | 27.4 | 29.2 |
| `rm`, deletion mode, 1000 files, beside the parent | 100.0 | 108.6 |
| `rm`, deletion mode, 10000 files, beside the parent | 806.0 | 921.8 |
| `rm`, deletion mode, 1000 older files with a name outside, beside the parent | 148.6 | 163.5 |
| `rm`, deletion mode, 10000 older files with a name outside, beside the parent | 1261.6 | 1423.0 |
| `rm`, trash mode, 10 files | 20.1 | 32.6 |
| `rm`, trash mode, 1000 files | 25.7 | 27.3 |
| `rm`, trash mode, 10000 files | 61.7 | 85.1 |
| `rm`, deletion mode, 10 files, into the trash | 25.1 | 37.7 |
| `rm`, deletion mode, 1000 files, into the trash | 91.2 | 128.4 |
| `rm`, deletion mode, 10000 files, into the trash | 677.6 | 752.7 |
| `purge` of one entry of 1 000 files | 81.5 | 89.5 |
| `hook PreToolUse`, Write payload | 12.3 | 13.3 |
| `hook PostToolUse`, Write payload | 11.7 | 13.2 |
| `hook PostToolUse`, Write that created a folder (right granted) | 24.7 | 28.0 |
| `hook PostToolUse`, Write of a new file in a folder with a valid right (right renewed) | 23.1 | 29.3 |
| `hook` Pre + Post, Write payload, nothing changed | 24.1 | 25.6 |
| `hook` Pre + Post, Bash payload naming no candidate (`ls`) | 23.0 | 25.9 |
| `hook` Pre + Post, Bash payload naming 1 candidate, not created | 24.4 | 26.6 |
| `hook` Pre + Post, Bash payload naming 10 candidates, none created | 33.9 | 39.1 |
| `hook` Pre + Post, Bash `mkdir` that created a folder (right granted) | 37.3 | 39.8 |
| `hook` Pre + Post, Bash payload naming nothing (`cargo build`), working folder of 100 entries read flat | 25.2 | 27.1 |
| `hook` Pre + Post, Bash payload naming 1 candidate (`mkdir out`), working folder of 100 entries read flat | 25.0 | 26.8 |
| `hook` Pre + Post, Bash `mktemp -d`, zone of 28 000 entries and working folder of 100 entries read flat | 51.6 | 63.3 |
| `hook PreToolUse`, Bash `mv` into a folder with a valid right (mark written) | 17.6 | 21.6 |
| `hook PreToolUse`, Bash `mv` into a folder under no right (nothing written) | 16.2 | 17.8 |
