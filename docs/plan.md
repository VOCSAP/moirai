# moira : suppression récursive limitée à ce que les agents ont créé ou touché

Plan de conception, révision 2 du 2026-11-01, consolidé après discussion avec l'opérateur et une revue d'architecture indépendante. Les mesures du lot 1 sont dans [`probes.md`](probes.md).

Étiquettes : `MESURÉ` (commande lancée, sortie citée), `DÉDUIT` (lu dans le code ou une page), `SUPPOSÉ` (proposition non vérifiée), `OPÉRATEUR` (décision de l'opérateur).

Vocabulaire :
- **garde de suppression** : le hook `PreToolUse` déjà en place sur le poste, qui refuse toute suppression récursive directe (`rm -r`, `rmdir /s`, `Remove-Item -Recurse`, `robocopy /MIR`…) ;
- **règles deny** : les refus `Bash(rm -rf:*)` et le `autoMode.soft_deny` de la configuration Claude Code du poste ;
- **plancher du shell d'agent** : un shell d'agent tiers qui porte lui aussi une règle `rm-recursive`.

## 1. Point de départ

Incident rapporté : un sous-agent construit un chemin Windows avec `printf`, `\f` devient un saut de page, et `rmdir /s /q` vide la racine d'un volume. Le garde de suppression a depuis été durci (scripts `.bat`, `.cmd`, `.ps1`, Python, échappements de chemins Windows).

Limite actuelle : toute suppression récursive est refusée, quel que soit le chemin. Même un dossier de travail créé par l'agent quelques minutes plus tôt exige une relance par l'opérateur avec `!`.

## 2. Décisions de l'opérateur

| Id | Décision |
|---|---|
| O1 | Le droit de supprimer naît d'une création ou d'une modification constatée par les hooks. |
| O2 | Les emplacements ne se limitent pas à deux racines fixes ; `%TEMP%` et le dossier de brouillons de l'outillage d'agent sont des exemples de zones. |
| O3 | Partage : même workspace (même dépôt). Durée : 24 h après le dernier constat, renouvelée par un nouveau constat. |
| O4 | Les règles deny restent en place jusqu'à un lot d'activation séparé. |
| O5 | Le garde de suppression sera adapté ; il n'est que le support actuel du blocage. |
| O6 | Le suivi et l'autorisation sont un **projet à part**, ni dans le garde de suppression, ni dans le shell d'agent. |
| O7 | La modification ne donne un droit que dans une zone `touched`. Ailleurs, seule la création compte. |
| O8 | La portée repose sur l'emplacement physique, avec équivalence Git Bash / WSL / Windows. Un worktree créé par un agent est supprimable depuis le dépôt principal ; le dépôt principal ne l'est jamais. |
| O9 | Une racine de zone n'est jamais supprimable ; un agent ne peut jamais supprimer un dossier parent. |
| O10 | robocopy est traité comme copy ou move, et ses options de suppression comme une suppression. |
| O11 | Tant qu'un dossier D a un droit valide (non expiré, non révoqué), il est supprimable en entier par toute session du même scope. Exemple : D créé à 10 h est supprimable par une autre session lancée à 20 h le même jour. |
| O12 | Jev (TypeSafe) n'intervient pas dans l'autorisation. |
| O13 | Une modification dans un dossier dont le droit est encore actif relance le chrono de 24 h ; un droit expiré n'est pas réactivé. |

## 3. Mesures (poste Windows, 2026-11-01)

| Mesure | Résultat |
|---|---|
| Lancement d'un binaire de hook Rust par CreateProcess, 20 fois | `MESURÉ` : médiane 4,8 ms, p90 5,2 ms (`hostname.exe` 7,7 ms). Le même lancement via Git Bash prend 33 ms : c'est le fork qui domine. |
| SQLite WAL, ouverture et lecture | `MESURÉ` : 1,0 ms. Écriture avec commit : 9 à 11 ms en `NORMAL`/`FULL`, 2,0 ms en `OFF`. |
| Hooks PreToolUse dans un sous-agent | `MESURÉ` : appliqués (le refus du garde de suppression est reçu par le sous-agent). |
| Dossier déplacé sur le même volume | `MESURÉ` : il garde sa date de création d'origine. |
| Dossier supprimé puis recréé sous le même nom | `MESURÉ` : nouvelle date de création. |
| Fichier supprimé puis recréé sous le même nom | `MESURÉ` : il reprend l'ancienne date (tunneling NTFS). |
| `git rev-parse --path-format=absolute --git-common-dir` | `MESURÉ` : même valeur depuis un worktree et depuis le dépôt principal. |

Conséquence : aucun démon. Un processus est lancé par appel d'outil, et le coût est dominé par le lancement (environ 5 ms).

## 4. Architecture

Un dépôt Rust séparé (O6) produit un seul binaire one-shot, `moira.exe`. Il n'y a ni démon, ni réseau, ni dépendance à un service de mémoire, à une exception : la page de configuration est le seul port en écoute et le seul processus durable : boucle locale seulement, temporaire, lancée à la demande, jamais consultée par rm, mktemp ni les hooks. Elle lit `moira.db` en lecture seule (dont le journal des droits, `GET /api/journal`) et n'ouvre jamais `windows.db`.

| Rôle | Commande | Appelant |
|---|---|---|
| Observer | `moira hook <event>` (JSON du hook sur stdin) | hooks Pre, Post, PostToolUseFailure sur `Write\|Edit\|MultiEdit\|NotebookEdit\|Bash\|PowerShell` ; PostToolBatch, Stop, SessionEnd pour les fenêtres orphelines. Ne refuse rien, sauf une commande dont la marque de révocation n'a pas pu être écrite (§ 7.2). |
| Supprimer | `moira rm <chemin>...` | l'agent, depuis n'importe quel shell ou script |
| Créer un dossier temporaire enregistré | `moira mktemp [--in <zone>]` | l'agent ou un script, sans obligation |
| Gérer | `ls`, `grant`, `forget`, `trash ls\|restore`, `purge` | l'opérateur |

Le garde de suppression ne consulte pas le registre. Il continue de refuser les suppressions récursives directes, et son message renvoie vers `moira rm`. La décision vit donc à un seul endroit et elle porte sur le chemin réel : `moira rm "$TMP"` voit la valeur de `$TMP`, qu'aucun hook Pre ne connaît.

`DÉDUIT` (revue) : cela ne rend pas `moira rm` exclusif. Les voies de suppression que le garde ne reconnaît pas restent ouvertes. Le garde ne peut être retiré (O5) qu'une fois ses refus repris par un autre composant.

Écarté :
- **démon** : la mesure ne le justifie pas ;
- **registre dans le garde de suppression ou dans le shell d'agent** : contraire à O6. Côté shell d'agent, la règle `rm-recursive` du plancher devra devenir optionnelle, ou le plancher ne pas être câblé pour rm ; c'est au lot d'activation ;
- **vérification en sous-processus depuis le garde** : elle sépare la vérification de l'exécution réelle ;
- **réécriture de la commande par `updatedInput`** : option V2, à sonder avant.

## 5. Modèle de droit

### 5.1 Emplacements

Une table ordonnée, chargée depuis un fichier de configuration. Si la configuration est invalide, toute suppression par `moira rm` est refusée. Ce fichier est écrit par l'opérateur (`moira config ui`). Son contenu effectif est verrouillé derrière `moira config accept` : la configuration validée (règle `[default]`, table `[rights]`, chaque emplacement dans l'ordre du fichier avec son texte, son mode, son `applies` et son `trash`, absents du disque compris) est rendue en une ligne canonique, enregistrée à l'acceptation dans le fichier `state` (ligne `policy=`) et dans la base (clé `policy_seen` de la table `meta`). Tout chargement hors acceptation dont la ligne enregistrée diffère de la courante (dans l'une ou l'autre copie) est refusé (`MOIRA-E-CONFIG`), là où l'est déjà un emplacement dont l'identité a changé : `rm`, `mktemp`, `grant`, `purge`, `trash restore` et `trash adopt` (démarrage commun), `clock reset` et le hook (lecture seule, aucun droit accordé ni renouvelé). Commentaires, espaces, ordre des clés d'une table, guillemets et orthographe d'une durée (`72h` ou `3d`) ne changent pas la ligne ; l'ordre des emplacements, la casse ou un séparateur final du texte d'un emplacement la changent. L'apparition ou la disparition sur le disque d'un emplacement absent n'est pas un changement de contenu. Sans ligne enregistrée dans aucune des deux copies, un `config.toml` est refusé (`MOIRA-E-CONFIG`, « no accepted configuration content is recorded yet ») jusqu'à `moira config accept`, comme un contenu modifié ; si des emplacements ont aussi changé, un seul message nomme les deux causes. Seule la table intégrée est enregistrée sans l'opérateur, au premier chargement : un `config.toml` qui apparaît ensuite avec un contenu différent est donc refusé jusqu'à acceptation. Une ligne enregistrée illisible est une erreur, jamais une absence. `moira config check` rapporte l'état du contenu (`accepted`, `changed`, `not yet recorded`), liste chaque élément qui diffère et sort en code 1 pour un contenu modifié comme pour un fichier jamais accepté (la table intégrée jamais enregistrée n'est pas en attente) ; la page de configuration enregistre sans accepter et renvoie l'opérateur à `moira config accept`.

```toml
schema = 1

[[location]]
path = "%USERPROFILE%"
mode = "protected"
applies = "self"

[[location]]
path = "~/.claude"
mode = "protected"
applies = "self"

[[location]]
path = "%TEMP%/claude"
mode = "protected"
applies = "tree"

[[location]]
path = "%TEMP%"
mode = "touched"
trash = "none"

[[location]]
path = "~/.agent-scratch"
mode = "touched"
trash = "none"

[default]
mode = "created"
trash = "72h"

[rights]            # optionnelle ; valeurs par défaut ci-dessous
duration = "24h"
renew_grant = false
```

Table `[rights]` (optionnelle) :
- `duration` : durée de chaque nouveau droit (`mktemp`, `grant`, `hook`) et de chaque renouvellement (`maintenant + duration`). Même syntaxe que `trash` (`72h`, `3d`), de `1h` à `30d` inclus. Une valeur hors bornes ou illisible, une clé inconnue ou un `renew_grant` qui n'est pas un booléen invalide la configuration : `rm` refuse tout, `mktemp` refuse, le hook n'accorde ni ne renouvelle rien.
- `renew_grant` : `false` par défaut. Une écriture constatée ne prolonge alors pas un droit d'origine `grant` (elle prolonge toujours ceux d'origine `mktemp` et `hook`) ; `true` rend le comportement de la tranche B3. Le pré-contrôle en lecture seule du hook applique le même filtre : une écriture que seul un `grant` couvre n'ouvre pas `moira.db` en écriture.
- Un droit déjà écrit garde son échéance : un changement ne vaut que pour les droits accordés ou renouvelés ensuite.
- Ces réglages ne passent jamais par une variable d'environnement : un agent pose les siennes, et un réglage qui allonge des droits ne doit pas dépendre de lui. Ils vivent dans `config.toml`, que `moira config ui` affiche et réécrit.
- Absente, la table donne `24h` et `false` : un `config.toml` antérieur fonctionne sans changement.

Toujours protégés, en plus de la table : racines de volume, configuration, base et binaire de moira, `settings.json` et les hooks.

| Mode | Acquisition d'un droit | Unité accordée |
|---|---|---|
| `protected` | aucune | sans objet |
| `touched` | création constatée, ou modification constatée (O7) | création : le dossier créé le plus haut. Modification : le dossier qui contient le fichier modifié (`R/D/a/f` donne `a`, `R/D/f` donne `D`). Jamais R ; un fichier posé directement dans R n'accorde rien. |
| `created` | création constatée seulement | le dossier créé le plus haut |

### 5.2 Durée, renouvellement, réacquisition

- Un droit couvre son dossier et tous ses descendants (O11). Il est valide jusqu'à `dernier constat + durée` (`[rights] duration`, 24 h par défaut, § 5.1), borne exclue.
- **Acquisition et renouvellement sont deux règles distinctes** :
  - acquisition : un nouveau droit ne naît que sur l'unité du § 5.1 (parent immédiat du fichier modifié en zone `touched`, ou dossier créé le plus haut) ; elle ne crée jamais de droit sur un ancêtre non accordé ;
  - renouvellement : tout constat (création ou modification) prolonge de la durée configurée **tous** les droits valides qui couvrent le chemin constaté, en zone comme hors zone. Si D et `D/a` ont chacun un droit valide, une écriture dans `D/a/f` renouvelle les deux. Exception : un droit d'origine `grant` n'est renouvelé que si `renew_grant = true` (§ 5.1) ; avec `false` et un `grant` sur D plus un droit `hook` sur `D/a`, seul `D/a` est prolongé.
- **Après expiration** (O13) : seule une modification dans un dossier dont le droit est encore actif relance le chrono. Un droit expiré n'est réactivé par aucune modification, ni en zone `touched`, ni ailleurs. L'état `expired` est donc conservé pour l'identité et le scope : sinon, une écriture ultérieure dans ce dossier passerait pour une première acquisition. La purge ne retire un état `expired` qu'une fois l'identité disparue du disque.
- **Exclusions** : une marque `revoked` sur une identité exclut tout son sous-arbre, indépendamment des droits positifs. Aucune acquisition ni aucun renouvellement n'est possible sous une marque `revoked`.
- Ne renouvellent rien : une lecture, un listing, un `mkdir -p` sans changement, une vérification du droit, une tentative de suppression, un Post rejoué (dédoublonné par `(session_id, tool_use_id)`).
- Un recul d'horloge suspend les droits concernés.
- Implémenté (tranche B3) pour Write, Edit, MultiEdit et NotebookEdit, § 6.3 ; restent à faire pour Bash et PowerShell (tranche C).

### 5.3 États

`observing` → `eligible` → `expired`. À cela s'ajoutent `revoked` (marque persistante, levée seulement par `grant`) et `uncertain` (preuve incomplète, observation échouée ou fenêtre orpheline). Seul `eligible` autorise `rm`.

### 5.4 Portée

- Le scope est l'identité physique du `git-common-dir` (numéro de série du volume + index de fichier), résolue au premier appel de la session. Elle est identique pour un worktree et pour son dépôt principal (`MESURÉ`).
- La racine du dépôt principal (première entrée de `git worktree list --porcelain`) fait l'objet d'un **refus explicite**, même si elle a été créée par un agent ou se trouve dans une zone.
- Un worktree n'obtient un droit que par une création constatée. Partager le scope ne suffit pas.
- Hors dépôt git (`SUPPOSÉ`, défaut retenu) : le droit ne vaut que pour la session qui l'a acquis. Un sous-agent partage le `session_id` de sa session parente (`MESURÉ`, [`probes.md`](probes.md) § 4), donc ce droit le couvre aussi.
- Aucun repli par nom de dossier n'est utilisé pour les dépôts (O8).

### 5.5 Chemins

- `C:\x`, `C:/x`, `/c/x` (Git Bash), `/mnt/c/x` (montage drvfs par défaut de WSL) et `\\?\C:\x` se ramènent à une forme Windows. Ensuite, le chemin est ouvert via Windows et `GetFinalPathNameByHandle` + l'index de fichier font foi.
- Aucune substitution textuelle pour la casse ni pour les noms 8.3.
- Montage WSL personnalisé, bind mount, système de fichiers natif WSL (ext4) : refus en V1. Depuis WSL, l'agent appelle `moira.exe` par interop. L'inode vu depuis `/mnt/c` n'est pas l'index de fichier Windows (`MESURÉ`, [`probes.md`](probes.md) § 3).
- Un chemin relatif exige un cwd connu. Une résolution impossible entraîne un refus.
- Aucun module de chemins existant n'est réutilisé comme autorité (`DÉDUIT`, revue) : ceux qui ont été lus retombent sur une forme lexicale quand la résolution échoue, ou acceptent une égalité lexicale avant de résoudre.

### 5.6 Journal des droits

Un droit est rattaché à un scope, pas à une session : dans un dépôt, toutes les sessions partagent le scope du dépôt. Le journal des droits ([ADR 0001](adr/0001-journal-des-droits.md)) garde, dans `moira.db`, quelle session déclarée a obtenu ou renouvelé quel droit, et par quelle écriture observée. Il renseigne l'opérateur et ne décide de rien : `moira rm` ne le lit pas.

- Une ligne par (session déclarée ou aucune, identité du droit, scope, fichier, origine) : dossier du droit, `first_at`, `last_at`, nombre d'écritures. Une même écriture répétée met `last_at` à jour et incrémente le compte. Le fichier journalisé par le hook est celui que le Pre a mesuré, jamais le `file_path` du Post, que n'importe quel appel d'outil peut forger. Un dossier ou un fichier de plus de 32 767 unités UTF-16 (la limite d'un chemin Windows) est une erreur : la transaction échoue, comme pour tout échec du journal. La session de `moira grant` est vide (l'opérateur) ; celle de `mktemp` est `CLAUDE_CODE_SESSION_ID` quand il est posé, sinon vide.
- Écrit dans la transaction du droit, par `moira hook` (le droit accordé, et chaque droit couvrant réellement renouvelé : un droit expiré, un `grant` avec `renew_grant = false` ou une chaîne révoquée ne renouvelle rien et ne laisse donc aucune ligne), par `mktemp` et par `grant`. Un échec d'écriture du journal fait échouer la transaction entière, comme celui du droit. Un Post qui n'accorde ni ne renouvelle rien n'écrit pas `moira.db`.
- Chaque écriture du journal supprime les lignes dont `last_at` a plus de 30 jours (constante, ni réglable ni lue dans l'environnement).
- La page de configuration le montre en lecture seule par `GET /api/journal` (même jeton, mêmes contrôles Host et Origin que `/api/document`) : scope, session, dossier, fichiers. La réponse est bornée : les 5 000 lignes les plus récentes (`last_at` décroissant), sans celles dont `last_at` dépasse la rétention de 30 jours (elles restent stockées jusqu'à la prochaine écriture du journal) ; une coupe est signalée dans le JSON (`truncated`) et sur la page. L'état du dossier (`valid`, `expired`, `deleted`) est calculé à l'affichage d'après les droits de `moira.db`. Les chemins sont isolés pour le sens d'écriture (`unicode-bidi: isolate`), pour qu'un nom de fichier à caractères de format ne s'affiche pas inversé. Un droit sans aucune ligne de journal (antérieur à la mise à jour) est rangé sous une session inconnue. Les identifiants de session sont masqués comme dans `moira ls`, sans session « propre », et présentés comme déclarés. La page ouvre `moira.db` en lecture seule, ne l'a jamais migrée (un schéma qui n'est pas le courant donne un message) et n'ouvre jamais `windows.db`.
- Deux avis sont affichés : les écritures par Bash ou PowerShell ne sont pas encore observées (depuis C1a, l'avis de la page dit que seuls les dossiers qu'une commande nomme sont observés : ni les créations indirectes, ni encore celles d'un générateur, ni un dossier déplacé, § 6) ; une écriture dans un dossier `grant` avec `renew_grant = false` ne renouvelle rien et n'ajoute donc aucune ligne après celle du `grant` lui-même.

## 6. Observation

1. **Write, Edit, MultiEdit, NotebookEdit** : au Pre, les chemins déclarés sont résolus et leur état est noté, ainsi que le premier ancêtre absent. Au Post réussi, on constate la création (ancêtre apparu, identité neuve, date de création postérieure au Pre) ou la modification.
2. **Bash, PowerShell** (décisions de l'opérateur du 2026-11-03, mesures : [`probes.md`](probes.md) § 9) :
   - au Pre comme au Post, instantané des seuls candidats, comme pour un Write (premier ancêtre absent, identité du dossier existant où il apparaîtrait). Candidats : jetons de chemin statiques, cibles de redirection, destinations de copie, dernier segment de l'URL sans `.git` pour un `git clone` sans dossier, paramètres `-Path`, `-LiteralPath`, `-Destination`, `-OutFile` et `-Name` avec `-Path` en PowerShell et leurs alias courants. Tout argument qui n'est pas une option est aussi un candidat (`cargo new foo`), dans la limite de 64 candidats par commande. Pour une copie récursive (`cp -r`, `cp -R`, `cp -a`, `Copy-Item -Recurse`, `xcopy /E`), `dest\<dernier segment de la source>` est candidat en plus de `dest`. Une variable qui a reçu une valeur littérale plus tôt dans la même commande (`D=/tmp/x; mkdir -p $D`) est développée ; l'affectation elle-même n'est pas un candidat. Un chemin relatif se résout contre le cwd du payload et les `cd <chemin littéral>` d'une chaîne `&&` ou `;` ; un élément dynamique (`$VAR` sans valeur littérale connue, `$(...)`, accents graves) est abandonné lorsqu'il se trouve en position de candidat (argument ou cible de redirection d'une commande), et les jetons relatifs qui le suivent aussi. Rendent aussi inconnus les jetons relatifs qui suivent : un `cd` ou `pushd` vers un chemin dynamique, `cd -`, un `cd` ou `pushd` dont la cible est d'une forme non supportée (chemin POSIX hors `/tmp` et `/c/...`, `/mnt/c/...`, UNC, lecteur relatif) ou dont le `..` sort de la racine, `eval`, et un `( ... )` plus profond que 64 niveaux. Un chemin d'une forme non supportée dans un argument ordinaire, ou dont le `..` sort de la racine, est seulement abandonné : il ne rend rien d'autre inconnu. Les formes acceptées dépendent du shell : `/c/...` est la forme de Git Bash seulement, `/mnt/<lettre>/...` n'est acceptée par aucun des deux, et PowerShell n'accepte ni l'une ni l'autre (`C:\...` et `C:/...` valent pour les deux) Ne les rendent pas inconnus : une affectation à valeur dynamique (la variable devient inconnue), un test (`[ ... ]`, `[[ ... ]]`, `test`), l'en-tête d'une boucle (`for x in $LISTE`, la variable de boucle devient inconnue) ni le script opaque d'un `sh -c` ; à droite d'un `||`, un `cd` de gauche n'a pas déplacé la base, et après la liste elle est inconnue sauf si la droite est `exit` ou `return` ;
   - le cwd n'est relevé qu'à plat (ses enfants directs), jamais récursivement ;
   - une zone n'est inventoriée à plat que si la commande la nomme (`$TEMP`, `/tmp`, `%TEMP%`, `$env:TEMP`) ou nomme un générateur connu (`mktemp -d`, `New-Item -ItemType Directory` sous `$env:TEMP`). Un droit n'y naît que si un seul nouveau dossier y est apparu, créé après le Pre, sans fenêtre chevauchante d'un autre scope ; deux nouveaux dossiers ou plus n'accordent rien ;
   - hors zone, le dossier porteur d'un droit valide qui couvre un candidat est relevé pour le renouvellement ;
   - budget : p50 visé de 40 ms pour le Pre et le Post réunis d'un appel ordinaire ; 500 ms au plus par appel quand une zone est inventoriée, sans plafond d'entrées ; au-delà, la zone ou le candidat en cours passe en `uncertain` et n'accorde rien ;
   - développements, selon l'environnement du hook : `~`, `$HOME`, `$TEMP`, `$TMP`, `$TMPDIR`, `/tmp` et `/c/...` en Git Bash, `$env:TEMP` et `$env:USERPROFILE` en PowerShell ; toute autre variable fait abandonner le jeton ;
   - rôle d'un candidat (décision de l'opérateur du 2026-11-03), posé par le tokenizer et stocké dans la fenêtre avec lui : (1) un candidat que ne nomment que des verbes qui lisent (liste de refus `READ_VERBS` et `READ_GIT` de `src/candidates.rs` : `ls`, `cat`, `tail`, `grep`, `find`, `echo`, `git status`, `Get-ChildItem`, `Get-Content`, `Format-*`..., `sed` sans `-i`, `awk` sans `inplace`) n'accorde ni ne renouvelle rien ; un verbe absent de la liste garde la règle générale ; (2) la modification d'un fichier existant (identité, taille ou date d'écriture changées) n'accorde ni ne renouvelle que si le candidat est en position d'écriture (`WRITE_VERBS` et les cibles du même fichier : redirections `>`, `>>`, `2>`, `&>`, `tee`, `touch`, `mkdir`, `New-Item`, `Set-Content`, `Add-Content`, `Out-File`, `sed -i`, destination d'une copie et `dest\<source>`, `-OutFile` et `-FilePath`) ; une création (dossier apparu, créé après le Pre) garde la règle générale (`cargo new foo`). Un chemin nommé par plusieurs commandes n'est en lecture seule que si toutes le sont, est en écriture si l'une écrit, et n'est déplacé que si toutes le déplacent ;
   - le texte sélectionne, le delta constate ; un tokenizer simple suffit : une mauvaise sélection coûte un instantané, elle n'accorde jamais un droit.
3. **Protocole** :
   - une fenêtre `(session_id, tool_use_id)` s'ouvre au Pre et se ferme au Post ;
   - les fenêtres Pre sont persistées dans une base séparée en `synchronous=OFF` (2 ms). En mode OFF, SQLite ne perd des données que si le système d'exploitation plante ou si le courant est coupé, pas si le processus plante (`DÉDUIT`, documentation SQLite). Après un tel plantage, aucune fenêtre ouverte ne survit, et un Post sans Pre n'accorde rien. Si cette base est corrompue, elle est réinitialisée et toutes ses fenêtres passent en `uncertain` ;
   - les droits, les révocations et les marques de conflit s'écrivent dans la base principale en `NORMAL` (9 à 11 ms), seulement quand il y a quelque chose à publier ;
   - aucun droit avant le Post, ni en arrière-plan (`run_in_background`, `backgroundTaskId`), ni après un timeout : ni octroi ni renouvellement, et une telle fenêtre se ferme sans écrire `moira.db` ;
   - les orphelines sont fermées par PostToolBatch, puis Stop ou UserPromptSubmit, puis SessionEnd, puis par un TTL (timeout Bash maximal + 60 s).

   Tranche B1 (faite) : `moira hook <événement>` tient ces fenêtres pour Write, Edit, MultiEdit et NotebookEdit dans `windows.db`, à côté de `moira.db`, sans accorder aucun droit.
   - Le code de sortie est toujours 0 et stdout reste vide, car Claude Code lit l'un et l'autre comme une décision ; un échec tient en une ligne sur stderr.
   - `session_id` et `cwd` viennent du payload (`scope::resolve_payload`), jamais de l'environnement ni du cwd du processus hook. Le reste de l'environnement du hook est transmis à git, comme `moira rm` transmet le sien : `USERPROFILE` décide du gitconfig global, donc du `safe.directory`, et les deux doivent résoudre la même portée.
   - Un `session_id` qui n'est pas un UUID fait ignorer tout événement. Le `cwd` n'est exigé qu'au Pre : relatif ou absent du disque, il fait ignorer le Pre ; les événements qui ferment des fenêtres ne le lisent pas, car fermer davantage est le sens sûr.
   - Un Pre ne crée pas le dossier de données : s'il n'existe pas, rien n'est enregistré. Un Post, un PostToolBatch et les événements de fin ne créent pas `windows.db`.
   - `Stop` et `UserPromptSubmit` ne ferment que les fenêtres sans `agent_id` ; `SubagentStop` celles de son `agent_id`.
   - Une fenêtre ouverte depuis plus de 660 s est lue comme `uncertain` ; son Post tardif ne la ferme pas. Les lignes de plus de 24 h sont supprimées à l'ouverture d'une fenêtre.
   - État `failed` : un `PostToolUseFailure`, ou un `PostToolUse` dont `tool_response.error` est une chaîne non vide (cas de NotebookEdit), ferme la fenêtre en `failed` ; un succès la ferme en `closed`. Un Post tardif sur une fenêtre `uncertain` la laisse `uncertain`.
   - Correspondance Pre/Post : un Post ne ferme que la fenêtre de même `tool_name` et de même `agent_id` ; sinon rien ne change et une ligne part sur stderr. Un Post daté d'avant l'ouverture de sa fenêtre la passe en `uncertain`.
   - Bornes : un `session_id`, `tool_use_id` ou `agent_id` de plus de 256 octets fait ignorer l'événement ; dans un PostToolBatch, un `tool_use_id` trop long est ignoré.
   - Un `windows.db` illisible (en-tête invalide) est remplacé par un fichier neuf à l'appel suivant ; les fenêtres qu'il contenait sont perdues, ce qui n'accorde rien.

   Tranche B2 (faite) : `moira hook` accorde un droit d'origine `hook` pour Write, Edit, MultiEdit et NotebookEdit. Le payload est forgeable depuis un appel d'outil (`echo '{...}' | moira hook PostToolUse` est accepté) : aucun droit ne naît de l'événement ni de l'état de la fenêtre, seulement d'un changement du disque que moira a mesuré lui-même entre son instantané du Pre et sa mesure du Post. Dans le doute, aucun droit.
   - Pre : le chemin déclaré (`file_path`, ou `notebook_path` pour NotebookEdit) doit être sa propre forme canonique (absolu, antislashs, ni `.` ni `..`, ni `\\?\`, ni point final). moira note dans la fenêtre l'identité, la taille et la date d'écriture du fichier s'il existe, sinon le premier ancêtre absent et l'identité du dossier existant où il apparaîtrait. Un reparse point sur le chemin, un fichier qui n'en est pas un ou un instantané impossible : pas de fenêtre, une ligne sur stderr.
   - Post réussi dont `close_window` a fermé la fenêtre (état `closed`) : moira relit le disque, puis décide. Création : le premier ancêtre absent existe maintenant comme dossier ordinaire, dans le même parent qu'au Pre, avec une date de création non antérieure à l'instant du Pre, relevé au tick de 100 ns sur l'horloge qui date les créations (une date antérieure est un déplacement, § 7, et rien n'est accordé sous ce dossier), et le fichier déclaré y existant ; l'unité est ce dossier, le plus haut créé. Modification : le fichier n'existait pas au Pre, ou son identité, sa taille ou sa date d'écriture ont changé (Edit remplace le fichier par un temporaire renommé : l'identité change) ; l'unité est le dossier qui contient le fichier. La création l'emporte sur la modification.
   - L'unité est refusée si elle est une racine de volume, une racine d'emplacement, un objet protégé ou sous une protection `tree`, un dossier nommé `.git`, un dossier de corbeille ou détaché par moira, ou si une marque `revoked` la couvre. Mode de l'emplacement le plus proche (§ 5.1) : création accordée sauf en `protected` ; modification accordée seulement en `touched`.
   - Scope : `session_id` et `cwd` du payload, le `cwd` du Post devant être celui du Pre et canonique ; la session est inscrite par `scope::commit` avant le droit, qui va sous la clé que `commit` renvoie, celle que `rm` résoudra. Le droit vaut maintenant + la durée configurée. Une ligne `(identité, scope)` déjà présente n'est jamais réécrite par un octroi, quel que soit son état ; seul le renouvellement de B3 la prolonge, et seulement si elle est valide.
   - Droit né d'une création : il porte un plancher (instant du Pre), et `rm` refuse `MOIRA-E-MOVED-IN` tout objet de l'arbre créé avant lui ; un droit né d'une modification n'en porte pas (le dossier préexiste, O7).
   - Une modification n'accorde jamais un dossier qui contient une entrée `.git`, fichier ou dossier (racine d'un worktree ou d'un dépôt) ; `rm` traite de même un fichier `.git` plus ancien que le droit qu'un dossier `.git`.
   - Le dossier qui contient le fichier est noté au Pre dans tous les cas, fichier existant compris ; si son identité a changé au Post (dossier renommé puis remplacé), rien n'est accordé et une ligne part sur stderr.
   - Une création n'est attribuée que si le fichier déclaré existe au Post sous le dossier créé (limite : « Limites connues »).
   - Ordre : la fenêtre est fermée dans `windows.db` avant que le droit soit écrit dans `moira.db`. `moira.db` n'est ouverte en écriture qu'une fois l'unité connue. Tout ce que l'écriture refuserait l'est d'abord en lecture seule (scope résolu mais non inscrit, dont le dépôt est protégé comme il le sera inscrit ; droit déjà présent pour l'identité et le scope ; configuration lue sans rien enregistrer). Un Post qui n'accorde rien n'écrit donc `moira.db` que si un autre processus change le registre, le disque ou la configuration entre cette lecture et l'écriture. Configuration illisible, base absente, horloge reculée de plus de 300 s, scope non résolu : aucun droit, une ligne sur stderr, code 0. La ligne du journal des droits (§ 5.6) pour le droit accordé est écrite dans la même transaction que lui.
   Tranche B3 (faite) : `moira hook` renouvelle les droits couvrants (§ 5.2). Un renouvellement prolonge un droit de suppression : il est aussi sensible qu'un octroi et naît de la même preuve, le changement du disque que moira a mesuré lui-même entre le Pre et le Post (création, fichier apparu, ou identité, taille ou date d'écriture changées). Jamais de l'événement, de l'état de la fenêtre ni du payload. Dans le doute, rien n'est prolongé.
   - Règle : tout constat sur le fichier P prolonge à `maintenant + durée` chaque droit **du scope de l'appelant**, encore valide (`expires_at > maintenant`, borne exclue), dont l'identité est celle du dossier qui contient P ou d'un de ses ancêtres physiques, quel que soit le mode de l'emplacement, et l'origine du droit (`mktemp`, `hook`, et `grant` seulement si `renew_grant = true`). La chaîne d'ancêtres est résolue par handle (identité), jamais par un préfixe de texte ; un chemin qui traverse une jonction ou un lien, ou un ancêtre qui est lui-même un reparse point, ne renouvelle rien.
   - Un renouvellement ne raccourcit jamais (`max(expires_at, maintenant + durée)`), ne change ni `created_at` ni l'origine ni le plancher, n'insère aucune ligne, et met `last_seen_at` à maintenant.
   - O13 : un droit expiré (`expires_at <= maintenant`) n'est ni renouvelé ni recréé par aucune écriture, en zone `touched` ou ailleurs ; il garde son état pour l'identité et le scope. `rm` reste refusé, `ls` le donne `expired`.
   - Exclusions : aucun renouvellement sous une marque `revoked` de n'importe quel scope qui couvre le dossier de P (identité de la chaîne, ou chemin au-dessus), ni pour un Post rejoué, une fenêtre incertaine ou en échec, un Post sans Pre ou qui ne correspond pas à son Pre, ni sans changement mesuré, ni quand l'horloge a reculé de plus de 300 s.
   - Écriture : acquisition et renouvellement d'un même Post se font dans une seule transaction de `moira.db`, une fois la fenêtre fermée (fermer, mesurer, résoudre et inscrire le scope, accorder si absent, renouveler). La phase de lecture seule décide ; un Post qui n'accorde ni ne renouvelle rien n'écrit pas `moira.db`. Une ligne du journal des droits (§ 5.6) par droit réellement renouvelé est écrite dans cette même transaction : un échec du journal annule aussi le renouvellement. Un renouvellement ne vérifie pas les protections de l'octroi (racine d'emplacement, mode, `.git`) : elles décident d'une unité nouvelle, pas de la prolongation d'un droit déjà accordé.
   - Horloge : un renouvellement n'a lieu que si `maintenant` n'est pas en deçà du maximum d'horloge enregistré (lu dans la transaction), pour qu'un recul toléré (moins de 300 s) ne rende pas la vie à un droit déjà expiré en temps réel ; `last_seen_at` ne recule jamais. L'octroi relit les marques `revoked` dans la même transaction et n'insère rien si l'une couvre l'unité. `moira clock reset` ramène à `maintenant + durée` toute échéance qui le dépasse.
   - Deux Post de sessions d'un même dépôt qui renouvellent le même droit en même temps sont sérialisés par le délai d'occupation de SQLite ; `max` laisse la valeur la plus tardive.

   Tranche C1a (faite) : `moira hook` tient les fenêtres Bash et PowerShell et accorde ou renouvelle d'après les seuls candidats **nommés** par la commande (puce « Candidats » du point 2). Les relevés à plat, celui du cwd comme celui des zones, et le générateur (`mktemp -d`, `$TEMP`, `/tmp` nommés comme zone) forment la tranche C1b, pas encore faite : un dossier créé sans être nommé n'est pas attribué, et C1a ne lit jamais un dossier récursivement.
   - Fenêtres : même appariement, mêmes états (`failed`, `uncertain`), même TTL et mêmes fermetures d'orphelines que pour les outils d'écriture. Un appel sans candidat ouvre quand même une fenêtre, sans instantané, pour que C1b y trouve les chevauchements. Un appel dont le payload porte `run_in_background` (au Pre comme au Post), un `backgroundTaskId` (entrée ou réponse), `tool_response.interrupted` à vrai, ou une réponse en échec ou en timeout (`PostToolUseFailure`) ferme sa fenêtre en `failed` : ni octroi ni renouvellement, et `moira.db` n'est pas écrite.
   - Candidats : produits au Pre seulement, par le module `candidates` (texte pur, sans disque ni environnement), puis stockés dans la fenêtre ; le Post n'en reçoit jamais de nouveaux de son payload, qui est forgeable. Au plus 64, dans l'ordre d'apparition, sans doublon (casse ignorée). Le lecteur est borné par construction : au plus 1 Mio de texte, 1 024 mots par commande et 1 024 mots convertis en chemin (gardés ou non), 4 Mi de pas de lecture (caractères lus plus octets de variables développés), un mot de 4 096 octets au plus (un développement de variable ou d'accolades qui le dépasserait rend le mot dynamique), 64 Kio de variables au total (au-delà une variable nouvelle est inconnue, jamais reprise de l'environnement), 64 niveaux de `( ... )` suivis, et l'échéance du budget de l'appel, vérifiée en cours de lecture ; le lecteur rend alors ce qu'il avait trouvé. `MESURÉ` (`tests/c1a_bounds.rs`, release) : une variable décuplée à chaque niveau (40 niveaux), 16 000 `(` avec une variable de 100 Kio, deux groupes de 128 000 alternatives et un million de mots coûtent au plus 4,4 Mo de tas et 86 ms. Chaînes `;`, `&&`, `||`, `|`, `&` et retours à la ligne ; un `( ... )` rend le dossier courant et les variables à sa fermeture ; le corps d'un document ici n'est jamais lu ; guillemets, échappements et accolades `{a,b}` non protégées sont développés (une suite `{1..3}` rend le jeton dynamique) ; un script passé à `sh -c`, `powershell -Command` ou `cmd /c` est opaque. `cd` est suivi dans une chaîne, mais pas à gauche d'un `|` ni d'un `&`. En PowerShell, `$d = 'valeur'` est suivi, `-Path`, `-LiteralPath`, `-FilePath`, `-OutFile`, `-Destination` et `-Name` (joint à `-Path`) désignent des chemins, et les valeurs de `-ItemType`, `-Value` et autres paramètres connus n'en sont pas. Une commande native (`git`, `cargo`, `xcopy`) suit les mêmes règles qu'en Bash.
   - Pre : chaque candidat est relevé comme la cible d'un Write (`acquire::snapshot` : forme canonique, premier ancêtre absent, identité du dossier où il apparaîtrait, reparse point refusé). Un candidat qui existe déjà comme dossier n'a pas d'instantané, donc ne peut rien donner (`rm -rf X; cp -r src X` n'accorde rien) ; un candidat illisible est écarté sans bruit. Budget de 500 ms par appel : le Pre note sa durée dans la fenêtre, le Post dispose du reste, et passé ce temps les candidats restants ne sont ni relevés ni mesurés, donc n'accordent rien. Le budget est compté depuis le début du traitement de l'événement, hors lancement du processus, lecture de la commande comprise. Un candidat sur un lecteur réseau (`GetDriveTypeW` rend `DRIVE_REMOTE`) n'est pas relevé : un seul accès lent dépasserait le budget. Le tokenizer marque les candidats que nomme un verbe de déplacement (`mv`, `move`, `ren`, `rename`, `Move-Item`, `mi`, `Rename-Item`, `git mv`, `robocopy` avec `/MOV` ou `/MOVE`) ; la marque est stockée dans la fenêtre.
   - Post réussi dont la fenêtre est fermée : chaque candidat est mesuré (`acquire::measure_candidate` : il peut être un fichier ou un dossier) puis décidé comme en B2. Un dossier apparu au chemin même du candidat est une création de ce dossier (date de création non antérieure au Pre, même parent) ; un dossier créé plus haut (`mkdir -p a/b`) est l'unité, le plus haut créé ; un fichier nouveau ou changé dans un dossier existant est une modification, accordée en mode `touched` seulement. Le droit d'un dossier-candidat se range sous la chaîne d'identités qui commence par ce dossier. Tout candidat non lisible au Post est écarté sans erreur. Un candidat marqué comme déplacé ne décide rien (§ 7.3 : un dossier apparu par un déplacement annoncé est ambigu, et entre volumes il porte la date de la copie, postérieure au Pre) : ni octroi, ni renouvellement. La révocation des droits au Pre reste la tranche C2.
   - Écriture : `moira.db` est ouverte en lecture seule d'abord, et en écriture seulement si un candidat accorde ou renouvelle ; tout est écrit dans une seule transaction (`put_and_renew_many`), les renouvellements de toutes les observations avant les insertions, pour qu'un droit né dans la transaction ne soit pas renouvelé ni journalisé par une observation suivante. La ligne du journal (§ 5.6) a pour fichier le candidat mesuré. Deux candidats d'une même unité n'insèrent qu'une ligne, le journal garde le premier.
4. **Concurrence** : une fenêtre Bash qui chevauche une fenêtre d'un autre scope n'accorde aucun droit par générateur (dossier que la commande ne nomme pas). Un candidat nommé suit les règles d'un Write (B2) : chemin nommé, création mesurée après le Pre. Une création Bash n'est jamais accordée pour tous les nouveaux enfants d'une zone (cas de plusieurs sessions qui créent chacune leur dossier dans la même zone).
5. **Couverture** : `MESURÉ` (étiquetage statique, contrôlé sur 30 commandes par un second étiqueteur indépendant, 29 sur 30 d'accord), 27 % des créations de dossier par Bash manquées sur un échantillon de 300 commandes réelles qui compte 26 créations (intervalle à 95 % de 14 à 46 %), avec les règles d'avant les compléments de l'opérateur (arguments nus, `dest\<source>` d'une copie récursive, variables littérales). Recalculé en C1a avec le tokenizer livré sur les mêmes étiquettes : 19 % (5 créations sur 26 ; 8,5 à 37,9 %), dont 4,5 % pour les dossiers nommés (1 sur 22) ; les 4 créations indirectes restent manquées par construction. Sur le tirage complémentaire, les 13 générateurs attendent C1b (12 manqués sur 13), les dossiers nommés sont manqués à 6,7 % (3 sur 45). Méthode et détail dans [`probes.md`](probes.md) § 10 ; sans seuil bloquant. Le 20,1 % mesuré lors de l'étude préalable porte sur les fenêtres Bash chevauchant un autre projet, pas sur les créations. Les créations indirectes (build, `npm install`, archive) ne sont pas attribuées ; la voie de recours est `moira mktemp` ou un `grant` de l'opérateur.

## 7. Déplacements et copies

1. **Une date de création antérieure au Pre exclut la création** : un D apparu ainsi a été déplacé, pas créé (`MESURÉ` : un déplacement sur le même volume conserve la date). La date sert seulement à refuser, jamais à accorder.
2. **Déplacement annoncé par le texte** (`mv`, `move`, `Move-Item`, `ren`, `robocopy /MOV` ou `/MOVE`) :
   - si la destination est couverte par **un ou plusieurs** droits valides et que la source n'est pas couverte par ces mêmes droits, chaque dossier porteur d'un droit couvrant reçoit une marque `revoked` **au Pre**, avant l'exécution ;
   - la marque persiste : un delta ultérieur ou un Write dans le sous-arbre ne la lève pas. Seul `grant` la lève ;
   - **si la marque ne peut pas être écrite, le hook refuse la commande**. C'est la seule exception à la règle « l'observateur ne refuse rien » du § 4.
3. **Déplacement entre deux volumes** : la destination est alors l'unique copie restante. Un D apparu par un déplacement annoncé est un constat ambigu, sans droit. Un déplacement non annoncé (script, Explorateur) reste une limite, à accepter explicitement.
4. **Copie** (`cp -r`, `copy`, `xcopy`, `robocopy` sans `/MOV`, `/MOVE`, `/MIR` ni `/PURGE`) :
   - une destination apparue est une création ;
   - une copie vers une destination existante est une modification. Elle acquiert un droit seulement en zone `touched`. Hors zone, elle ne crée ni ne réactive aucun droit, mais elle renouvelle un droit valide qui couvre la destination ;
   - une copie qui conserve les dates (`/DCOPY:T`, `cp -a`) peut passer pour un déplacement et ne rien accorder : c'est un faux négatif, dans le sens sûr.
5. **`robocopy /MIR` et `/PURGE`** sont des suppressions. Ils l'emportent sur `/MOV` et `/MOVE` dans la même commande, et le garde de suppression les refuse comme `rm -rf` (lot 0, fait).
6. **Corbeille** : en mode `created`, un déplacement manqué reste récupérable pendant 72 h.

## 8. Suppression : `moira rm`

Refus si une seule des conditions suivantes n'est pas remplie, pour chaque opérande :

1. configuration et base lisibles, schéma compatible ;
2. chemin résolu physiquement, sans lien, jonction ni reparse point sur la cible ou ses ancêtres ;
3. cible couverte par un droit `eligible` du scope appelant. On vérifie trois choses : l'identité du dossier porteur du droit est celle du registre ; la cible appartient physiquement à ce dossier ; l'identité de la cible ne change pas jusqu'à l'opération ;
3 bis. aucune marque `revoked` sur la cible, sur **aucun** de ses ancêtres (y compris au-dessus du dossier porteur du droit positif), ni dans le sous-arbre de la cible (requête par identité et par chemin dans le registre). Cas de test : droits valides sur D et `D/a`, révocation de D, puis `rm D/a` doit être refusé ;
4. cible **ni égale à, ni ancêtre physique** d'une racine de zone, d'un objet protégé ou d'une racine de dépôt principal, tous scopes confondus ; cible pas sous une protection `tree` ;
5. aucun reparse point dans l'arbre à supprimer (parcours borné, sinon refus).

Contrat d'échec :
- `DÉDUIT` (revue) : « échec fermé » vaut pour la phase d'autorisation ; une erreur pendant l'effacement peut laisser un arbre partiel ;
- `SUPPOSÉ` : avant l'opération, D est rouvert par handle et son identité comparée au registre ; la course entre ce contrôle et l'opération est un risque accepté (agent maladroit, pas malveillant) ;
- `MESURÉ` ([`probes.md`](probes.md) § 1) : `std::fs::remove_dir_all` (Rust 1.94) ne traverse ni jonction ni lien symbolique de dossier ; la condition 5 reste une défense en profondeur.

Après une suppression constatée, seuls les objets réellement supprimés sont invalidés. Après `rm D/a`, le droit de D, qui existe toujours, reste intact. Un `mkdir x; moira rm x` dans le même appel est refusé (pas encore de Post), et le message renvoie vers `moira mktemp`.

## 9. Corbeille

- `trash = "none" | "<durée>"` selon l'emplacement. Le dossier est renommé dans `<volume>:\.moira-trash\<id>`, sur le même volume, sans copie des octets. Un processus non élevé peut créer ce dossier et y renommer (`MESURÉ`, [`probes.md`](probes.md) § 2).
- Transaction : intention durable, renommage, finalisation, avec reprise après plantage. Si la corbeille est indisponible (droits sur la racine du volume, fichier ouvert), la suppression est refusée, jamais remplacée par un effacement définitif.
- Une ligne de la corbeille créée par un effacement (`rm` sans corbeille) range l'identité de l'objet lui-même dans la colonne du répertoire de corbeille : c'est ce qui garde protégés un `.moira-del-*` abandonné et ses ancêtres. La corbeille réelle (lot A5) partage cette colonne et doit conserver cette garantie.
- `restore` refuse d'écraser une destination apparue entre-temps et réévalue les protections.
- La purge vérifie l'identité de son propre répertoire, ne suit aucun reparse point, et reste bornée : incrémentale à l'accès, ou `purge` explicite.

## 10. Scripts et Jev

- `moira mktemp` crée un dossier vide de façon exclusive, l'enregistre pour le scope dans le même appel, et n'annonce le succès qu'après un enregistrement valide. Le script fait ensuite `moira rm "$TMP"`.
- Ce helper est optionnel : l'obliger a été rejeté. Le garde de suppression continue de refuser l'écriture d'un `.sh` contenant `rm -rf "$VAR"`, avec un message qui renvoie vers ces deux commandes.
- `shutil.rmtree` dans le garde Python : même redirection vers `moira rm`, en V1.1.
- **Jev** (O12) :
  - `DÉDUIT` de `docs.typesafe.ai/api.md` et `primitives/noul.md` : API distante, facturée au jeton d'entrée, réponse probabiliste, aucune latence publiée ni mode hors ligne ;
  - une probabilité ne prouve aucune autorisation physique ; elle serait injectable par le contenu du script, et l'appel enverrait les scripts à un service externe ;
  - usage envisageable plus tard : un signal qui ne fait qu'ajouter des refus, pour les langages sans garde déterministe, évalué d'abord sur un corpus.

## 11. Lots

0. **Garde de suppression, trou robocopy** (indépendant, fait) : reconnaître `robocopy /MIR`, `/PURGE`, `/MOV`, `/MOVE`.
1. **Sondes avant code** (fait, [`probes.md`](probes.md)) :
   - `remove_dir_all` et les jonctions ;
   - création de `<volume>:\.moira-trash` sans droits d'administrateur ;
   - payloads `PostToolBatch` et `PostToolUseFailure` ;
   - stat d'un chemin `/mnt/c` depuis WSL comparé au chemin Windows.
2. **moira V1**, en tranches : A (résolveur et identité, registre, configuration, `rm`, `mktemp`, `grant`, `ls`, et la corbeille, avancée dans cette tranche par décision de l'opérateur du 2026-11-01), B (observation Write/Edit ; B1, l'infrastructure de `moira hook` sans droit accordé, et B2, l'octroi par création ou modification constatée, sont faites ; B3, le renouvellement des droits couvrants et l'expiration O13, est faite), C (observation Bash/PowerShell ; C1a, les candidats nommés, est faite ; C1b, l'inventaire des zones et des générateurs, reste à faire). Mesures obligatoires : lancement, Pre complet, Post complet et `rm` séparément, selon la taille des candidats, p50/p95, working set, sessions concurrentes.
3. **Adaptation du garde de suppression** : messages de redirection, refus d'appeler `grant`, `forget` ou la configuration depuis un outil, protection de la base et de la configuration.
4. **Lot d'activation** : câblage des hooks, retrait concerté des règles deny, rendre optionnelle la règle `rm-recursive` du plancher du shell d'agent. Le `soft_deny` actuel risque de bloquer aussi `moira rm` : à traiter à ce lot. Retour arrière : restaurer d'abord les règles deny.

## Limites connues

- **Retour à la table par défaut.** Un agent qui écrit sous le même compte peut ramener moira à la table intégrée : il faut supprimer `config.toml` et `state`, puis effacer de la base SQLite la ligne `config_seen` ET la ligne `policy_seen` : tant que l'une de ces deux lignes reste, ou que `config.toml` reste, moira ne retombe pas sur la table intégrée (une `policy_seen` conservée refuse la table intégrée, dont le contenu diffère de celui qui a été accepté ; un `config.toml` conservé sans aucune copie de la ligne est refusé jusqu'à `moira config accept`). Ces quatre gestes sont le seul retour possible : ils laissent moira sans trace d'une configuration acceptée. La protection de la base et de la configuration contre l'écriture par un agent relève du garde de suppression (lot 3), pas de moira.
- **Dossier de configuration supprimé en entier.** Quand la base ne porte aucun marqueur « vu » (aucune configuration n'a jamais été acceptée), supprimer tout le dossier équivaut à un premier démarrage : la table intégrée s'applique de nouveau et une base neuve est créée. Si une configuration avait été acceptée, le marqueur de la base la réclame et le démarrage est refusé (`MOIRA-E-CONFIG`) ; seul l'effacement conjoint de la base ramène au premier démarrage.
- **Détection d'appel d'outil contournable par construction.** moira ne reconnaît l'opérateur que si la chaîne de ses processus parents remonte, sans croiser Claude Code, jusqu'à un hôte de terminal connu. Chaque hôte est reconnu par le chemin complet de son image, à son emplacement d'installation, et la remontée continue au-dessus de lui : Claude Code (`claude.exe`, `node.exe` ou le `CLAUDE_PID`) à n'importe quel niveau de la chaîne lisible vaut appel d'outil. Cette règle ne vaut que tant que la chaîne reste liée : un hôte reconnu rendu orphelin (`cmd /c start "" mintty.exe -e …`) passe pour l'opérateur. Ce n'est pas corrigeable, parce que le lanceur `git-bash.exe` rend aussi mintty orphelin en usage normal. Un agent peut cependant faire lancer `moira grant` par un hôte reconnu qui ne le compte pas parmi ses descendants. Mesuré : `explorer.exe <script.cmd>` et `wt.exe new-tab …` exécutent la commande sous l'Explorateur ou le Windows Terminal de l'opérateur, sans Claude Code dans la chaîne, et un `.bat` ouvert depuis l'Explorateur passe de même. Aucune remontée de processus ne peut isoler un agent qui tourne sous le même compte : la détection est un garde-fou contre l'erreur, pas une frontière de sécurité. La V1 compte aussi sur le refus du texte `moira grant` par le garde du lot 3, et sur la confirmation ci-dessous.
- **Confirmation par code recopié.** Décision de l'opérateur : chaque commande d'opérateur affiche sur la console un code aléatoire et n'agit que si l'opérateur le retape. Le code ne passe jamais par stdout ni stderr. Limites : un appel d'outil de Claude Code dispose d'une console cachée (`MESURÉ`), où le code s'affiche sans que personne le voie, et la commande échoue au bout de 120 s ; un agent qui s'attacherait délibérément à cette console pourrait lire le code et simuler la frappe, ce qui sort du modèle « agent maladroit ». Sous Git Bash (mintty), un programme natif n'a pas de console Windows visible (`DÉDUIT`) : les commandes d'opérateur se lancent depuis Windows Terminal ou par `winpty`.
- **Clone local avec liens physiques.** Un clone local fait avec des liens physiques conserve les dates de création de la source : `moira rm` le refuse (`MOIRA-E-MOVED-IN`). Contournement : `--no-hardlinks`, ou un clone depuis un dépôt distant.
- **Dates de création.** Les refus `MOIRA-E-MOVED-IN` et du dossier `.git` plus ancien que le droit reposent sur des dates de création qu'un agent peut fixer lui-même : ils protègent contre une erreur, pas contre une falsification. Les dépôts enregistrés restent protégés par identité.
- **Identifiant de session forgé ou repris.** `CLAUDE_CODE_SESSION_ID` est posé par l'appelant : un identifiant forgé ou copié donne le scope de cette session. `ls` ne montre l'identifiant complet que pour la session de l'appelant, ce qui réduit la fuite sans la supprimer.
- **Cible de latence de `rm` non établie.** À code de `rm` identique, le p95 de `rm` de 10 fichiers est allé de 20 à 143 ms selon les générations des mesures, contre une cible indicative de 60 ms : l'écart vient de la charge du poste, et le verdict imprimé par une génération ne vaut que pour elle. Chiffres de la dernière génération dans [`measures.md`](measures.md).
- **Payload de hook forgeable.** `echo '{...}' | moira hook PostToolUse` est accepté depuis un appel d'outil. moira ne s'y fie donc jamais : un droit naît d'un changement du disque qu'il a mesuré entre son instantané du Pre et sa mesure du Post. Un agent qui fait lui-même ce changement entre un Pre et un Post forgés (un `mkdir` par Bash, puis un Post) obtient un droit sur ce qu'il a réellement créé ou modifié, ce que la voie normale lui donnerait aussi. Le garde de suppression du lot 3 refusera le texte `moira hook` dans Bash et PowerShell. De même, un dossier créé par un autre processus pendant la fenêtre d'un Write, dans lequel le fichier déclaré apparaît, est attribué à l'agent (pendant du § 6.4 pour Bash).
- **`windows.db` modifiable par un agent.** Le fichier des fenêtres appartient au même compte qu'un agent : un instantané de fenêtre forgé, suivi d'un Post forgé, peut faire passer un dossier existant pour une création mesurée (même classe que le payload forgeable ci-dessus). La protection de `windows.db` relève du garde de suppression (lot 3), comme celle de `moira.db`.
- **Contenu de la configuration verrouillé.** `moira config accept` fixe l'identité des emplacements suivis et le contenu effectif (§ 5.1) : un changement de mode, de `trash`, d'`applies`, de la liste ou de l'ordre des emplacements, de `[default]` ou de `[rights]` est refusé jusqu'à acceptation. Effacer la ligne `policy=` du fichier `state` et la clé `policy_seen` de la base ne ramène pas à un enregistrement silencieux : un `config.toml` sans aucune copie de la ligne est refusé jusqu'à acceptation, y compris après `moira db init`. Le seul retour possible est « Retour à la table par défaut », dont la protection relève du garde de suppression (lot 3). Une valeur non textuelle dans `policy_seen` est refusée comme un texte illisible (`MOIRA-E-CONFIG`) ; seule une acceptation la remplace. Avant le code de confirmation, `moira config accept` affiche les différences de contenu et les emplacements dont l'identité a changé ; si la configuration change entre cet affichage et la saisie du code, l'acceptation est refusée sans rien enregistrer. Un refus de chargement où les deux causes se cumulent les nomme toutes deux. Un fichier `state` écrit par cette version contient une ligne `policy=` que les versions antérieures refusent (ligne illisible) : pas de couche de compatibilité, la base et le fichier se remettent avec la version qui les a écrits.
- **Horloge avancée.** Une horloge réglée en avant rend les entrées de la corbeille échues trop tôt, et une purge les supprime alors ; moira ne peut pas le détecter. Une horloge reculée de plus de 5 minutes est refusée (`MOIRA-E-CLOCK`). Un renouvellement daté par une horloge avancée prolonge un droit jusqu'à `maintenant + durée` de cette horloge ; `moira clock reset` ramène toute échéance au plus à `maintenant + durée`.

## 12. Questions encore ouvertes

1. **Authentification de l'opérateur** pour `grant`, `forget`, la configuration et la base. Un agent tourne sous le même compte Windows ; un refus textuel dans le hook ne prouve pas l'identité. Défaut retenu : refus depuis tout appel d'outil en V1 ; une confirmation par fenêtre Windows sera étudiée en V2.
2. **Scope hors dépôt git** : session seule (défaut retenu), ou binding explicite par fichier.

## 13. Projets examinés

| Projet | Repris | Non applicable |
|---|---|---|
| Koda, `koda-core` 0.3.1 `file_tracker.rs` (`DÉDUIT`, source lue) | une modification ne donne aucun droit ; enregistrement après un outil réussi ; même normalisation à l'écriture et à la lecture | suivi par fichier, outil Write seul, rien pour Bash, macOS et Linux seulement |
| clud, DD-135, #1436, #1461, #1621, #1659, #1666-1668 (`DÉDUIT`, issues lues) | registre par dossier ; identité contre les liens ; refus nommé si le registre est indisponible ; corbeille 72 h ; commande de suppression dédiée et redirection | entrées créées seulement par `safe-mktemp` (aucune observation de Bash) ; Windows refusé faute d'identité ; déplacement non traité |
| Étude préalable d'un plancher de shell d'agent | unité D, observation par inventaire plat et candidats, protocole des fenêtres, concurrence, 24 h, stockage WAL | décision placée dans le shell d'agent (contraire à O6) ; racines limitées à deux dossiers (contraire à O2) |
