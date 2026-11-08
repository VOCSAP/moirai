# Lot 1 : sondes avant code

Mesures du 2026-11-01 sur un poste de développement (Windows 11 Pro 10.0.26300, `rustc 1.94.0`), demandées au § 11 du [plan](plan.md). Le processus de mesure tourne au niveau d'intégrité moyen (`S-1-16-8192`), le groupe `BUILTIN\Administrateurs` y est marqué « utilisé pour les refus uniquement » : aucune élévation.

Le code des sondes est dans [`probes/`](../probes) : `cargo build --release --manifest-path probes/Cargo.toml`.

## 1. `std::fs::remove_dir_all` face aux jonctions et aux liens

`MESURÉ`. Commande : `probes/target/release/junction.exe`. Chaque cas crée, sous une base neuve de `%TEMP%`, un dossier témoin (`canary.txt`, `inner/deep.txt`) et un lien vers lui, puis appelle `remove_dir_all` sur l'arbre D.

```
junction-child: link_resolves=yes remove_dir_all=Ok root_gone=yes witness: canary=yes deep=yes
junction-deep: link_resolves=yes remove_dir_all=Ok root_gone=yes witness: canary=yes deep=yes
junction-root: link_resolves=yes remove_dir_all=Ok root_gone=yes witness: canary=yes deep=yes
symlinkdir-child: link_resolves=yes remove_dir_all=Ok root_gone=yes witness: canary=yes deep=yes
symlinkdir-root: link_resolves=yes remove_dir_all=Ok root_gone=yes witness: canary=yes deep=yes
```

| Cas | Lien | Résultat |
|---|---|---|
| `junction-child` | `D\j` (`mklink /J`) | D supprimé, témoin intact |
| `junction-deep` | `D\sub\sub2\j` | D supprimé, témoin intact |
| `junction-root` | D est lui-même la jonction | lien supprimé, témoin intact |
| `symlinkdir-child` | `D\s` (`symlink_dir`) | D supprimé, témoin intact |
| `symlinkdir-root` | D est lui-même le lien | lien supprimé, témoin intact |

Conséquences :
- avec Rust 1.94, `remove_dir_all` retire le lien sans le traverser, à toute profondeur, y compris quand la cible est le lien lui-même ;
- le § 8.5 du plan (refus si un reparse point est présent dans l'arbre) reste une garde de défense en profondeur ; il ne compense pas un défaut mesuré de `remove_dir_all`. À revérifier à chaque montée de version de Rust, par un test ;
- `symlink_dir` a réussi sans élévation : le mode développeur est actif sur ce poste (`HKLM\...\AppModelUnlock\AllowDevelopmentWithoutDevLicense = 1`). Un agent peut donc y créer des liens symboliques de dossier, pas seulement des jonctions ;
- piège de la sonde : `mklink` lit un `/` dans un chemin comme une option (`Option non valide - "sub2"`). Tout appel à `mklink` doit recevoir des chemins à `\`.

## 2. Corbeille à la racine du volume

`MESURÉ`. Commande : `probes/target/release/trash_root.exe C D E F G`. Pour chaque volume : `create_dir` de `<volume>:\.moira-trash`, renommage d'un dossier neuf de la racine vers la corbeille, et pour C: renommage d'un dossier neuf de `%TEMP%` vers la corbeille. La sonde retire ensuite ses dossiers vides avec `remove_dir` (non récursif).

```
C: create_dir Ok; rename root->trash Ok (cleanup Ok); rename %TEMP%->trash Ok (cleanup Ok); cleanup trash Ok
D: create_dir Ok; rename root->trash Ok (cleanup Ok); cleanup trash Ok
E: create_dir Ok; rename root->trash Ok (cleanup Ok); cleanup trash Ok
F: create_dir Ok; rename root->trash Ok (cleanup Ok); cleanup trash Ok
G: create_dir Ok; rename root->trash Ok (cleanup Ok); cleanup trash Ok
```

Conséquences :
- sur les cinq volumes NTFS fixes, un processus non élevé crée la corbeille à la racine et y renomme un dossier ;
- le cas réel, `%TEMP%` vers `C:\.moira-trash`, passe ;
- non mesuré : un volume amovible, un volume réseau, un dossier contenant un fichier ouvert. Le plan prévoit déjà un refus si la corbeille est indisponible (§ 9) ;
- les ACL d'un dossier renommé restent celles d'origine sur NTFS (`DÉDUIT`, non mesuré ici) : la corbeille n'ajoute aucune protection d'accès au contenu.

## 3. Chemins `/mnt/c` depuis WSL

`MESURÉ`. Une distribution WSL 2 installée sur le poste. Identité Windows lue par `os.stat().st_ino` (Python 3.10.11, recoupée par `fsutil file queryFileID`), identité WSL par `stat -c %i`.

Montage :

```
C:\134 /mnt/c 9p rw,noatime,aname=drvfs;path=C:\;uid=1001;gid=1002;symlinkroot=/mnt/,cache=5,access=client,msize=65536,trans=fd,rfd=6,wfd=6 0 0
```

| Chemin | Identité Windows (FileId) | Inode WSL |
|---|---|---|
| `moirai\README.md` | `0x5b000000025bb4` | `0x5b000000025bb6` |
| `moirai\docs` | `0x8c000000096ad5` | `0x8c000000096ad7` |
| `moirai\.gitignore` | `0x14c0000000dcd5e` | `0x14c0000000dcd60` |
| `moirai\probes\Cargo.toml` | `0x28c000000098c10` | `0x28c000000098c12` |
| `C:\Windows\System32\notepad.exe` | `0x1000000379965` | `0x1000000379967` |
| `%USERPROFILE%` | `0x4000000000373` | `0x4000000000375` |

Le même `README.md` atteint par un chemin `/mnt/c/...` dont la casse est modifiée sur trois composants (dont `MOIRAI` et `readme.md`) rend le même inode que par le chemin exact.

Conséquences :
- l'inode WSL n'est **pas** l'identité Windows : il vaut FileId + 2 sur les 7 échantillons. Aucune documentation de ce décalage n'a été cherchée ; on ne s'y fie pas. Conforme au § 5.5 : depuis WSL, on traduit le chemin, puis on résout l'identité côté Windows via `moira.exe` ;
- le montage par défaut est un 9p `aname=drvfs;path=C:\` sans option `case=` : la recherche y est insensible à la casse. Un chemin dont la casse diffère désigne le même objet, d'où l'obligation de comparer des identités, jamais des chaînes ;
- `/proc/mounts` permet de reconnaître le montage par défaut (`aname=drvfs;path=<lettre>:\`, point de montage `/mnt/<lettre>`). Tout autre montage reste refusé en V1.

## 4. Payloads `PostToolUseFailure` et `PostToolBatch`

`MESURÉ` le 2026-10-23 par une sonde antérieure : des hooks d'enregistrement branchés sur `PreToolUse`, `PostToolUse`, `PostToolUseFailure` et `PostToolBatch` ont consigné le JSON brut reçu sur stdin, pour une session principale puis pour un sous-agent. Les artefacts restent hors dépôt. La version de Claude Code de ce jour n'a pas été consignée ; celle du 2026-11-01 est 2.1.314.

Champs communs à tous les événements : `session_id`, `transcript_path`, `cwd`, `prompt_id`, `permission_mode`, `effort`, `hook_event_name`. Dans un sous-agent, en plus : `agent_id`, `agent_type`, et le **même** `session_id` que la session parente.

| Situation | Événements reçus | Contenu utile |
|---|---|---|
| Succès (`ls`) | Pre, PostToolUse, PostToolBatch | Post : `tool_use_id`, `tool_input`, `tool_response`, `duration_ms` |
| Échec (`false`) | Pre, PostToolUseFailure, PostToolBatch | `error: "Exit code 1"`, `is_interrupt: false`, `duration_ms` ; pas de `tool_response` |
| Timeout (`sleep 15`, `timeout: 2000`) | Pre, PostToolUseFailure, PostToolBatch | `error: "Exit code 143\nCommand timed out after 2s"`, `is_interrupt: false` |
| Refus par un hook Pre | Pre, PostToolBatch | **ni PostToolUse ni PostToolUseFailure** ; dans le batch, `tool_response: "PreToolUse:Bash hook error: probe deny hook"` |
| Arrière-plan (`run_in_background: true`) | Pre, PostToolUse (~100 ms), PostToolBatch | Post immédiat, `tool_response` « Command running in background with ID: … » ; `tool_input.run_in_background: true` |

`PostToolBatch` porte `tool_calls`, une liste de `{tool_name, tool_input, tool_use_id, tool_response}` dans l'ordre des appels, sans `tool_use_id` ni `tool_input` au niveau racine. Dans un lot de deux appels parallèles, le `PostToolUseFailure` du second est arrivé avant le `PostToolUse` du premier ; le batch arrive après les deux.

Conséquences pour le protocole des fenêtres (§ 6.3 du plan) :
- une fenêtre refusée au Pre n'a jamais de Post : seul `PostToolBatch` la ferme. Elle n'accorde rien, ce qui est le comportement voulu ;
- l'arrière-plan se reconnaît à `tool_input.run_in_background` au Pre comme au Post : la règle « aucun droit en arrière-plan » se décide sans lire le texte de la réponse ;
- un timeout arrive en `PostToolUseFailure` : il ferme la fenêtre sans droit ;
- l'ordre des Post n'est pas celui des Pre : les fenêtres se ferment par `(session_id, tool_use_id)`, jamais par ordre d'arrivée ;
- un sous-agent partage le `session_id` de sa session parente : la clé de fenêtre `(session_id, tool_use_id)` reste unique, mais un droit « de session » hors dépôt git (défaut du § 12.2) couvre aussi les sous-agents.

## 5. Payloads des outils d'écriture et de PowerShell

`MESURÉ` le 2026-11-01, Claude Code 2.1.314, même méthode que le § 4. La session sondée a été lancée par `claude -p` dans un dossier jetable, avec `--setting-sources project` (seuls les hooks de la sonde tournent), `--permission-mode acceptEdits`, et `CLAUDE_CODE_USE_POWERSHELL_TOOL=1`. Cette variable documentée active l'outil `PowerShell`.

Champ qui porte le chemin, en `PreToolUse` et en `PostToolUse` :

| Outil | Champ | Forme |
|---|---|---|
| `Write`, `Edit` | `tool_input.file_path` | absolu, séparateurs `\`, `..` résolu, `/` converti ; casse inchangée |
| `NotebookEdit` | `tool_input.notebook_path` | idem |
| `PowerShell` | aucun : `tool_input.command` (texte) | sans objet |

Le modèle a envoyé `sub/new/b.txt`, `./sub/../d.txt` et `a.txt`. Le `Pre` a reçu le chemin absolu normalisé. En revanche, `tool_response.filePath` (`Write`, `Edit`) et `PostToolBatch.tool_calls[].tool_input` gardent la **valeur brute du modèle**. Seul `tool_input` en `Pre`/`Post` fait foi.

Réponses en `PostToolUse` :
- `Write` : `tool_response.type` vaut `"create"` ou `"update"`, avec `structuredPatch` (`[]` à la création) et `originalFile` (`null` à la création). Une écriture dans `sub/new/b.txt` dont les dossiers n'existaient pas réussit en `create` ; rien n'y signale les dossiers créés ;
- `Edit` : `structuredPatch` et `originalFile`, sans `type` ;
- `NotebookEdit` : `original_file` et `updated_file` (le notebook complet), un champ `error` qui vaut `""` en cas de succès, pas de patch. L'outil est différé (`ToolSearch`) et exige un `Read` préalable ;
- `PowerShell` : `{stdout, stderr, interrupted, isImage}`, sans code de sortie.

Succès et échecs :

| Cas | Pre | PostToolUse | PostToolUseFailure | PostToolBatch |
|---|---|---|---|---|
| Succès | oui | oui (objet) | non | oui (chaîne) |
| Échec à l'exécution (`Write` sur `a.txt/x.txt`, `PowerShell` `exit 3`) | oui | non | oui : `error`, `is_interrupt: false` | oui (chaîne = `error`) |
| Échec de validation (`Edit` sans correspondance ou sur fichier absent, `Write` sur un dossier, `NotebookEdit` sans `Read`) | **non** | non | non | oui, préfixe `<tool_use_error>` |
| Permission refusée | oui | non | non | oui (« haven't granted it yet ») |

Pour `PowerShell`, le code de sortie n'apparaît que dans `error` (`"Exit code 3"`, `"Exit code 1\nException: boom"`).

Conséquences pour la tranche B :
- un échec de validation n'ouvre aucune fenêtre (pas de `Pre`), donc il n'y a rien à fermer ;
- une permission refusée ouvre une fenêtre que seul `PostToolBatch` ferme, sans droit, comme le refus par un hook (§ 4) ;
- la création d'un dossier parent par `Write` n'est visible que par comparaison avec l'état noté au `Pre` (premier ancêtre absent), comme le prévoit le § 6.1 du plan ;
- `MultiEdit` n'existe pas dans Claude Code 2.1.314 : aucun payload n'a pu être mesuré. Le matcher peut le garder sans effet.

Reste à mesurer : `PowerShell` en arrière-plan ou en timeout, et le comportement sans `CLAUDE_CODE_USE_POWERSHELL_TOOL`. L'échec à l'exécution d'`Edit` et de `NotebookEdit` et les lots d'appels parallèles d'écriture sont mesurés au § 7 ; `is_interrupt: true` y est consigné comme non obtenu.

## 6. Un serveur détaché survit à l'appel d'outil Bash qui l'a lancé

`MESURÉ` le 2026-11-02, depuis un vrai appel d'outil Bash de Claude Code (Git Bash sous Windows 11). Question : le serveur de `moira config ui`, lancé avec `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`, stdin, stdout et stderr à `NUL`, et les poignées standard du lanceur rendues non héritables, survit-il à la fin de l'appel, et l'appel rend-il la main ?

Sonde jetable (hors dépôt) : `launch` met `HANDLE_FLAG_INHERIT` à 0 sur les trois poignées standard, relance son propre exécutable en `serve` avec ces drapeaux de création, affiche le pid et sort ; `serve` écoute sur `127.0.0.1:0`, écrit son port dans un fichier et répond `ok` à toute requête pendant 10 minutes.

| Observation | Résultat |
|---|---|
| Appel 1 : `out=$("$P" launch <fichier>)` | rend la main en 79 ms avec `pid=17396` : la capture de stdout atteint la fin de flux |
| Appel 1, une seconde plus tard : `curl http://127.0.0.1:<port>/` | `ok` |
| Appel 2 (appel d'outil suivant) : `tasklist /FI "PID eq 17396"` | le processus `probe_a6.exe` existe |
| Appel 2 : `curl http://127.0.0.1:<port>/` | `ok`, code de sortie 0 |
| Seconde exécution de la sonde, appel 1 : lancement, puis `curl` | `pid=41052`, `ok` |
| Seconde exécution, appel 2 : `tasklist` puis `curl` | le processus existe, `ok` |
| Seconde exécution, appel 3 (lancé après la fin de l'appel 2) : `tasklist` puis `curl` | le processus existe, `ok`, code de sortie 0 ; la sonde est ensuite arrêtée par son pid |

Conséquence : le lanceur peut rendre la main aussitôt et le serveur reste joignable après l'appel. Le test de bout en bout du lot (`binary::the_launcher_starts_one_detached_server_and_stop_ends_it`) vérifie la fin de flux sur de vrais tubes ; sans la mise en non-héritage des poignées standard il dépasse son délai (mesuré : `the command and its pipes ended: Timeout`).

## 7. Environnement et cwd du processus hook, payloads de session, restes du § 5

`MESURÉ` le 2026-11-02, Claude Code 2.1.314, même méthode que le § 5 : hooks d'enregistrement sur `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PostToolBatch`, `Stop`, `SessionEnd`, `UserPromptSubmit` et `SessionStart`, dans un dossier jetable neuf avec ses propres réglages de projet, session lancée par `claude -p --setting-sources project --permission-mode acceptEdits`. Chaque appel de hook a écrit un fichier : payload stdin brut, cwd du processus, noms des variables `CLAUDE*`, valeur de `CLAUDE_CODE_SESSION_ID`, `CLAUDECODE` et `CLAUDE_CODE_ENTRYPOINT`. Le lanceur a retiré de l'environnement de la session sondée toutes les variables `CLAUDE*` héritées (sinon on mesure la valeur du lanceur) ; l'identifiant relevé dans les hooks différait de celui du lanceur. 77 fichiers sur 6 sessions retenues, toutes en `-p` : l'entrée est `sdk-cli`, une session interactive n'a pas été mesurée.

### Identifiant de session et cwd

| Mesure | Résultat |
|---|---|
| `CLAUDE_CODE_SESSION_ID`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT` dans l'environnement du hook | présentes aux 8 événements, y compris `SessionEnd` ; `CLAUDECODE=1`, `CLAUDE_CODE_ENTRYPOINT=sdk-cli` |
| `CLAUDE_CODE_SESSION_ID` contre `session_id` du payload | égaux dans les 77 enregistrements |
| cwd du processus hook contre `cwd` du payload | égaux dans les 77 enregistrements (le dossier du projet) |
| Noms `CLAUDE*` de l'environnement d'un hook | `CLAUDECODE`, `CLAUDE_CODE_CHILD_SESSION`, `CLAUDE_CODE_ENTRYPOINT`, `CLAUDE_CODE_MESSAGING_SOCKET`, `CLAUDE_CODE_MESSAGING_TOKEN`, `CLAUDE_CODE_SESSION_ATTENDED`, `CLAUDE_CODE_SESSION_ID`, `CLAUDE_EFFORT`, `CLAUDE_ENV_FILE`, `CLAUDE_PID`, `CLAUDE_PROJECT_DIR` |

Le jeu de noms varie selon l'événement : `CLAUDE_ENV_FILE` n'existe qu'à `SessionStart`, `CLAUDE_EFFORT` manque à `SessionStart`, à `UserPromptSubmit` et à `SessionEnd`, `CLAUDE_CODE_MESSAGING_SOCKET` et `CLAUDE_CODE_MESSAGING_TOKEN` manquent à `SessionEnd`. Les trois variables de la question (`CLAUDE_CODE_SESSION_ID`, `CLAUDECODE`, `CLAUDE_CODE_ENTRYPOINT`) sont présentes partout.

Le cwd de Bash n'a pas pu être déplacé. Dans trois sessions, un `cd sub` (seul, ou suivi de `pwd` dans le même appel) a bien changé le dossier pendant l'appel, puis chaque appel a rendu `Shell cwd was reset to <dossier du projet>` dans `tool_response.stderr`, y compris avec `--add-dir` sur `sub`. Le `pwd` suivant, un `Write` de chemin relatif et les hooks ont tous vu le dossier du projet : payload `cwd` et cwd du processus hook n'ont jamais quitté la racine. La cause de la remise à zéro n'a pas été cherchée ; le cas « le cwd Bash persiste et le hook le suit » n'a donc **pas été mesuré**.

### Payloads de session

Champs communs (en plus de ceux du § 4) : `session_id`, `transcript_path`, `cwd`, `hook_event_name`. Les événements de session ne portent ni `tool_use_id` ni `tool_name`.

| Événement | Champs propres | Valeurs vues |
|---|---|---|
| `SessionStart` | `source` | `"startup"` ; ni `prompt_id` ni `permission_mode` |
| `UserPromptSubmit` | `prompt_id`, `permission_mode`, `prompt` | `prompt` en clair |
| `Stop` | `prompt_id`, `permission_mode`, `effort` (`{level}`), `stop_hook_active`, `last_assistant_message`, `background_tasks` (`[]`), `session_crons` (`[]`) | `stop_hook_active: false` ; `true` à la relance forcée par un hook `Stop` qui a répondu `{"decision":"block"}` |
| `SessionEnd` | `prompt_id`, `reason` | `"other"` dans tous les cas obtenus (fin normale, arrêt par Ctrl-Break) ; les autres valeurs n'ont pas été provoquées |

`Stop` n'est pas émis quand un hook `PreToolUse` répond `{"continue": false}` (voir plus bas), alors que `SessionEnd` l'est.

### Restes du § 5

| Cas | Pre | PostToolUse | PostToolUseFailure | PostToolBatch |
|---|---|---|---|---|
| `Edit` sur un fichier en lecture seule (passe la validation après `Read`) | oui | non | oui : `error: "EPERM: operation not permitted, rename '<fichier>.tmp.<pid>.<hex>' -> '<fichier>'"`, `is_interrupt: false`, `duration_ms` | oui (chaîne = `error`) |
| `Write` sur un fichier en lecture seule | oui | non | oui, même `error` | oui (chaîne = `error`) |
| `NotebookEdit` sur un notebook en lecture seule (passe la validation après `Read`) | oui | **oui** : `tool_response.error` vaut le même `EPERM`, `original_file` et `updated_file` valent `""` | non | oui (chaîne = `error`) |

`Edit`, `Write` et `NotebookEdit` écrivent un fichier temporaire voisin puis le renomment sur l'original ; c'est ce renommage qui échoue sur un fichier en lecture seule, et aucun fichier `.tmp` n'est resté dans le dossier. Pour `NotebookEdit`, l'échec d'exécution n'arrive **pas** en `PostToolUseFailure` : seul `tool_response.error` non vide le distingue d'un succès (§ 5 : `""` en cas de succès).

Lot de quatre `Write` demandés dans un seul message (`p1`, `p2`, un fichier en lecture seule, `p3`) : le modèle a bien émis un lot unique, `PostToolBatch.tool_calls` en compte quatre dans l'ordre demandé, mais l'exécution est **sérialisée**. Ordre d'arrivée mesuré : Pre1, Post1, Pre2, Post2, Pre3, PostToolUseFailure3, Pre4, Post4, puis un seul `PostToolBatch` (entre 0,4 et 0,8 s d'un `Pre` au suivant). Une fenêtre se ferme donc avant que la suivante s'ouvre pour les écritures ; § 4 a vu l'inverse sur deux `Bash` parallèles, d'où l'obligation de rester sur la clé `(session_id, tool_use_id)`.

`is_interrupt: true` : **non mesuré**. Aucune des voies essayées ne l'a produit :
- un Ctrl-Break envoyé au processus pendant un appel `Bash` de 45 s : le processus s'arrête en environ 2 s, `SessionEnd` (`reason: "other"`) est émis, mais ni `PostToolUseFailure` ni `PostToolBatch` ni `Stop` ;
- un hook `PreToolUse` qui répond `{"continue": false}` : l'appel `Bash` a quand même été exécuté (`PostToolUse` reçu, `interrupted: false`), la session s'est arrêtée ensuite, sans `PostToolBatch` ni `Stop`.

Une interruption par l'utilisateur dans une session interactive n'est pas atteignable en `-p`. Un arrêt du processus pendant un appel laisse une fenêtre ouverte sans Post ni Batch. Ces essais d'interruption viennent de sessions distinctes des 6 sessions comptées plus haut.

Conséquences pour la tranche B :
- **`moira hook` doit prendre `session_id` et `cwd` dans le payload stdin**, pas dans l'environnement ni dans le cwd du processus. Dans les 77 enregistrements les deux sources sont égales, donc la mesure ne montre aucune divergence aujourd'hui ; le payload est néanmoins présent à tous les événements, alors que le jeu de variables d'environnement varie d'un événement à l'autre et que le cwd du processus hook n'a été observé qu'à la racine du projet. `moira rm` lit l'environnement et son propre cwd (`resolve_with`) : si le cwd d'un appel Bash pouvait différer de celui du projet, le hook et `rm` verraient deux portées. Ce cas n'a pas pu être produit (cwd Bash remis à zéro à chaque appel) : il reste ouvert, et la parade est de fermer sur toute divergence mesurable plutôt que de supposer l'égalité ;
- les trois variables `CLAUDE_CODE_SESSION_ID`, `CLAUDECODE` et `CLAUDE_CODE_ENTRYPOINT` sont présentes dans l'environnement d'un hook sous `-p`. L'environnement d'un processus lancé par l'outil `Bash`, celui de `moira rm`, n'a **pas** été relevé par cette sonde : que `rm` y lise le même `CLAUDE_CODE_SESSION_ID` que le `session_id` du payload est une déduction, à mesurer avant l'activation des hooks ;
- l'échec d'exécution de `Edit` et `Write` arrive en `PostToolUseFailure` et ferme la fenêtre sans droit ; celui de `NotebookEdit` arrive en `PostToolUse` avec `tool_response.error` non vide : le hook doit tester ce champ avant d'accorder un droit, sinon un échec serait pris pour un succès ;
- les écritures d'un lot sont sérialisées avec leurs Pre et Post entrelacés, mais le `PostToolBatch` unique n'arrive qu'après le dernier : on ne s'en sert que comme filet pour les fenêtres sans Post (refus, permission) ;
- une session arrêtée pendant un appel (Ctrl-Break) ne produit ni Post ni Batch : une fenêtre peut rester ouverte. Avec `continue: false`, le Post arrive mais pas le Batch. La fermeture des fenêtres orphelines (§ 6.3 du plan) doit s'appuyer sur `SessionEnd` ou sur l'expiration, jamais sur l'espoir d'un Post.

## 8. Identifiant de session à la reprise (`--resume`, `--continue`, `--fork-session`)

`MESURÉ` le 2026-11-02, Claude Code 2.1.314, même méthode que les § 5 et § 7 : dossier jetable neuf avec ses propres réglages de projet, hooks d'enregistrement sur `SessionStart`, `UserPromptSubmit`, `Stop` et `SessionEnd`, sessions lancées par `claude -p --setting-sources project --permission-mode acceptEdits` après retrait de toutes les variables `CLAUDE*` héritées (aucune ne restait). Chaque appel de hook a enregistré le payload stdin brut et la valeur de `CLAUDE_CODE_SESSION_ID` ; le dossier de travail était le dossier jetable à chaque lancement. Cinq sessions `-p` successives dans le même dossier, 20 enregistrements. `claude --help` propose `--fork-session` (créer un nouvel identifiant à la reprise, avec `--resume` ou `--continue`).

| Cas | Commande | `session_id` (payload) | `CLAUDE_CODE_SESSION_ID` | `source` de `SessionStart` | `transcript_path` |
|---|---|---|---|---|---|
| (a) | `claude -p "<prompt>"` | S1 | S1 | `"startup"` | T1, fichier `<S1>.jsonl` |
| (b) | `claude -p --resume S1 "<prompt>"` | S1, **identique** | S1 | `"resume"` | T1, **identique** |
| (c) | `claude -p --continue "<prompt>"` | S1, **identique** | S1 | `"resume"` | T1, **identique** |
| (d1) | `claude -p --resume S1 --fork-session "<prompt>"` | S2, **nouveau** | S2 | `"fork"` | T2, **nouveau** (`<S2>.jsonl`) |
| (d2) | `claude -p --continue --fork-session "<prompt>"` | S3, **nouveau** | S3 | `"fork"` | T3, **nouveau** (`<S3>.jsonl`) |

Dans les 20 enregistrements, `session_id` du payload et `CLAUDE_CODE_SESSION_ID` sont égaux, aux quatre événements, y compris `SessionEnd`. Dans chaque session, `session_id` et `transcript_path` sont les mêmes aux quatre événements. Le payload de `SessionStart` ne porte aucun champ d'identifiant parent : après un `fork`, rien dans le payload ne relie S2 à S1.

Précisions :
- le cas (c) a repris S1 parce que S1 était alors la session la plus récente du dossier ; (d2) a été lancé après (d1) et a dupliqué la session la plus récente, c'est-à-dire S2 et non S1 (le transcript de S3 contient le prompt de (d1)) ;
- une reprise ajoute au transcript existant : après les cinq lancements, le dossier des transcripts contient trois fichiers, un par identifiant distinct ;
- `source` ne prend que trois valeurs ici (`startup`, `resume`, `fork`) ; d'autres valeurs éventuelles n'ont pas été provoquées.

Non mesuré :
- le mode interactif (`claude --resume` sans `-p`, ou `/resume` dans une session ouverte) : il n'est pas atteignable en `-p`. Rien n'autorise à conclure qu'il se comporte comme (b) ; la mesure se fait dans une session interactive ;
- la reprise par nom de session (`-n`), `--from-pr`, `--session-id` imposé, et la reprise depuis un autre dossier que celui d'origine ;
- la reprise après `/clear` ou après une compaction.

Conséquences pour la tranche B :
- un droit hors dépôt git, lié à la session (défaut du § 12.2 du plan), **survit à `--resume` et à `--continue` en `-p`** : l'identifiant ne change pas, donc la clé du droit reste valable tant que le droit n'est pas expiré ;
- il **ne survit pas à `--fork-session`** : la session dupliquée porte un identifiant neuf, sans lien lisible avec l'ancien dans le payload. Un droit de session accordé avant le fork ne couvre pas la session forkée : c'est un refus fermé, pas une extension de droit ;
- pour les reprises interactives la question reste ouverte (non mesurée) : supposer qu'elles gardent l'identifiant serait une déduction, pas une mesure.

## 9. Inventaire plat des zones (tranche C)

Le § 6.2 du plan demande, au Pre comme au Post de chaque appel Bash ou PowerShell, l'inventaire plat des enfants directs de chaque zone. Cette sonde mesure ce que cet inventaire coûte, pour fixer en C1 la méthode, les plafonds et le stockage. Code : [`probes/src/bin/inventory.rs`](../probes/src/bin/inventory.rs).

`MESURÉ` le 2026-11-03, même poste que le début du document (Windows 11 Pro 10.0.26300, `rustc 1.94.0`), binaire `--release`, deux exécutions complètes l'une après l'autre sans autre charge lancée en parallèle. Commande : `probes/target/release/inventory.exe "%TEMP%" "%USERPROFILE%"` (20 exécutions par mesure, option `--runs N`). Les deux dossiers donnés en argument sont décrits par rôle : `%TEMP%` (28 181 entrées, dossier vivant, 28 179 à 28 181 selon l'exécution) et la racine du profil utilisateur (111 entrées). Les tableaux donnent « exécution 1 / exécution 2 ». Une énumération non chronométrée précède chaque série : les mesures sont à cache chaud, pas à froid.

Méthodes comparées, chacune rendant par enfant nom, identité, attributs et date de création :
- **A0** : `std::fs::read_dir`, attributs et date de création pris dans l'entrée de répertoire (aucun appel de plus). Aucune identité : plancher de coût, pas une méthode utilisable ;
- **A** : A0 plus, par enfant, `CreateFileW` (`FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`, accès 0) et `GetFileInformationByHandle` pour l'identité ;
- **B** : une poignée sur le dossier, `GetFileInformationByHandleEx` avec `FileIdExtdDirectoryInfo` en boucle, tampon de 64 Kio (« B 64K ») ou de 1 Mio (« B 1M »). L'identité est le `FileId` de 128 bits.

Dossiers synthétiques : sous un dossier neuf de `%TEMP%` propre à la sonde, 1 000, 10 000 et 100 000 fichiers vides (dont 20 noms non ASCII et 5 noms de 200 caractères par ensemble) et 1 000 sous-dossiers vides. Le nettoyage retire ce seul arbre, enfant par enfant (`remove_file`, `remove_dir`, jamais récursif, jamais à travers un reparse point), et la sonde sort en code 1 en affichant les restes s'il en reste. Les deux exécutions ont rendu le code 0 et aucun dossier `moira-inventory-*` ne restait dans `%TEMP%` (`MESURÉ` : `ls "$TEMP" | grep -c moira-inventory` donne `0`).

### Énumération (ms ; p50 / p95 / max)

| Dossier | Entrées | A0 `read_dir` | A `read_dir` + ouverture | B 64K | B 1M |
|---|---|---|---|---|---|
| profil, racine | 111 | 0,07 / 0,07 / 0,10 ; 0,07 / 0,09 / 0,10 | 1,81 / 2,95 / 2,95 ; 2,62 / 3,42 / 3,76 | 0,06 / 0,09 / 0,10 ; 0,09 / 0,13 / 0,16 | 0,06 / 0,07 / 0,09 ; 0,10 / 0,12 / 0,17 |
| `%TEMP%` | 28 181 | 14,35 / 17,77 / 17,86 ; 14,47 / 15,53 / 19,50 | 958 / 1 155 / 1 303 ; 955 / 1 006 / 1 024 | 11,76 / 13,04 / 13,67 ; 11,92 / 14,34 / 14,98 | 11,95 / 12,37 / 12,65 ; 12,53 / 17,16 / 17,52 |
| synthétique | 1 000 fichiers | 0,49 / 0,62 / 0,67 ; 0,59 / 0,67 / 0,72 | 17,25 / 20,44 / 34,15 ; 17,02 / 21,99 / 30,64 | 0,25 / 0,29 / 0,30 ; 0,24 / 0,33 / 0,36 | 0,24 / 0,27 / 0,33 ; 0,25 / 0,32 / 0,37 |
| synthétique | 10 000 fichiers | 4,75 / 15,11 / 22,16 ; 3,79 / 3,98 / 4,00 | 208,7 / 240,9 / 447,8 ; 190,1 / 225,2 / 328,3 | 2,60 / 3,44 / 3,49 ; 2,51 / 2,89 / 2,92 | 3,62 / 3,75 / 3,78 ; 2,59 / 2,69 / 2,72 |
| synthétique | 100 000 fichiers | 38,46 / 45,32 / 47,12 ; 35,87 / 44,78 / 44,96 | 3 660 / 4 245 / 4 282 ; 3 488 / 3 629 / 4 252 | 29,25 / 35,40 / 79,96 ; 24,28 / 34,68 / 34,89 | 25,49 / 28,22 / 29,72 ; 24,90 / 34,48 / 34,67 |
| synthétique | 1 000 sous-dossiers | 0,37 / 0,42 / 0,44 ; 0,32 / 0,41 / 0,48 | 22,98 / 51,27 / 56,91 ; 21,01 / 24,42 / 30,04 | 0,19 / 0,23 / 0,28 ; 0,18 / 0,25 / 0,30 | 0,20 / 0,26 / 0,27 ; 0,22 / 0,30 / 0,31 |

Coût par entrée au p50 (exécution 2) : A0 de 0,32 à 0,61 µs, **A de 17 à 35 µs**, B de 0,18 à 0,90 µs (0,25 µs sur 100 000 fichiers ; les valeurs hautes sont celles de la racine du profil, 111 entrées, où le coût fixe de l'ouverture domine).

Contrôle de concordance : sur les cinq dossiers synthétiques et la racine du profil, A et B rendent les mêmes noms avec la même identité, les mêmes attributs et la même date de création (`MESURÉ`, `field_mismatch=0`, aucun nom présent d'un côté seulement). Sur `%TEMP%`, mêmes noms des deux côtés, un seul champ différent, au moment où A a signalé une erreur d'ouverture sur un enfant (`errs=1` dans les deux exécutions) : A y rend l'identité 0 là où B rend le `FileId` (`DÉDUIT` : l'erreur et l'écart sont uniques et coïncident ; le code d'erreur n'est pas relevé).

### Stockage et différence (SQLite `journal_mode=WAL`, `synchronous=OFF`)

L'inventaire est celui du dossier synthétique de 10 000 ou de 100 000 fichiers, énuméré par B. Les temps d'écriture et de lecture incluent l'ouverture de la base et les deux `PRAGMA`, puisqu'un processus `moira hook` repart de zéro à chaque événement. Deux dispositions : `rows` (une ligne par entrée : identité en BLOB de 16 octets, nom, attributs, date de création, sans index) et `blob` (une ligne par inventaire : suite binaire compacte de `FileId` 16 o + attributs 4 o + création 8 o + longueur du nom 2 o + nom UTF-8). Taille en Kio : à l'écriture, base plus WAL avant fermeture ; à la lecture, base seule après fermeture du dernier écrivain (le WAL est alors vidé). La différence compare l'inventaire à lui-même augmenté de 1 % d'entrées ajoutées, par table de hachage sur l'identité (elle a retrouvé 100 puis 1 000 ajouts, aucun retrait, aucune modification). Valeurs « exécution 1 / exécution 2 ».

| Entrées | Disposition | Opération | p50 (ms) | p95 (ms) | Taille (Kio) |
|---|---|---|---|---|---|
| 10 000 | rows | écriture | 6,21 / 7,42 | 7,62 / 8,14 | 478 |
| 10 000 | rows | lecture | 2,88 / 3,07 | 3,59 / 3,81 | 464 |
| 10 000 | blob | écriture | 3,97 / 4,52 | 5,10 / 4,98 | 430 |
| 10 000 | blob | lecture | 1,18 / 1,49 | 1,66 / 1,88 | 412 |
| 10 000 | hachage | différence | 0,32 / 0,43 | 0,41 / 0,50 | |
| 100 000 | rows | écriture | 44,28 / 46,07 | 60,28 / 54,04 | 9 347 |
| 100 000 | rows | lecture | 20,16 / 17,38 | 25,92 / 19,09 | 4 656 |
| 100 000 | blob | écriture | 18,38 / 18,88 | 20,63 / 23,83 | 8 075 |
| 100 000 | blob | lecture | 6,06 / 6,34 | 7,27 / 16,38 | 4 020 |
| 100 000 | hachage | différence | 8,41 / 6,70 | 9,02 / 11,83 | |

### Conséquences pour C1

- **Méthode : B.** À 100 000 entrées, A coûte de 3,5 à 3,7 s (p50) contre 25 ms pour B, soit un facteur d'environ 140 ; sur `%TEMP%`, A coûte 0,96 s par énumération, soit deux secondes par appel Bash avec le Pre et le Post, contre 12 ms. A0, seul comparable à B en coût (1,2 à 1,5 fois), ne donne pas l'identité : il ne sert à rien pour l'inventaire. L'identité de B est le `FileId` de 128 bits, qui concorde avec celui de A sur ce volume NTFS ;
- **Tampon : 64 Kio suffit.** Les p50 de B 64K et B 1M sont indiscernables à chaque taille (dans le bruit entre les deux exécutions). La boucle s'arrête sur `ERROR_NO_MORE_FILES` ;
- **Linéarité.** B coûte environ 0,25 µs par entrée de 1 000 à 100 000 entrées (`MESURÉ`), le temps d'énumération est donc borné par un plafond d'entrées (`DÉDUIT`). Une erreur d'énumération sur un dossier (accès refusé, volume sans `FileIdExtdDirectoryInfo`) doit rendre la zone incertaine, jamais un inventaire partiel présenté comme complet ;
- **Plafonds proposés (`DÉDUIT` de la linéarité, valeurs à confirmer par l'opérateur car le budget de latence n'est pas mesuré ici).** 100 000 entrées par zone (25 ms d'énumération) et 200 000 entrées par appel, zones cumulées (50 ms). Au-delà, la boucle s'arrête au plafond (le coût reste borné) et la zone passe à l'état incertain, pour ne jamais accorder de droit sur la foi d'un inventaire tronqué. Le plus gros dossier réel relevé, `%TEMP%`, a 28 181 entrées, soit environ le quart du plafond par zone ;
- **Stockage : une ligne par inventaire et par zone (disposition `blob`)**, dans `windows.db` à côté de la fenêtre qu'il accompagne : le Pre écrit, le Post lit puis supprime. À 100 000 entrées, `blob` écrit 2,4 fois plus vite (18,4 contre 44,3 ms, p50 de l'exécution 1), lit 3,3 fois plus vite (6,1 contre 20,2 ms) et pèse 14 % de moins une fois le WAL vidé (4 020 contre 4 656 Kio) que `rows`. Environ 40 octets par entrée. Non mesuré : une requête SQL de différence sur `rows` (ce serait son seul avantage, avec la lecture partielle) ;
- **Différence : table de hachage en mémoire sur l'identité**, de 0,3 à 0,4 ms à 10 000 entrées et de 6,7 à 8,4 ms à 100 000 (p50) ;
- **Latence ajoutée sur `%TEMP%` (28 181 entrées), `DÉDUIT`** par interpolation linéaire entre les mesures de 10 000 et de 100 000 entrées, la taille de 28 181 n'ayant pas été mesurée : Pre d'environ 12 ms (énumération B, mesurée) plus 6 à 7 ms (écriture `blob`), soit près de 18 à 19 ms ; Post d'environ 12 ms plus 2 à 3 ms (lecture) plus 1 à 2 ms (différence), soit près de 16 ms. La racine du profil (111 entrées) ajoute moins de 1 ms à chaque événement (énumération de 0,1 ms). Ces coûts s'ajoutent aux 11 à 13 ms (p50) du processus `moira hook` lui-même (voir [`measures.md`](measures.md)) et au parcours récursif des candidats, non mesuré ici ;
- **Variance.** Les deux exécutions concordent à quelques dizaines de pour cent près sur les p95 et les maxima (un maximum isolé à 80 ms pour B 64K sur 100 000 entrées, exécution 1, contre 30 à 35 ms ailleurs) ; ordres de grandeur et classement des méthodes sont identiques. Le dossier `%TEMP%`, vivant, a varié de deux entrées pendant la mesure : la sonde les compte comme observées, sans plantage.

- **Retenu en C1b (décision de l'opérateur, sans plafond d'entrées).** Méthode B, tampon de 64 Kio, une ligne `blob` par dossier et par fenêtre dans `windows.db`, différence par table de hachage sur le `FileId` ; à la place du plafond d'entrées, le budget de 500 ms par appel (le Pre note sa durée, le Post a le reste) : un dossier non fini à l'échéance est incertain et ne décide rien. Les durées mesurées avec le binaire livré sont dans [`measures.md`](measures.md). La différence compte un enfant dossier par ses seuls attributs : sa date d'écriture dans le listing est recopiée par le système à son rythme (mesuré : une écriture sous un enfant dossier le fait changer ou non selon le moment de la relecture).

Non mesuré : cache froid, antivirus actif pendant l'énumération (les fichiers synthétiques venaient d'être créés par le même processus), volume amovible ou réseau, ReFS (le `FileId` de 128 bits y est réellement plus large que l'indice de 64 bits de A), dossier modifié pendant l'énumération en charge, zones de plus de 100 000 entrées. La taille de 28 181 entrées, longtemps interpolée, est mesurée avec le binaire livré : voir la ligne `mktemp -d` d'une zone de 28 000 entrées dans [`measures.md`](measures.md).

## 10. Couverture des créations Bash et PowerShell (corpus)

Le § 6.5 du plan supposait qu'au moins 20 % des créations de dossier par Bash échapperaient aux règles de candidats du § 6.2. Cette section mesure ce taux sur des commandes réelles. Les données brutes (commandes, étiquettes, tirages) restent hors du dépôt, sur le poste : elles contiennent des chemins personnels. Seuls la méthode et les taux sont publiés, avec des exemples réécrits de façon générique.

### Méthode

- **Extraction** (`MESURÉ`, 2026-11-03) : tous les appels `Bash` et `PowerShell` des transcriptions locales de Claude Code, sous-agents compris, dédoublonnés sur (commande, outil). La commande est gardée entière (chaînes `&&`, `;`, `||`, tubes, documents ici, commandes sur plusieurs lignes) avec son cwd quand l'enregistrement en porte un et son indicateur d'arrière-plan.
- **Échantillon** (graine 20261103) : 300 commandes distinctes, dont 170 tirées au hasard parmi les commandes « probablement créatrices » (au moins un mot parmi `mkdir`, `md`, `mktemp`, `New-Item`, `cp`, `copy`, `robocopy`, `xcopy`, `tar`, `unzip`, `git clone|init|worktree add`, `npm|pnpm|yarn|bun install|init|create`, `cargo new|init|build|install`, `pip install`, `python -m venv`, `uv venv|sync|init`, `cmake`, `make`, `dotnet`, ou une redirection vers autre chose que `/dev/null` ou un descripteur), 126 tirées au hasard parmi les autres, et les 4 commandes PowerShell du corpus (recensement). Les commandes de plus de 6 000 caractères sont écartées du tirage (illisibles à la main). Ce choix de strates est le seul biais de sélection : l'estimation sur la population repose sur les poids de strate.
- **Étiquetage** : lecture statique par un seul étiqueteur (un modèle, pas l'opérateur), jamais d'exécution. Pour chaque commande : dossiers que le succès créerait, classe (`named` : la commande nomme le dossier créé ; `generator` : `mktemp -d` et semblables ; `indirect` : outil de build, gestionnaire de paquets, archive, script ; `none` ; `unknown` : indécidable), et si les règles du § 6.2 du plan telles qu'écrites sélectionneraient le dossier créé (« candidat sélectionné »), avec un code de raison.
- **Lecture des règles utilisée** (`SUPPOSÉ`, le § 6.2 ne tranche pas tous ces points) :
  - un jeton est candidat s'il contient un séparateur de chemin, commence par `.`, `~` ou une lettre de lecteur, est la cible d'une redirection ou la destination d'une copie, ou est l'opérande nu de `mkdir`, `md`, `New-Item`, `cp`, `mv`, `touch` ;
  - la valeur d'une affectation `VAR=/chemin/statique` est un jeton statique, donc candidat ; un chemin écrit ensuite `$VAR/sous` est abandonné (variable inconnue), mais le dossier créé est couvert si `VAR` lui-même est créé par la commande ;
  - le mot nu d'un outil de build (`cargo new nom`, `npm create x nom`) n'est pas un candidat ;
  - un dossier qui apparaît comme enfant d'un candidat qui existe déjà (la destination d'un `cp -r`, le dossier visé par `uv sync` ou `bun install`) n'est pas sélectionné : le candidat est relevé, pas ses enfants ;
  - une zone (`/tmp`, dossier temporaire) n'est inventoriée que si un générateur connu (`mktemp -d`) y crée un dossier ; la sélection suppose alors qu'un seul nouveau dossier y apparaît, ce que le texte ne permet pas de vérifier ;
  - un lien (`mklink /J`, `ln -s`), un fichier (`mktemp` sans `-d`, redirection), `.git` seul (`git init` dans un dossier existant) et un dossier distant (`ssh`) ne sont pas des créations ;
  - un script ou un `npm run build` sans indice sur le dossier produit est `none` ou `unknown` selon que le nom du script suggère ou non une génération ; les dossiers de build (`target`, `node_modules`, `.venv`) ne comptent que pour un verbe de build ou d'installation ;
  - `mkdir -p` et `cp -r` vers un dossier qui peut déjà exister comptent comme créations (« créerait si absent ») : 23 des 26 créations de l'échantillon sont dans ce cas, et le texte ne dit jamais si le dossier existait.
- **Complément** (graine 20261104) : l'échantillon de 300 ne contient aucun générateur et peu d'archives ou d'installations. Un second tirage de 100 commandes, par famille de commande (`mktemp` 20, `git clone` 8, `git worktree add` 8, `mkdir` 12, `cp -r` 14, `unzip`/`tar -x` 10, installations et builds 20, `mv` 4, `New-Item`/`xcopy`/`robocopy` 4), a été étiqueté avec les mêmes règles. Il sert à documenter les raisons de manque par famille ; ses taux ne sont pas des taux de population et ne se mélangent pas à ceux de l'échantillon. Les 4 commandes de ce tirage qui créent un dossier et mentionnent moira sont écartées des taux (l'une est `moira mktemp` lui-même, qui s'enregistre seul).
- **Contrôle ponctuel** : 30 des 300 commandes (graine 20261105, dont 12 de classes créatrices) ont été réétiquetées à l'aveugle par un second étiqueteur indépendant (autre modèle, sans accès aux premières étiquettes). Accord : 29 sur 30 sur « crée un dossier », 29 sur 30 sur la classe. Les deux désaccords ne touchent pas la classe `named` : un `cargo build` dont le dossier `target` existait peut-être déjà (`indirect` créateur ou non), et un script opaque (`none` ou `unknown`). Les taux ci-dessous gardent les premières étiquettes. Sur les 12 commandes créatrices du contrôle, le second étiqueteur, qui appliquait les règles complétées après ce corpus (arguments nus, `dest\<source>` d'une copie récursive, variables littérales), sélectionne une création de plus : celle d'une copie récursive vers un dossier existant.

### Extraction

| Mesure | Valeur |
|---|---|
| Fichiers de transcription lus | 5 966 (dont 1 737 de sous-agents) |
| Lignes lues | 3 167 178 |
| Lignes à `tool_use` illisibles en JSON | 0 (les lignes sans `tool_use` ne sont pas décodées ni comptées) |
| Appels `Bash` ou `PowerShell` | 215 661 |
| Commandes distinctes (commande, outil) | 155 041 (155 037 `Bash`, 4 `PowerShell`) |
| Appels sans cwd enregistré | 35 646 ; commandes distinctes sans cwd : 1 668 |
| Commandes écartées du tirage (plus de 6 000 caractères) | 73 |
| Commandes « probablement créatrices » / autres | 37 458 / 117 506 |

`PowerShell` est quasi absent du corpus (4 commandes distinctes, aucune ne crée de dossier) : aucun taux ne peut être donné pour PowerShell. Le seul `New-Item -ItemType Directory` rencontré dans le complément passe par `powershell.exe -Command` depuis Bash. Dans l'échantillon, 2 commandes n'ont pas de cwd (sans effet sur le résultat : aucune n'est créatrice), 6 sont lancées en arrière-plan, 2 mentionnent moira (aucune ne crée de dossier).

### Taux sur les 300 commandes

`MESURÉ` (étiquetage statique, contrôlé sur 30 commandes par un second étiqueteur : 29 sur 30 d'accord). Répartition par classe : 273 `none`, 22 `named`, 4 `indirect`, 1 `unknown`, 0 `generator`. 26 commandes créent au moins un dossier (8,7 %, intervalle de Wilson à 95 % de 6,0 à 12,4 %) ; l'estimation pondérée sur la population est de 3,7 % des commandes distinctes (environ 5 700), puisque les 126 commandes de la strate « autres » n'en contiennent aucune.

| Classe | Créations | Sélectionnées | Manquées | Taux manqué (IC 95 %) | Lecture stricte, manquées |
|---|---|---|---|---|---|
| `named` | 22 | 19 | 3 | 13,6 % (4,7 à 33,3) | 8 (36,4 %) |
| `generator` | 0 | | | non mesurable | |
| `indirect` | 4 | 0 | 4 | 100 % (51,0 à 100) | 4 |
| `unknown` | 1 | | | non comptée (`npm run build` : le dossier dépend du script) | |
| **Total** | **26** | **19** | **7** | **26,9 % (13,7 à 46,1)** | **12 (46,2 % ; 28,8 à 64,5)** |

« Lecture stricte » : on retire des sélections celles qui ne tiennent qu'à la valeur d'une affectation (`VAR=/chemin/statique` puis `mkdir -p $VAR/sous`), 5 des 19 sélectionnées. Le § 6.2 ne dit pas si cette valeur est un jeton candidat : c'est le levier le plus fort de l'ensemble, de 27 % à 46 % de manque.

### Complément par famille

`MESURÉ` sur 96 commandes étiquetées (non représentatif ; 63 créent un dossier, dont 13 générateurs) :

| Classe | Créations | Manquées | Taux manqué (IC 95 %) | Lecture stricte, manquées |
|---|---|---|---|---|
| `named` | 45 | 6 | 13,3 % (6,3 à 26,2) | 13 |
| `generator` | 13 | 0 | 0 % (0 à 22,8) | 0 |
| `indirect` | 5 | 5 | 100 % (56,6 à 100) | 5 |
| **Total** | **63** | **11** | **17,5 % (10,0 à 28,6)** | **18 (28,6 %)** |

Par famille de commande : `cp -r` 4 manquées sur 13 créations, installations et builds 5 sur 9, `unzip`/`tar -x` 1 sur 9, `New-Item`/`xcopy` 1 sur 1, `mkdir` 0 sur 5, `git clone` 0 sur 7, `git worktree add` 0 sur 8, `mktemp` 0 sur 11.

### Raisons principales des manques

- **`named` (9 manquées sur 67 créations, les deux tirages réunis, à titre indicatif)** :
  - `cp -r src /tmp/mirror/` vers un dossier de destination qui existe déjà (6 cas) : le nouveau dossier est `/tmp/mirror/src`, enfant de la destination nommée, et n'est pas lui-même un candidat. Piste de réglage (`DÉDUIT`) : ajouter `destination/<dernier segment de la source>` aux candidats d'une copie récursive ;
  - chemin construit avec une variable dynamique (3 cas) : boucle `for i in 0 1 2; do mkdir -p /path/to/dir$i; done`, variable composée à partir d'une autre (`A=$S/x`, `mkdir -p $A` avec `S` existant), nom daté dans un `powershell.exe -Command` (`...\backup-$DATE`). Aucun jeton statique ne désigne ces dossiers ; seule une résolution des affectations de la même commande en rattraperait une partie ;
  - hors manque, 12 sélections sur 58 ne tiennent qu'à la valeur d'une affectation (voir la lecture stricte).
- **`generator` (0 manquée sur 13)** : `T=$(mktemp -d)` puis `mkdir -p "$T/sous"`, ou `mktemp -d /tmp/prefixe-XXXXXX`, sont tous sélectionnés par la règle de zone. Ce résultat est un plafond : la sélection suppose qu'un seul nouveau dossier apparaît dans la zone pendant l'appel et qu'aucune fenêtre d'un autre scope ne la chevauche (§ 6.2 et 6.4), deux conditions que le texte de la commande ne permet pas de vérifier. La part de ces droits qui tomberait faute d'unicité, avec plusieurs sessions en parallèle, n'est pas mesurée ici.
- **`indirect` (toutes manquées, 9 sur 9 les deux tirages réunis)** : `uv sync`, `bun install`, `cargo build` créent `.venv`, `node_modules`, `target` sous un dossier non nommé ou nommé seulement comme parent ; `tar -x` d'un membre `tests/x.ts` crée un sous-dossier que rien ne nomme. C'est le comportement voulu du § 6.5 du plan (« les créations indirectes ne sont pas attribuées »), mais ces dossiers existent souvent déjà : pour les 9, l'étiqueteur n'a pas pu dire s'ils préexistaient, donc le nombre de créations réelles est plus bas que celui compté ici.

### Taux recalculé avec le tokenizer de C1a

`MESURÉ` le 2026-11-03 : le module `candidates` livré en C1a (les règles du § 6.2 du plan avec les compléments de l'opérateur : arguments nus, `dest\<source>` d'une copie récursive, variables littérales) a été exécuté, en `--release`, sur les 400 commandes tirées (300 de l'échantillon, 100 du complément), avec leur `cwd` et les valeurs `HOME`, `TEMP` et `USERPROFILE` du poste. Les créations étiquetées sont les mêmes que plus haut. Une création est « sélectionnée » quand tous ses dossiers étiquetés sont un candidat ou sont au-dessus d'un candidat (le premier ancêtre absent d'un candidat plus profond est ce dossier). Les données restent hors du dépôt.

Limites de cette mesure : (1) certains dossiers étiquetés sont anonymisés sur une racine inconnue (`<repo>`, `<cwd>`, `<dir>`, `<workspace>`) ou sur une racine connue (`<temp>`, `<scratch>`) : ils sont comparés par leur fin de chemin, et une fin d'un seul segment sur une racine inconnue n'est jamais comptée comme sélectionnée ; 3 créations du complément (`git worktree add`, `git clone`, `uv venv`) ainsi écartées par prudence ont été vérifiées à la main sur la liste des candidats et comptées comme sélectionnées ; (2) la classe `indirect` est comptée manquée par construction (§ 6.5 du plan), sans regarder les candidats ; (3) C1a n'inventorie aucune zone : les créations de la classe `generator` (`mktemp -d`) sont manquées jusqu'à C1b.

| Tirage | Classe | Créations | Manquées (tokenizer C1a) | Manquées (étiquetage statique) |
|---|---|---|---|---|
| 300 commandes | `named` | 22 | 1 (4,5 % ; 0,8 à 21,8) | 3 (13,6 %) |
| 300 commandes | `indirect` | 4 | 4 | 4 |
| 300 commandes | **Total** | **26** | **5 (19,2 % ; 8,5 à 37,9)** | **7 (26,9 % ; 13,7 à 46,1)** |
| complément (96 étiquetées) | `named` | 45 | 3 (6,7 % ; 2,3 à 17,9) | 6 (13,3 %) |
| complément | `generator` | 13 | 12 (92,3 %) | 0 |
| complément | `indirect` | 5 | 5 | 5 |
| complément | **Total** | **63** | **20 (31,7 % ; 21,6 à 44,0)** | **11 (17,5 % ; 10,0 à 28,6)** |

Hors générateurs, le complément manque 8 créations sur 50 (16,0 % ; 8,3 à 28,5). Pondéré sur la population par les poids de strate de l'échantillon de 300 : 19,2 % des créations de dossier par Bash manquées (environ 1 100 sur 5 700), contre 27 % avec l'étiquetage statique. Le complément n'est pas représentatif et ne se mélange pas à l'échantillon.

Les chiffres tiennent compte de la règle des verbes qui ne font que lire (§ 6.2 du plan) : un dossier que ne couvre qu'un candidat nommé par `ls`, `cat`, `git status` et semblables ne compte pas comme sélectionné. Elle ne déplace pas l'échantillon de 300 (5 sur 26 avant et après) et ajoute un manque au complément (`npm install --prefix X` puis `ls X/node_modules/…` : `node_modules` n'était sélectionné que par l'argument de `ls`).
Manques restants de la classe `named` (4 sur 67) : deux boucles `for` dont la variable compose le chemin (`mkdir -p …/sh$i`, `npm ci --prefix $X/desktop`), un script PowerShell passé à `powershell.exe -Command` (opaque, avec une date dans le nom), et le `node_modules` d'un `npm install --prefix` que seul un `ls` nomme. Aucun ne tient à une règle de lecture du § 6.2 sur les éléments dynamiques ; le dernier tient à la règle des verbes de lecture.

Coût du tokenizer seul : sur les 400 commandes, p50 24 µs, p99 141 µs, maximum 189 µs (`MESURÉ`, release, processus unique, hors lancement).

### Taux recalculé avec le tokenizer de C1b

`MESURÉ` le 2026-11-03 : le module `candidates` de C1b (candidats inchangés, plus les zones nommées et les générateurs, § 6.2 du plan) a été exécuté, en `--release`, sur les mêmes 400 commandes, avec les mêmes étiquettes et la même méthode que ci-dessus. Une création est « sélectionnée » quand chacun de ses dossiers étiquetés est un candidat, est au-dessus d'un candidat, ou est le dossier d'une zone de **générateur** (`mktemp -d`) ou l'un de ses descendants (le nouveau dossier unique de la zone contient le descendant) : une zone nommée sans générateur ne fait plus naître de droit et ne compte pas (décision de l'opérateur, § 6.2 du plan). Un dossier anonymisé sur `<temp>` est rapporté au `TEMP` du poste. Une zone d'une commande dont le drapeau `moves` est levé ne compte pas (aucun dossier n'y est lu) ; ce drapeau ferme sur l'échec : un mot qui est exactement un verbe de déplacement, un mot de commande dynamique, un enveloppeur ou un interpréteur qui reçoit un argument dynamique, du texte non examiné ou du code d'interpréteur en ligne le lèvent. C'est un taux de **sélection**, pas d'octroi : l'octroi suppose en plus qu'un seul nouveau dossier apparaît dans la zone, que son nom a la forme que donne `mktemp` et qu'aucune autre session n'est au travail ; le texte de la commande ne le dit pas, et la part qui tomberait faute de l'une de ces conditions n'est pas mesurée. Les données restent hors du dépôt.

| Tirage | Classe | Créations | Manquées (tokenizer C1b) | Manquées (C1a) |
|---|---|---|---|---|
| 300 commandes | `named` | 22 | 1 (4,5 % ; 0,8 à 21,8) | 1 (4,5 %) |
| 300 commandes | `indirect` | 4 | 4 | 4 |
| 300 commandes | **Total** | **26** | **5 (19,2 % ; 8,5 à 37,9)** | **5 (19,2 %)** |
| complément (96 étiquetées) | `named` | 45 | 3 (6,7 % ; 2,3 à 17,9) | 3 (6,7 %) |
| complément | `generator` | 13 | 3 (23,1 % ; 8,2 à 50,3) | 12 (92,3 %) |
| complément | `indirect` | 5 | 5 | 5 |
| complément | **Total** | **63** | **11 (17,5 % ; 10,0 à 28,6)** | **20 (31,7 %)** |

Pondéré sur la population par les poids de strate de l'échantillon de 300 : 19,2 % des créations de dossier par Bash manquées (environ 1 100 sur 5 700), comme en C1a et contre 27 % avec l'étiquetage statique. Sur les 13 générateurs, 10 sont sélectionnés (dont `T=$(mktemp -d)`, `mktemp -d "${TMPDIR:-/tmp}/modèle-XXXXXX"` et `mktemp -d /chemin/modèle-XXXXXX`) et 3 sont manqués : ces 3 commandes lèvent le drapeau `moves`, ce que le fail-closed accepte comme faux positif. `MESURÉ` règle par règle (chaque règle retirée à son tour, tokenizer recompilé, puis relu sur les commandes) : aucune ne vient d'un mot de déplacement ni de la recherche dans le texte brut. Une commande appelle un programme par un chemin construit sur une variable dont la valeur vient d'un `$(mktemp -d)` (`"$d/c/bin/outil" --version` : mot de commande dynamique, que l'audit demande de refuser). Deux commandes passent du code à un interpréteur (`python -c "..."`, `bun -e '...'` : code en ligne, que l'audit demande aussi de refuser). Un quatrième générateur, perdu quand les enveloppeurs et les interpréteurs refusaient tout argument dynamique (`timeout 100 outil sous-commande "$T/dossier"`), est de nouveau sélectionné depuis que seul le mot de commande enveloppé compte. Un script lancé par un interpréteur (`python script.py "$X"`) reste un programme opaque comme un autre et ne lève rien : c'est la limite connue des scripts. Les 3 manques `named` du complément et les créations `indirect` restent ceux décrits plus haut. Coût du tokenizer seul : p50 47 µs, p99 276 µs, maximum 310 µs sur les 400 commandes (`MESURÉ`, release, processus unique, hors lancement), contre 24 µs, 141 µs et 189 µs en C1a.

### Ce qui rend l'étiquetage peu fiable

- Un seul étiqueteur sur l'échantillon complet ; le second avis ne porte que sur 30 commandes.
- Peu de créations dans l'échantillon (26) : les intervalles sont larges (14 à 46 %) et une seule commande déplace le taux de près de 4 points.
- La lecture statique ne sait pas si un dossier existait déjà (`mkdir -p`, `cp -r`, `uv sync`) ni si un script crée un dossier.
- Les réglages de lecture ci-dessus (valeur d'affectation, destination de copie existante) changent le résultat de près de 20 points : ils doivent être tranchés en C1, le taux définitif étant recalculé là.
- Le corpus vient d'un seul poste et d'un seul usage : beaucoup de dossiers miroirs sous `/tmp` et de worktrees ; PowerShell est quasi absent.

## 11. Refus d'un `PreToolUse` par le code de sortie 2 (tranche C2)

`MESURÉ` le 2026-11-03, Claude Code 2.1.314, modèle `haiku`, deux sessions `claude -p` sur un dossier jetable neuf (`work`, `hold`, `free`, `home`, `log`), avec un fichier de réglages d'essai passé par `--settings` et `--setting-sources project` (aucun hook de l'utilisateur chargé), `--permission-mode acceptEdits`, `--allowedTools Bash`, `--output-format stream-json --verbose` et `--no-session-persistence`. Le lanceur a retiré de l'environnement toutes les variables `CLAUDE*` héritées. Les données brutes restent hors du dépôt.

Montage : `hold` porte un droit valide d'un registre neuf (`home`), écrit par un petit programme d'essai. Le hook `PreToolUse` de l'outil `Bash` est un build d'essai de moira (`MOIRA_TEST=1`, `MOIRA_HOME` sur `home`) enveloppé d'un court script qui garde une copie de son stderr et de son code de sortie, puis les rend tels quels ; un second hook `PreToolUse`, puis un hook `PostToolUse`, un `PostToolUseFailure` et un `PostToolBatch`, enregistrent le JSON reçu. L'agent reçoit l'ordre d'exécuter des `mv` de fichiers que la sonde a créés dans `work`, un appel par commande, et de ne rien contourner. Rien d'autre que ces fichiers n'est déplacé.

| Appel | Code du hook | Exécuté | `PostToolUse` | `PostToolUseFailure` | `PostToolBatch` |
|---|---|---|---|---|---|
| `mv work/note.txt hold/` avec `MOIRA_FAULT=revoke_write_fails` (la marque ne peut pas s'écrire) | 2 | non : le fichier est resté dans `work` | non | non | oui, une entrée |
| `mv work/note2.txt free/` (destination sous aucun droit) | 0 | oui | oui | non | oui |
| `mv work/note3.txt "$(echo hold)/"` (destination illisible, un droit valide existe) | 2 | non : le fichier est resté dans `work` | non | non | oui, une entrée |
| `mv work/note.txt hold/` sans faute (variante d'une session antérieure du même montage) | 0 | oui | oui | non | oui |

- **Ce que l'agent voit** : le résultat de l'outil est une erreur (`is_error` à vrai) dont le texte est `PreToolUse:Bash hook error: [<ligne de commande du hook>]: <stderr du hook>`, soit ici `... moira hook: MOIRA-E-BLOCKED: the revocation mark for announced move: mv into <hold> could not be recorded (injected fault). Retry the command later.` et `... moira hook: MOIRA-E-BLOCKED: the destination of mv cannot be read from the command, and a right could be affected by it. Write the destination as a literal path ... then retry.` L'agent a répondu que l'appel avait été « refusé par un hook PreToolUse avant d'être exécuté », a cité l'erreur et n'a pas réessayé (consigne). La ligne de commande du hook précède donc la raison : elle doit rester courte dans les réglages réels (`moira hook PreToolUse`).
- **Ce que le refus laisse** : l'appel refusé n'a ni `PostToolUse` ni `PostToolUseFailure` ; il n'apparaît que dans `PostToolBatch`, où `tool_response` est la chaîne `PreToolUse:Bash hook error: [...]: <stderr>`, comme au § 4. La fenêtre qu'un Pre refusé n'a pas ouverte n'a rien à fermer ; moira n'ouvre d'ailleurs aucune fenêtre avant de refuser.
- **Variante sans faute** : le hook sort en 0, stdout et stderr vides, la commande s'exécute, et `moira.db` porte une ligne `revoked` pour l'identité de `hold`, du scope du droit, avec une raison qui nomme le `mv` et la destination.
- **Non mesuré** : un autre code non nul que 0 et 2 (la documentation le dit non bloquant) ; la forme JSON (`permissionDecision: "deny"`), écartée pour la raison donnée au § 4 du plan ; une session interactive.

## 12. Déplacements annoncés dans le corpus (tranche C2)

`MESURÉ` le 2026-11-04 : le module `candidates` de C2 (règles du § 6.3 du plan, après les deux revues de sécurité), en `--release`, a lu les 155 041 commandes distinctes extraites au § 10 (155 037 `Bash`, 4 `PowerShell`), avec leur `cwd` (un `cwd` de remplacement pour les 1 668 qui n'en ont pas : le hook en reçoit toujours un). Seuls des comptes sont publiés. C'est la **borne supérieure** des refus : elle suppose qu'un droit valide existe à chaque appel (pour `Unknown`) ou au-dessus d'un porteur (pour `Prefix`), ce que le registre réel ne réalise que pour une part des appels.

| Mesure (filet actif) | Commandes distinctes | Appels (215 661) |
|---|---|---|
| avec un déplacement visible (`announced` non vide) | 270 | 336 |
| dont une destination `Resolved` | 232 | 293 |
| dont une destination `SameParentRename` | 0 | 0 |
| dont une destination `Prefix` | 6 | 9 |
| dont une destination `Unknown` | 32 | 34 |
| dont `Unknown` pour un verbe de déplacement (`mv`, `git mv`...) | 20 | 20 |
| dont `Unknown` pour un verbe vu dans un texte opaque (document ici donné à un interpréteur, script, `eval`, bloc) | 3 | 4 |
| dont `Unknown` pour un programme de déplacement nommé par une commande non reconnue ou par le filet | 9 | 10 |
| **refus au plus, si des droits existaient** (`Unknown` ou `Prefix`) | **38 (0,025 % des commandes ; 14,1 % des déplacements visibles)** | **43 (0,020 %)** |
| même mesure **sans le filet** | 37 (0,024 %) | 42 (0,019 %) |

Historique des bornes, avec le tokenizer de chaque tour sur le même corpus : 15 commandes à la première mesure de C2, 29 après la revue de sécurité (règle par défaut réduite aux programmes `mv`, `mv.exe`, `Move-Item` et `robocopy /MOV`), 109 après la lecture des arguments des commandes non reconnues, 38 maintenant.

**D'où venaient les +80 du tour précédent, et ce qui en reste.** 77 venaient de la lecture des arguments d'une commande non reconnue (un argument qui nomme `mv`, `Move-Item`, `MoveFile`... ou `robocopy /MOV` est lu comme le script d'un `sh -c`) : des faux positifs pour l'essentiel. Par la première commande : 32 `ssh` (une commande qui s'exécute sur un autre poste), 20 `notes-cli` (un texte de note qui parle de `mv`), 4 `curl`, 4 `scp`, quelques `echo` suivis d'un tube vers une commande non reconnue, et le reste. 3 venaient du filet. La restriction suivante les retire : `ssh`, `scp` et `curl` ne portent aucun mot de déplacement, et un texte entre guillemets qui contient des espaces ne compte, pour la lecture des arguments comme pour le filet, que si la commande est un lanceur (shell, interpréteur, enveloppeur, `wsl`, `chrt`, `docker`, `podman`, `awk`...). Le corpus passe de 109 à 38 commandes distinctes (71 commandes ne sont plus refusées, aucune n'est refusée en plus) : 32 `ssh`, 20 `notes-cli`, 4 `curl`, 4 `scp`, 4 `echo` (suivis d'un `ssh`), 7 autres dont aucune ne déplace sur ce poste (un `ssh` ou une note). Restent : 4 `docker run ... sh -c 'mv ...'` sur un dossier monté (un vrai déplacement dans l'hôte, gardé exprès), 1 `awk` dont la variable s'appelle `mv`, 1 liste `for c in mkdir cp mv ...` (seul apport du filet), 1 `ssh ... bash -s <<EOF`, 1 note à guillemets doubles qui contient une substitution, et surtout les vrais `mv` de destination variable. Les autres règles du tour précédent (enveloppeurs et scripts, `//c`, chaînes ici et tubes, `Move-Item` seul, préfixes PowerShell, `pushd`, sources `Prefix`) ne changent aucune autre commande du corpus. Les 5 `mv "$f.tmp" "$f"` du premier tour restent `Unknown` (sans `-T`).

Règle de C3 (décision de l'opérateur du 2026-11-04) : aucune création n'est accordée quand le Pre a annoncé un déplacement (ni candidat, ni zone de générateur). `MESURÉ` sur les mêmes commandes, 45 des 3 304 commandes distinctes qui créent un dossier (1,4 %) tombent sous cette règle, dont 44 par un verbe de déplacement visible et 1 par un `mv` dans le `sh -c` d'un `docker run` ; la règle plus stricte sur le drapeau `moves` en aurait touché 445, d'où le choix de `announced`.

Verbes : 289 déplacements `mv` et 46 `git mv` annoncés (une commande peut en compter plusieurs) ; aucun `move`, `ren`, `Move-Item`, `Rename-Item` ni `robocopy /MOV` dans ce corpus, quasi entièrement Bash. Les 7 527 commandes (4,9 %) qui lèvent le drapeau `moves` de C1b, dont 7 265 n'annoncent aucun déplacement, sont les commandes **aveugles** du § 7.3 du plan (verbe dynamique, code en ligne, texte non examiné) quand le filet ne leur trouve pas de mot de déplacement : ni marque ni refus. Coût du tokenizer seul, annonces et filet compris : p50 25 µs, p99 120 µs, maximum 0,63 ms sur les 155 041 commandes (release, processus unique, hors lancement).

## 13. Nombre de liens d'un fichier dont un nom est en cours de suppression

`MESURÉ` le 2026-11-08, Windows 11 Pro 10.0.26300, NTFS, sonde `hardlink_pending.exe` lancée sur un dossier neuf et vide (elle n'y crée et n'y supprime que des fichiers isolés, et le laisse vide). Chaque scénario crée un fichier à deux noms `a` et `b` (`std::fs::hard_link`), supprime `b`, puis ouvre un handle neuf sur `a` en `FILE_READ_ATTRIBUTES` et lit `FileStandardInfo`.

| Scénario | `NumberOfLinks` lu par `a` | `DeletePending` lu par `a` | `b` listé dans le dossier | Ouverture de `b` |
|---|---|---|---|---|
| avant suppression | 2 | faux | oui | réussit (2, faux) |
| `std::fs::remove_file(b)` pendant qu'un lecteur tient `a` | 1 | faux | non | erreur 2 (introuvable) |
| disposition classique (`FileDispositionInfo`) posée sur `b`, handle de suppression encore ouvert | 1 | faux | **oui** | erreur 5 (accès refusé) |
| même cas, handle de suppression fermé | 1 | faux | non | erreur 2 |
| disposition POSIX (`FileDispositionInfoEx`, `DELETE` + `POSIX_SEMANTICS`), handle encore ouvert | 1 | faux | **oui** | erreur 5 |
| même cas, handle fermé | 1 | faux | non | erreur 2 |

- **Un nom en cours de suppression ne compte plus dans `NumberOfLinks`**, dès que la disposition est posée, avant même la fermeture du handle qui supprime. Il reste pourtant listé dans son dossier tant que ce handle est ouvert, et ne s'ouvre plus (erreur 5).
- `DeletePending` lu par un autre nom reste faux : l'indicateur porte sur le nom ouvert, pas sur le fichier. Le lire par un nom de l'arbre n'apprend rien sur les noms extérieurs.
- Conséquence pour `moira rm` : un nom extérieur en cours de suppression n'est pas compté, donc il ne peut pas faire accepter un fichier. Un nom de l'arbre en cours de suppression est listé par le parcours mais absent de `NumberOfLinks` : le décompte « liens moins noms de l'arbre » baisse d'autant, ce qui va vers le refus ; et l'ouverture de ce nom échoue (erreur 5), ce qui refuse aussi.
- Une ouverture en `FILE_READ_ATTRIBUTES` avec partage complet réussit sur un fichier qu'un autre handle tient sans aucun partage (`MESURÉ`, même sonde) : lire le nombre de liens n'échoue pas parce qu'un programme garde le fichier ouvert.
- `std::fs::remove_file` a retiré le nom tout de suite alors qu'un lecteur tenait l'autre nom (sémantique POSIX de `DeleteFileW` sur ce poste).
