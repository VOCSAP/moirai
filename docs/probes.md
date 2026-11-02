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

Reste à mesurer : l'échec à l'exécution d'`Edit` et de `NotebookEdit`, `is_interrupt: true`, `PowerShell` en arrière-plan ou en timeout, les lots d'appels parallèles d'écriture, et le comportement sans `CLAUDE_CODE_USE_POWERSHELL_TOOL`.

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
