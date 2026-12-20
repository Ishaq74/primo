# Primo Lint — Audit des voies d'exécution externes

> Statut : audit statique du code source, sans modification du comportement d'exécution.
> Périmètre : commit de base `ea1db822e6aa122220210fdfb1f7d7a1564495fc` (branche `main` observée pendant l'audit).
> Issue : [#12 — Audit every external execution path in Primo Lint](https://github.com/Ishaq74/primo/issues/12).

## 1. Objectif et méthode

Établir le comportement réellement implémenté avant toute politique de sécurité ou tout broker. L'audit repose sur la recherche des appels de création de processus, la lecture des chemins CLI et bibliothèque, et l'inspection des arguments, du répertoire courant, des flux, des délais et des mécanismes de terminaison.

C'est une revue statique. Aucun projet hostile n'a été exécuté et aucun test de confinement, réseau ou résistance aux courses n'a été effectué. Les points dépendant d'une version de Cargo, Rustup ou du système devront être vérifiés dynamiquement.

## 2. Résumé exécutif

Primo Lint dispose d'un contrôle d'autorisation explicite : `--trust-cargo-execution`, désactivé par défaut dans `LintRequest::new`. L'analyse Rust native fondée sur `syn` est effectuée avant la décision d'exécuter Cargo.

Ce contrôle est une barrière de consentement, pas une isolation. Lorsque l'option est activée, Cargo s'exécute avec les privilèges, l'environnement, l'accès aux fichiers et l'accès réseau du processus Primo, sous réserve des restrictions imposées par l'hôte.

Constats principaux :

1. Deux sites de création de processus existent en production : `cargo` et, sous Windows, `taskkill.exe`. Le `Command::new` de `lint/tests/cli.rs` est un lanceur du binaire Primo pour les tests, pas un outil lancé sur le projet analysé.
2. `Command::new("cargo")` résout l'exécutable à partir de l'environnement du processus ; Primo ne fixe pas un chemin de confiance.
3. Primo ne vide ni ne reconstruit l'environnement avant de lancer Cargo.
4. `--locked` protège le lockfile contre sa mise à jour par cette commande, mais ne rend pas l'exécution hors ligne et ne neutralise pas les scripts de build.
5. Le délai et la taille des données conservées en mémoire sont bornés, mais pas les ressources CPU, mémoire, disque, nombre de processus, volume total de sortie lu ni durée globale de l'analyse.
6. La terminaison des descendants est plus forte sous Unix via un groupe de processus, mais ce mécanisme n'est pas un sandbox. Sous Windows, Primo dépend de `taskkill /T`, sans Job Object ni délai propre à cette commande.
7. Aucun backend d'isolation, aucune politique réseau, aucune liste blanche d'environnement et aucun contrôle de capacités filesystem ne sont implémentés pour ces processus.

**Conclusion :** l'exécution Cargo ne doit pas être utilisée pour analyser un dépôt non fiable sans confinement externe indépendant. L'autorisation et l'isolation effectivement obtenue doivent rester deux notions distinctes.

## 3. Inventaire des lancements observés

Recherche effectuée dans le dépôt sur `Command::new`, `std::process::Command`, `spawn`, `process_group` et `taskkill`.

| Site | Contexte | Programme | Mode | Rôle |
|---|---|---|---|---|
| `lint/src/rust.rs::run_cargo` | Production, toutes plateformes | `cargo` | `spawn()` | Vérifications Rust externes |
| `lint/src/rust.rs::terminate_process_tree` | Production, Windows | `%SystemRoot%\System32\taskkill.exe` | `status()` | Demande la terminaison de l'arbre Cargo après timeout |
| `lint/tests/cli.rs::primo` | Tests seulement | `CARGO_BIN_EXE_primo` | commande de test | Lance Primo pour tester la CLI |

Aucun autre lancement de processus de production n'a été trouvé dans les sources examinées. Cette conclusion est limitée au commit et aux motifs recherchés ; toute future intégration d'outil devra mettre à jour cet inventaire.

## 4. Graphe d'appel

```text
CLI (lint/src/main.rs)
  └─ parse --trust-cargo-execution / --cargo-timeout-seconds
      └─ construit LintRequest
          └─ LintEngine::run (lint/src/engine.rs)
              ├─ charge la configuration Primo
              ├─ découvre et sélectionne les fichiers
              └─ rust::analyze
                  ├─ analyze_native
                  │   └─ syn::parse_file + visite AST
                  ├─ recherche les racines Cargo
                  ├─ sans autorisation : vérifications Cargo ignorées
                  └─ avec autorisation : analyze_root pour chaque racine
                      ├─ run_cargo("cargo", check ...)
                      ├─ run_cargo("cargo", clippy ...)
                      └─ run_cargo("cargo", fmt ...)
```

La bibliothèque expose aussi `LintEngine::run(LintRequest)`. Un appelant Rust peut activer l'exécution en définissant `LintRequest::trust_cargo_execution = true`. L'autorisation n'est donc pas exclusivement une propriété de la CLI.

### Analyse native

`analyze_native` lit les fichiers sélectionnés, appelle `syn::parse_file`, puis visite l'AST. Dans ce chemin, Primo n'appelle pas Cargo, rustc, rustfmt, un shell ou un plugin. Les macros procédurales ne sont pas développées par cette analyse syntaxique.

Cela ne signifie pas que le parseur est exempt de risques de ressources : Primo impose une taille maximale de fichier source et un plafond de diagnostics, mais l'analyse CPU/mémoire du parseur reste distincte du présent audit d'exécution.

### Déclenchement Cargo

`rust::analyze` identifie une ou plusieurs racines Cargo. Si `trust_cargo_execution` vaut `false`, il retourne après l'analyse native avec un statut `Skipped` (ou `Partial` si l'analyse native a rencontré des problèmes).

Si l'autorisation est vraie, chaque racine est traitée séquentiellement par `analyze_root`. Les trois commandes sont lancées l'une après l'autre, chacune avec son propre délai.

## 5. Inventaire détaillé des commandes

### 5.1. cargo check

Arguments exacts :

```text
check --locked --message-format=json
```

- Répertoire courant : racine Cargo détectée.
- stdout/stderr : pipes créés par Primo et lus dans deux threads.
- stdin : aucune redirection explicite ; le comportement par défaut de `std::process::Command` s'applique.
- Effets possibles : résolution/chargement des dépendances, compilation, exécution de scripts de build (`build.rs`) et compilation/exécution de macros procédurales pendant la compilation.
- Réseau : pas d'option `--offline` ou `--frozen` ; Cargo peut récupérer des dépendances manquantes si sa configuration réseau l'autorise.
- Fichiers : Cargo et les scripts de build peuvent lire/écrire les fichiers accessibles au compte hôte ; les artefacts sont généralement écrits dans le répertoire cible configuré.
- `--locked` : refuse une modification nécessaire du lockfile ; ne bloque ni l'accès réseau, ni les scripts, ni les écritures hors lockfile.

### 5.2. cargo clippy

Arguments exacts :

```text
clippy --locked --all-targets --message-format=json -- -W clippy::todo -W clippy::unimplemented -W clippy::dbg_macro
```

Les considérations de sécurité de `cargo check` s'appliquent également. `--all-targets` étend les cibles analysées (notamment tests, exemples et benches lorsqu'ils existent) ; cela ne constitue pas un mode d'exécution isolé. La compilation des cibles peut entraîner l'exécution de scripts de build et de macros procédurales.

### 5.3. cargo fmt

Arguments exacts :

```text
fmt --all -- --check
```

Cette commande demande à Cargo d'exécuter rustfmt en mode vérification, pour l'ensemble du workspace. `--check` évite de demander à rustfmt de réécrire les fichiers.

Ce n'est pas une compilation des cibles et cette commande ne développe pas les macros procédurales comme le font les vérifications de compilation. L'audit ne lui attribue donc pas le même risque d'exécution de `build.rs` que `cargo check` et Clippy. Elle reste un processus externe lancé dans le contexte du projet : résolution de Cargo/rustfmt, configuration, lecture des fichiers et ressources restent à contrôler. Les garanties précises de non-exécution de code projet devront être vérifiées sur les versions supportées de Cargo/rustfmt.

## 6. Contrat réel de lancement

### Résolution de l'exécutable

Le code utilise `Command::new("cargo")`, sans chemin absolu ni résolution préalable vérifiée.

- La recherche de l'exécutable dépend du `PATH` du processus Primo.
- Un environnement utilisateur ou CI compromis peut faire résoudre un autre binaire que celui attendu.
- Avec Rustup, le binaire trouvé peut être un proxy qui choisit ensuite une toolchain selon l'environnement et les fichiers de configuration.
- Primo ne vérifie pas l'identité, le chemin réel, la signature ou la version de l'exécutable.

Sous Windows, le chemin de `taskkill.exe` est construit à partir de `SystemRoot`, variable héritée. Primo ne valide pas indépendamment que cette variable désigne le répertoire système attendu.

### Environnement

Le code ne fait appel ni à `env_clear()`, ni à une liste explicite de `env()` autorisées. Le processus enfant hérite donc de l'environnement de Primo, puis Cargo peut appliquer ses paramètres de configuration.

Entrées pertinentes, sans prétendre que chacune est lue dans tous les cas :
- `PATH` et les variables de sélection de toolchain Rustup ;
- `CARGO_HOME`, `RUSTUP_HOME`, `HOME` / `USERPROFILE` ;
- `RUSTC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER` et les variables de flags Rust ;
- variables de proxy et de configuration réseau ;
- variables d'authentification ou fournisseurs de credentials accessibles au processus ;
- variables système nécessaires à Cargo et à la toolchain.

Il n'existe pas de distinction implémentée entre variables fournies par l'utilisateur, l'hôte, le projet ou un outil tiers.

### Configuration Cargo et Rustup

Le répertoire courant est la racine Cargo détectée. Cargo peut charger les fichiers de configuration applicables à cette racine et à ses répertoires parents, ainsi que la configuration du répertoire Cargo utilisateur (`$CARGO_HOME/config.toml`, ou emplacement par défaut lorsque `CARGO_HOME` n'est pas défini).

Les fichiers Cargo sont des entrées de contrôle, pas de simples préférences inoffensives. Selon les clés et versions utilisées, ils peuvent notamment influer sur :
- le compilateur ou les wrappers de compilateur ;
- les paramètres de build et de cible ;
- les sources, registres et téléchargements ;
- le comportement réseau/offline ;
- les variables d'environnement transmises aux processus de build.

Les fichiers `.cargo/config.toml` du dépôt et les configurations globales de l'utilisateur ne sont ni isolés ni neutralisés par Primo. Les fichiers de sélection Rustup tels que `rust-toolchain.toml` peuvent aussi influencer la toolchain choisie par le proxy Rustup.

La configuration fonctionnelle `.primo/lint.toml` et la configuration de sécurité Cargo sont deux surfaces différentes. Le contrôle `trust_cargo_execution` provient de la requête CLI/API, pas du fichier Primo. En revanche, la configuration Cargo externe au moteur reste une entrée non fiable lorsqu'on analyse un dépôt hostile.

### Répertoire courant, flux et handles

- `current_dir(root)` définit la racine Cargo comme répertoire courant.
- stdout et stderr sont explicitement redirigés vers des pipes.
- stdin n'est pas redirigé explicitement.
- Primo ne construit pas de table explicite des descripteurs/handles hérités au-delà de ces réglages.
- Aucun répertoire temporaire privé ni espace de travail isolé n'est créé pour Cargo.
- Aucun montage en lecture seule ou contrôle de chemins accessibles n'est appliqué.

Le processus s'exécute donc dans le contexte filesystem du compte qui a lancé Primo.

## 7. Délais, sorties et ressources

### Délai

Le délai est de 120 secondes par commande par défaut. Il peut être remplacé par `--cargo-timeout-seconds` ou par `cargo_timeout_seconds` dans `.primo/lint.toml`. La valeur est validée dans l'intervalle 1–600 secondes.

Ce délai :
- s'applique séparément à chaque commande ;
- ne constitue pas une durée maximale globale de l'analyse ;
- ne borne pas directement le temps passé dans le chemin de terminaison Windows ;
- ne borne pas l'analyse native, la découverte ni les autres étapes de Primo.

Avec trois commandes séquentielles par racine, la durée de surveillance peut atteindre la somme des délais individuels, sans compter le démarrage, la terminaison et les autres étapes.

### Capture des sorties

Chaque flux conserve au maximum 4 MiB dans le buffer final. Les threads de lecture continuent cependant à drainer le flux après cette limite, afin d'éviter de bloquer le processus enfant sur un pipe plein.

La mémoire conservée est bornée, mais le volume total lu, le temps CPU consacré à produire/drainer la sortie, le volume d'E/S et la durée de drainage ne le sont pas. La limite est par flux, pas sur la sortie combinée.

Les lecteurs sont joints après la fin du processus principal. Un descendant qui conserve un pipe ouvert peut retarder la fin de lecture/jointure ; ce scénario exige un test adversarial dédié.

### Ressources non plafonnées

Aucun plafond explicite n'est appliqué par Primo pour :
- mémoire du processus ou de ses descendants ;
- temps CPU cumulé ;
- nombre de processus/threads ;
- espace disque consommé dans `target` ou ailleurs ;
- nombre de fichiers créés ;
- volume réseau ;
- volume total d'E/S ;
- durée totale d'une analyse multi-racines.

Les limites de taille des fichiers source, du nombre d'entrées découvertes et des diagnostics protègent certaines étapes natives ; elles ne limitent pas les ressources de Cargo et de ses descendants.

## 8. Terminaison des descendants

### Unix (Linux et macOS)

Avant le `spawn`, Primo configure `process_group(0)`, plaçant Cargo dans un nouveau groupe. Au timeout, Primo appelle `libc::kill(-pid, SIGKILL)` pour cibler le groupe, puis tente également `child.kill()`.

Points positifs : les descendants qui restent dans le groupe sont ciblés ensemble ; le signal est non interceptable ; Primo tente aussi de tuer l'enfant direct.

Limites :
- le résultat de `libc::kill` est ignoré ;
- Primo ne vérifie pas que tous les descendants ont disparu ;
- un descendant qui crée une nouvelle session ou un nouveau groupe peut échapper au groupe initial ;
- aucun cgroup, limiteur de ressources, namespace ou filtre syscall n'est configuré ;
- la terminaison ne limite pas les actions effectuées avant le timeout.

### Windows

Au timeout, Primo construit le chemin `%SystemRoot%\System32\taskkill.exe` si `SystemRoot` est défini, puis lance :

```text
taskkill /PID <pid-cargo> /T /F
```

Primo attend cette commande avec `status()`, puis appelle `child.kill()` sur Cargo.

Limites :
- sans `SystemRoot`, la tentative `taskkill` n'a pas lieu ; seul le processus direct est tué ;
- l'échec de `taskkill` n'est pas remonté comme erreur de sécurité ;
- `status()` n'a pas de délai explicite dans ce code ;
- aucun Windows Job Object n'est créé pour rattacher et limiter les descendants ;
- les garanties sur les descendants qui se détachent doivent être testées.

### Autres plateformes

Sur les plateformes qui ne sont ni Unix ni Windows, le code ne tente que `child.kill()`. Cela ne garantit pas la terminaison des descendants.

## 9. Frontières de confiance et entrées de contrôle

| Entrée / frontière | Contrôle actuel | Risque ou limite |
|---|---|---|
| Utilisateur → CLI/API Primo | Option explicite / booléen API | Consentement, sans preuve d'isolation |
| Dépôt → analyse native | Lecture et parsing `syn` | Pas d'exécution Cargo dans ce chemin ; ressources parseur distinctes |
| Dépôt → Cargo | Répertoire courant et manifestes | Scripts et macros déterminent une partie du code exécuté |
| Dépôt → configuration Cargo | Pas de neutralisation | Wrappers, sources, réseau et paramètres peuvent être contrôlés par la configuration applicable |
| Hôte → résolution exécutable | `PATH` hérité | Exécutable non épinglé ni vérifié |
| Hôte → environnement enfant | Héritage par défaut | Secrets, proxies, credentials et variables de contrôle potentiellement exposés |
| Enfant → filesystem | Permissions du compte hôte | Pas de confinement des chemins |
| Enfant → réseau | Politique réseau de l'hôte | Aucun refus réseau imposé par Primo |
| Enfant → ressources | Timeout et buffers conservés | CPU, mémoire, disque, processus et volume total d'E/S non plafonnés |
| Primo → descendants | Groupe Unix / `taskkill /T` Windows | Couverture différente, erreurs non vérifiées, détachement possible |
| Configuration Primo → politique sécurité | Le fichier ne peut pas activer l'autorisation Cargo | Timeout configurable jusqu'à 600 s ; ce n'est pas une limite de sécurité |

## 10. Risques confirmés et priorité

| ID | Gravité de conception | Constat | Suite recommandée |
|---|---|---|---|
| EXE-01 | Critique pour dépôt hostile | Cargo peut exécuter `build.rs` et des macros procédurales avec les privilèges utilisateur | Isolation effective en profils restreint/strict |
| EXE-02 | Élevée | Environnement complet hérité, sans allowlist | Environnement minimal dans le broker |
| EXE-03 | Élevée | `PATH` et configuration Cargo/Rustup influencent exécutables et wrappers | Résolution vérifiée, politique de config et toolchain |
| EXE-04 | Élevée | Aucun refus réseau imposé ; `--locked` n'est pas `--offline` | Séparer préparation réseau et exécution hors ligne |
| EXE-05 | Élevée | Accès filesystem selon les permissions hôte | Sandbox et droits minimaux |
| EXE-06 | Élevée | Pas de limites CPU, mémoire, processus ou disque | Limites OS/backend |
| EXE-07 | Moyenne à élevée | Capture mémoire bornée, volume total lu illimité | Quotas d'E/S et tests de sortie continue |
| EXE-08 | Moyenne à élevée | Timeout par commande, non global ; pipes hérités possibles | Deadline globale et gestion de descendants |
| EXE-09 | Moyenne | Terminaison Windows via `taskkill` sans délai ni Job Object | Évaluer Job Objects et vérifier le résultat |
| EXE-10 | Moyenne | Échec de signal Unix ignoré et descendants détachés non couverts | Valider le résultat ; cgroups selon backend |
| EXE-11 | Moyenne | `cargo fmt` s'exécute dans le contexte projet | Documenter et tester les versions supportées |
| EXE-12 | Moyenne | Plusieurs racines multiplient commandes et délais | Quotas globaux par requête |

La gravité est une appréciation architecturale pour l'analyse d'un dépôt non fiable, et non le résultat d'une exploitation démontrée.

## 11. Garanties présentes et absentes

### Garanties observables dans le code

- Les vérifications Cargo ne sont pas lancées par défaut.
- L'analyse syntaxique native précède les vérifications Cargo.
- L'activation Cargo passe par une option CLI/API explicite.
- Chaque commande Cargo dispose d'un délai de surveillance configurable et borné à 600 secondes.
- Les buffers conservés sont bornés à 4 MiB par flux.
- Les commandes de compilation demandent `--locked`.
- Les commandes sont lancées séquentiellement par racine.

### Garanties absentes

- Aucun sandbox OS.
- Aucun refus réseau imposé par Primo.
- Aucun environnement minimal ou nettoyage de secrets.
- Aucun contrôle d'identité du binaire Cargo/rustfmt/rustup.
- Aucun contrôle de la configuration Cargo du dépôt ou de l'utilisateur.
- Aucun plafond CPU, mémoire, processus, disque ou volume total d'E/S.
- Aucune garantie multiplateforme de terminaison de tous les descendants.
- Aucune protection contre les accès filesystem hors projet par un script de build.
- Aucune preuve dynamique que des garanties sont activées.

« Explicitement autorisé » décrit le consentement de l'appelant, pas le caractère sûr de l'opération.

## 12. Migration minimale recommandée

1. **Politique typée (#13)** — séparer profil, autorisation, capacités disponibles et garanties obtenues ; représenter les raisons de refus.
2. **Séparation de configuration (#14)** — conserver les préférences dans `.primo/lint.toml`, mais placer les décisions de sécurité dans une politique de confiance indépendante.
3. **ExecutionBroker (#15)** — devenir l'unique propriétaire de la création de processus ; remplacer les appels directs Cargo et taskkill par un contrat de lancement/terminaison testable.
4. **Environnement et Cargo (#16)** — contrôler le binaire, l'environnement, Cargo home/config, Rustup, wrappers, credentials, cache et préparation des dépendances ; séparer acquisition réseau et exécution hors ligne.
5. **Contrat SandboxBackend (#17)** — exposer capacités demandées, disponibles, activées et vérifiées ; refuser si une garantie manque plutôt que retomber silencieusement sur le mode local.
6. **Backends et workspace (#18–#20)** — implémenter et tester les mécanismes par OS, puis durcir l'accès filesystem contre symlinks et TOCTOU.
7. **Conformité adversariale (#22)** — vérifier par tests négatifs que scripts, descendants, réseau, filesystem et ressources respectent les garanties annoncées.

Aucune nouvelle dépendance n'est recommandée par cet audit. Les mécanismes OS et bibliothèques doivent être étudiés dans les issues dédiées avec compatibilité, maintenance, garanties et alternatives documentées.

## 13. Plan de tests pour les étapes suivantes

Ces tests ne sont pas réalisés par ce document :
- Vérifier qu'une analyse native ne lance aucun processus et n'exécute aucun `build.rs` / macro procédurale.
- Utiliser un faux runner pour vérifier arguments, cwd, environnement, flux et deadlines sans lancer de commande hôte.
- Vérifier que l'absence d'autorisation bloque tous les lancements, y compris via l'API.
- Créer un `build.rs` témoin qui tente une écriture hors workspace, une lecture d'un fichier sentinelle et une connexion réseau.
- Tester un descendant qui ignore les signaux, conserve stdout/stderr ouverts, crée un nouveau groupe/session ou se détache.
- Tester timeout et terminaison sous Linux, macOS et Windows séparément.
- Vérifier que CPU, mémoire, processus, disque et réseau sont effectivement bornés par le backend choisi.
- Vérifier que configuration Cargo et variables hôte ne peuvent pas réintroduire un wrapper ou un accès non autorisé.
- Vérifier que l'absence d'une capacité requise produit un refus explicite, jamais un repli vers une exécution moins isolée.

## 14. Limites et non-objectifs

Cet audit ne prouve pas l'absence de vulnérabilités dans Cargo, Rustup, rustc, rustfmt, les noyaux ou les systèmes d'exploitation. Il ne garantit pas la sécurité contre un noyau compromis, un administrateur hostile, une vulnérabilité du backend ou un outil de chaîne d'approvisionnement compromis.

Il ne met en place aucun mécanisme de sécurité et ne modifie aucun comportement runtime. C'est une base factuelle pour concevoir et tester ces mécanismes dans les étapes suivantes.

## 15. Références internes

- `lint/src/main.rs` — CLI et option d'autorisation.
- `lint/src/engine.rs` — `LintRequest`, configuration, orchestration.
- `lint/src/rust.rs` — analyse native, racines Cargo, commandes, capture et terminaison.
- `lint/src/discovery.rs` — découverte et limites de parcours.
- `lint/tests/rust_native.rs` — tests de l'analyse native.
- `lint/tests/rust_engine.rs` — tests autorisant l'exécution Cargo.
- `lint/tests/cli.rs` — lancement de Primo par le banc de tests.
- `lint/docs/lint.md` — contrat utilisateur documenté.
- `lint/docs/lint-security-threat-model.md` — modèle de menace et architecture cible (PR #11).
