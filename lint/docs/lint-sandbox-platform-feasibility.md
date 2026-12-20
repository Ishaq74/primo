# Primo Lint — Contrat SandboxBackend et faisabilité par plateforme

> Issue : #17
> Statut : contrat et étude de faisabilité ; aucun backend OS n'est implémenté dans cette étape.
> Décision de sécurité : aucune capacité de confinement n'est supposée disponible par défaut. Toute capacité absente, non activée ou non vérifiée entraîne un refus d'exécution dans les profils qui l'exigent.

## 1. Objectif

Définir un vocabulaire commun entre SecurityPolicy, ExecutionBroker et les backends spécifiques à Linux, Windows et macOS. Le modèle doit empêcher qu'une simple détection d'API ou de version de noyau soit présentée comme une isolation effective.

Cette étape ne doit pas introduire de faux sentiment de sécurité : le backend actuellement utilisé ne revendique que le contrôle d'environnement déjà assuré par Primo. Les profils `restricted` et `strict` restent donc refusés.

## 2. Contrat de capacités

### États distincts

Chaque évaluation contient quatre éléments indépendants :

| Élément | Signification | Ce qu'il ne signifie pas |
|---|---|---|
| `requested` | Capacités exigées par le profil et la politique | Une capacité disponible sur l'hôte |
| `available` | Le système et le backend peuvent fournir cette capacité pour la configuration demandée | Que les restrictions sont déjà appliquées |
| `activated` | Le backend a préparé/activé le mécanisme pour cette exécution | Que son application a été vérifiée |
| `verified` | Le backend dispose d'une preuve que la restriction sera en vigueur avant l'exécution du code du dépôt | Une garantie contre une compromission du noyau ou du backend |

Invariant vérifié par le type :

```text
verified ⊆ activated ⊆ available
```

Le backend doit également fournir une identité lorsqu'il revendique une capacité OS. Le backend sans isolation ne revendique que `environment_control`, fourni par l'allowlist d'environnement du broker.

### Vocabulaire minimal

- `network_isolation` : blocage réseau effectif au niveau OS, pas seulement `CARGO_NET_OFFLINE`.
- `filesystem_isolation` : accès limité aux chemins explicitement autorisés ; les chemins hors workspace sont refusés.
- `process_tree_containment` : descendants rattachés, limités et terminables ensemble.
- `resource_limits` : limites OS effectives sur le temps, CPU, mémoire, processus et stockage selon le profil.
- `environment_control` : environnement enfant construit par Primo, sans héritage implicite des credentials, proxies, wrappers et flags de l'hôte.
- `privilege_reduction` : impossibilité pour l'enfant d'obtenir des privilèges supplémentaires et réduction des droits effectifs.
- `syscall_filter` : filtrage des appels système, exigé par `strict`.
- `verified_backend` : identité du backend et vérification de la politique complète pour l'exécution demandée.

### Autorisation et lancement

1. SecurityPolicy calcule les exigences à partir du profil.
2. Le backend évalue ces exigences et retourne un SandboxAssessment.
3. L'évaluation doit correspondre exactement aux exigences demandées.
4. L'évaluation doit être cohérente : une capacité vérifiée doit aussi être activée et disponible.
5. SecurityPolicy n'émet ExecutionDecision que si toutes les capacités requises sont vérifiées.
6. ExecutionBroker n'accepte qu'un ExecutionDecision construit par SecurityPolicy.
7. Le backend de lancement devra installer les restrictions avant le premier `exec` du programme non fiable. Toute erreur d'installation doit empêcher le programme cible de démarrer.

Un simple appel de détection (par exemple « Landlock existe » ou « Job Objects disponibles ») ne peut jamais marquer une capacité comme vérifiée. Le backend doit valider la configuration précise, les chemins, les limites et le comportement de refus. Les tests de conformité adversariaux de l'issue #22 restent obligatoires avant d'annoncer le support d'un profil.

## 3. Exigences par profil

| Capacité | local | restricted | strict |
|---|---:|---:|---:|
| Environnement contrôlé par Primo | Oui | Oui | Oui |
| Réseau refusé par l'OS | Si demandé | Oui | Oui |
| Filesystem limité au workspace | Non | Oui | Oui |
| Process tree contrôlé | Non | Oui | Oui |
| Limites OS de ressources | Non | Oui | Oui |
| Réduction des privilèges | Non | Oui | Oui |
| Filtrage syscall | Non | Non | Oui |
| Backend vérifié | Non | Oui | Oui |

Le profil `local` reste explicitement non isolé. Il nécessite le consentement avant les commandes Cargo et ne doit pas être présenté comme sûr pour un dépôt hostile.

Le profil `restricted` exige une isolation OS complète pour les capacités listées. Le profil `strict` exige en plus un filtrage syscall et une preuve de conformité plus forte. Aucun profil ne peut être abaissé automatiquement si une capacité manque.

## 4. Faisabilité Linux

### Mécanismes

- **Landlock** : mécanisme LSM empilable utilisable par un processus non privilégié pour réduire ses droits filesystem. Il est apparu dans Linux 5.13 et dépend de la configuration du noyau. L'ABI évolue ; le backend doit interroger la version ABI et ne jamais supposer que tous les droits existent. Les versions récentes ajoutent aussi des contrôles réseau et de capacités/espaces de noms.
- **seccomp-BPF** : filtre les appels système et leurs arguments. Pour un processus non privilégié, l'installation d'un filtre requiert généralement `no_new_privs`. Les filtres sont hérités par fork/exec et doivent être testés avec la toolchain Cargo réellement lancée.
- **no_new_privs** : empêche l'acquisition de privilèges supplémentaires via execve, notamment setuid et file capabilities. Il est hérité et ne peut pas être annulé. Il ne remplace ni Landlock ni seccomp.
- **Namespaces** : user, mount et network namespaces peuvent isoler des vues du système, mais leur création peut être désactivée par la configuration du noyau, sysctl ou politique de distribution. L'absence de namespace ne doit pas être masquée par un repli.
- **cgroups v2** : fournissent des contrôles et compteurs de ressources pour un groupe de processus. L'accès à un sous-arbre cgroup délégué n'est pas garanti à un processus utilisateur ordinaire.
- **RLIMIT** : utile comme défense complémentaire, mais ne remplace pas cgroups pour les limites agrégées de l'arbre de processus.

### Décision

<badge color="warning">Faisable sous conditions — backend non implémenté</badge>

Linux est la première cible raisonnable pour un backend `restricted`. Le backend devra détecter à l'exécution Landlock ABI, seccomp, no_new_privs, namespaces et délégation cgroup v2. Il ne pourra annoncer que les capacités réellement installées et vérifiées. Si la politique exige une capacité non disponible, il refusera l'exécution.

Le support `strict` n'est pas déclaré dans cette étape. Il dépendra d'une politique syscall réduite, de limites de ressources fiables et de la suite de conformité complète.

## 5. Faisabilité Windows

### Mécanismes

- **AppContainer** : environnement de faible privilège avec isolation des fichiers, du registre, du réseau et des ressources accessibles. L'accès est accordé explicitement via SID et ACL.
- **Restricted Token** : `CreateRestrictedToken` peut retirer des privilèges, rendre des SID deny-only et ajouter des restricting SIDs. Le processus doit être créé avec ce token.
- **Job Objects** : permettent de gérer un groupe de processus, d'appliquer des limites et de terminer l'arbre. Le processus initial doit être rattaché au Job avant que du code non fiable puisse créer des descendants ; cela implique une séquence de création contrôlée (typiquement processus suspendu, assignation au Job, puis reprise).
- **Réseau** : AppContainer et ses capacités réseau doivent être configurés sans autoriser Internet/Intranet par défaut. Une variable d'environnement ou le mode offline de Cargo ne constitue pas un blocage réseau.

### Décision

<badge color="warning">Faisable sous conditions — étude d'implémentation requise</badge>

Windows dispose de primitives adaptées. L'implémentation devra utiliser les API natives, vérifier les erreurs de création/assignation et démontrer que le processus ne peut pas s'exécuter avant l'application du token, du Job et de la politique réseau. Le choix d'une crate Windows devra être justifié dans l'issue d'implémentation : API couvertes, versions minimales, maintenance, surface unsafe et alternatives.

La CI Windows actuelle ne constitue pas une preuve de sandbox : elle valide seulement la compilation et les tests fonctionnels du moteur.

## 6. Faisabilité macOS

### Mécanismes

- **App Sandbox** : contrôle kernel des accès filesystem, réseau et ressources via des entitlements attachés à la signature du binaire. Ce modèle est adapté à une application distribuée et signée avec des entitlements définis.
- **sandbox-exec / Seatbelt** : l'outil de ligne de commande est explicitement marqué deprecated. Il ne constitue pas une base acceptable pour une garantie de sécurité durable.
- Les API de confinement arbitraire d'un processus CLI non signé ne fournissent pas, dans le périmètre documenté retenu ici, un contrat public et stable équivalent à Landlock ou AppContainer.

### Décision

<badge color="danger">Non retenu pour restricted/strict dans le modèle CLI actuel</badge>

Le backend macOS reste indisponible. Nous ne dépendrons pas de `sandbox-exec` déprécié et nous ne prétendrons pas qu'une simple signature ou qu'un profil App Sandbox d'application couvre automatiquement un binaire CLI lancé dans tous les modes de distribution.

Une évolution vers une application macOS signée avec entitlements pourrait être étudiée séparément, mais ce serait un changement de modèle de distribution et de confiance, pas un fallback transparent.

## 7. Matrice de support retenue

| Plateforme | local | restricted | strict |
|---|---|---|---|
| Linux | Disponible, sans sandbox | Candidat après backend + conformité | Non déclaré |
| Windows | Disponible, sans sandbox | Candidat après backend + conformité | Non déclaré |
| macOS | Disponible, sans sandbox | Indisponible dans le modèle CLI actuel | Indisponible |

Cette matrice décrit une décision d'architecture, pas un support déjà livré. Tant que les backends ne sont pas implémentés et testés, Primo doit refuser les profils confinés.

## 8. Plan de réalisation

1. Issue #18 : backend Linux initial ; Landlock, seccomp/no_new_privs, ressources, terminaison et vérification runtime. Aucun fallback.
2. Issue #19 : étude Windows/macOS avec décision go/no-go, versions minimales, contraintes de distribution et plan CI.
3. Issue #20 : accès workspace par capacités, symlinks/reparse points et TOCTOU.
4. Issue #22 : tests adversariaux par plateforme, y compris les refus d'accès et les tentatives de contournement.
5. Seulement après ces étapes : déclarer explicitement les profils supportés par OS et par configuration.

Aucune dépendance n'est ajoutée par cette étude.

## 9. Références techniques

### Linux
- [Landlock — Linux Kernel documentation](https://docs.kernel.org/userspace-api/landlock.html)
- [Landlock kernel support and ABI notes](https://docs.kernel.org/6.0/userspace-api/landlock.html)
- [Seccomp BPF — Linux Kernel documentation](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html)
- [No New Privileges — Linux Kernel documentation](https://docs.kernel.org/userspace-api/no_new_privs.html)
- [cgroup v2 — Linux Kernel documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [Namespaces — man-pages](https://man7.org/linux/man-pages/man7/namespaces.7.html)

### Windows
- [Launch an AppContainer](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)
- [AppContainer isolation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation)
- [Restricted Tokens](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects)

### macOS
- [Configuring the macOS App Sandbox](https://developer.apple.com/documentation/xcode/configuring-the-macos-app-sandbox)
- [App Sandbox](https://developer.apple.com/documentation/security/app-sandbox)
- [sandbox-exec manual — deprecated](https://manp.gs/mac/1/sandbox-exec)
