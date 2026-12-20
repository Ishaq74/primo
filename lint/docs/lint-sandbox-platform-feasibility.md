# Primo Lint — Faisabilité des backends sandbox par plateforme

> Issue : #19
> Statut : étude de faisabilité et décision de support ; aucun backend OS n'est implémenté dans cette étape.
> Décision de sécurité : aucune capacité de confinement n'est supposée disponible par défaut. Toute capacité absente, non activée ou non vérifiée entraîne un refus d'exécution dans les profils qui l'exigent.

## 1. Objectif

Décider, pour chaque système d'exploitation ciblé, si Primo peut fournir les garanties demandées par `restricted` et `strict` dans son modèle actuel de CLI. Cette étude distingue les primitives disponibles, les prérequis réels, les contraintes de distribution et les tests nécessaires.

Le contrat commun des capacités, les étapes `requested/available/activated/verified` et les obligations de `ExecutionBroker` sont définis dans [le contrat sandbox](lint-sandbox-contract.md). Cette issue ne duplique pas ce contrat et ne fournit aucun backend.

## 2. Méthode d'évaluation

Chaque capacité doit être associée à un mécanisme natif, à ses prérequis et à un test qui vérifie le comportement effectif. La simple présence d'une API, d'un exécutable ou d'une version de noyau ne suffit pas à déclarer une capacité `Verified`.

Les critères communs sont : confinement filesystem, réseau, arbre de processus, ressources, réduction des privilèges, contrôle de l'environnement et, pour `strict`, filtrage des appels système. Une capacité indisponible sur l'hôte doit provoquer un refus explicite ; aucun profil ne peut être abaissé automatiquement.

## 3. Faisabilité Linux

### Mécanismes

- **Landlock** : mécanisme LSM empilable utilisable par un processus non privilégié pour réduire ses droits filesystem. Il est apparu dans Linux 5.13 et dépend de la configuration du noyau. L'ABI évolue ; le backend doit interroger la version ABI et ne jamais supposer que tous les droits existent. Les versions récentes ajoutent aussi des contrôles réseau et de capacités/espaces de noms.
- **seccomp-BPF** : filtre les appels système et leurs arguments. Pour un processus non privilégié, l'installation d'un filtre requiert généralement `no_new_privs`. Les filtres sont hérités par fork/exec et doivent être testés avec la toolchain Cargo réellement lancée.
- **no_new_privs** : empêche l'acquisition de privilèges supplémentaires via execve, notamment setuid et file capabilities. Il est hérité et ne peut pas être annulé. Il ne remplace ni Landlock ni seccomp.
- **Namespaces** : user, mount et network namespaces peuvent isoler des vues du système, mais leur création peut être désactivée par la configuration du noyau, sysctl ou politique de distribution. L'absence de namespace ne doit pas être masquée par un repli.
- **cgroups v2** : fournissent des contrôles et compteurs de ressources pour un groupe de processus. L'accès à un sous-arbre cgroup délégué n'est pas garanti à un processus utilisateur ordinaire.
- **RLIMIT** : utile comme défense complémentaire, mais ne remplace pas cgroups pour les limites agrégées de l'arbre de processus.

### Décision

**Décision : faisable sous conditions — backend non implémenté.**

Linux est la première cible raisonnable pour un backend `restricted`. Le backend devra détecter à l'exécution Landlock ABI, seccomp, no_new_privs, namespaces et délégation cgroup v2. Il ne pourra annoncer que les capacités réellement installées et vérifiées. Si la politique exige une capacité non disponible, il refusera l'exécution.

Le support `strict` n'est pas déclaré dans cette étape. Il dépendra d'une politique syscall réduite, de limites de ressources fiables et de la suite de conformité complète.

## 4. Faisabilité Windows

### Mécanismes

- **AppContainer** : environnement de faible privilège avec isolation des fichiers, du registre, du réseau et des ressources accessibles. L'accès est accordé explicitement via SID et ACL.
- **Restricted Token** : `CreateRestrictedToken` peut retirer des privilèges, rendre des SID deny-only et ajouter des restricting SIDs. Le processus doit être créé avec ce token.
- **Job Objects** : permettent de gérer un groupe de processus, d'appliquer des limites et de terminer l'arbre. Le processus initial doit être rattaché au Job avant que du code non fiable puisse créer des descendants ; cela implique une séquence de création contrôlée (typiquement processus suspendu, assignation au Job, puis reprise).
- **Réseau** : AppContainer et ses capacités réseau doivent être configurés sans autoriser Internet/Intranet par défaut. Une variable d'environnement ou le mode offline de Cargo ne constitue pas un blocage réseau.

### Décision

**Décision : Faisable sous conditions — étude d'implémentation requise.**

Windows dispose de primitives adaptées. L'implémentation devra utiliser les API natives, vérifier les erreurs de création/assignation et démontrer que le processus ne peut pas s'exécuter avant l'application du token, du Job et de la politique réseau. Le choix d'une crate Windows devra être justifié dans l'issue d'implémentation : API couvertes, versions minimales, maintenance, surface unsafe et alternatives.

La CI Windows actuelle ne constitue pas une preuve de sandbox : elle valide seulement la compilation et les tests fonctionnels du moteur.

## 5. Faisabilité macOS

### Mécanismes

- **App Sandbox** : contrôle kernel des accès filesystem, réseau et ressources via des entitlements attachés à la signature du binaire. Ce modèle est adapté à une application distribuée et signée avec des entitlements définis.
- **sandbox-exec / Seatbelt** : l'outil de ligne de commande est explicitement marqué deprecated. Il ne constitue pas une base acceptable pour une garantie de sécurité durable.
- Les API de confinement arbitraire d'un processus CLI non signé ne fournissent pas, dans le périmètre documenté retenu ici, un contrat public et stable équivalent à Landlock ou AppContainer.

### Décision

**Décision : non retenu pour `restricted`/`strict` dans le modèle CLI actuel.**

Le backend macOS reste indisponible. Nous ne dépendrons pas de `sandbox-exec` déprécié et nous ne prétendrons pas qu'une simple signature ou qu'un profil App Sandbox d'application couvre automatiquement un binaire CLI lancé dans tous les modes de distribution.

Une évolution vers une application macOS signée avec entitlements pourrait être étudiée séparément, mais ce serait un changement de modèle de distribution et de confiance, pas un fallback transparent.

## 6. Matrice de support retenue

| Plateforme | local | restricted | strict |
|---|---|---|---|
| Linux | Disponible, sans sandbox | Candidat après backend + conformité | Non déclaré |
| Windows | Disponible, sans sandbox | Candidat après backend + conformité | Non déclaré |
| macOS | Disponible, sans sandbox | Indisponible dans le modèle CLI actuel | Indisponible |

Cette matrice décrit une décision d'architecture, pas un support déjà livré. Tant que les backends ne sont pas implémentés et testés, Primo doit refuser les profils confinés.

## 7. Décision et suites

1. Issue #18 : backend Linux initial ; Landlock, seccomp/no_new_privs, ressources, terminaison et vérification runtime. Aucun fallback.
2. Issue #19 : étude Windows/macOS avec décision go/no-go, versions minimales, contraintes de distribution et plan CI.
3. Issue #20 : accès workspace par capacités, symlinks/reparse points et TOCTOU.
4. Issue #22 : tests adversariaux par plateforme, y compris les refus d'accès et les tentatives de contournement.
5. Seulement après ces étapes : déclarer explicitement les profils supportés par OS et par configuration.

Aucune dépendance n'est ajoutée par cette étude.

## 8. Références techniques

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
