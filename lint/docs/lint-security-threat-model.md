# Primo Lint — Spécification de sécurité v0.1

## Modèle de menace et principes d'architecture

**Statut :** proposition pour revue  
**Périmètre :** module `lint/`  
**Issue de suivi :** #10  
**Objectif :** définir les garanties de sécurité attendues avant de concevoir le système d'exécution isolée.

---

## 1. Objectif

Primo Lint analyse du code et des fichiers provenant d'un dépôt qui peut être hostile. L'analyse ne doit donc pas supposer que le dépôt est fiable simplement parce que l'utilisateur a demandé de l'analyser.

Le périmètre comprend notamment :

- les fichiers source Rust ;
- les manifestes Cargo et les lockfiles ;
- les dépendances ;
- les scripts de compilation `build.rs` ;
- les macros procédurales ;
- les configurations Cargo ;
- les exécutables et outils externes ;
- les liens symboliques et les chemins manipulés ;
- les fichiers que Primo modifie lors d'une correction automatique.

> Analyser un dépôt ne doit pas impliquer d'exécuter son contenu.

L'exécution est une opération distincte, autorisée explicitement et isolée selon le profil de sécurité choisi.

### 1.1 Objectifs de sécurité

Primo doit chercher à garantir que :

1. L'analyse native ne lance aucun code provenant du dépôt.
2. Le dépôt ne peut pas modifier lui-même la politique de sécurité.
3. Une exécution externe n'est jamais autorisée implicitement.
4. Le réseau est interdit par défaut pour les processus lancés.
5. Les processus externes disposent du minimum de privilèges nécessaire.
6. Les accès au système de fichiers sont limités au périmètre autorisé.
7. Les ressources consommées sont bornées.
8. Une plateforme incapable de fournir les garanties demandées refuse l'opération.
9. Les corrections automatiques ne remplacent pas silencieusement des modifications concurrentes.
10. Les garanties réellement obtenues sont distinguées des garanties simplement demandées.

---

## 2. Modèle de menace

### 2.1 Actifs à protéger

| Actif | Risque à prévenir |
|---|---|
| Fichiers personnels de l'utilisateur | Lecture ou modification non autorisée |
| Identifiants et secrets | Exfiltration ou divulgation |
| Système hôte | Exécution arbitraire et compromission |
| Réseau local et distant | Connexions non autorisées |
| Dépôt analysé | Corruption ou modification inattendue |
| Toolchain Rust | Configuration détournée ou utilisation abusive |
| Dépendances | Exécution de code hostile |
| Ressources système | Épuisement CPU, mémoire, disque ou processus |
| Résultats d'analyse | Faux résultats, injection ou fuite de données |

### 2.2 Acteurs potentiellement hostiles

Le modèle prend en compte :

- un auteur ayant volontairement préparé un dépôt malveillant ;
- une dépendance compromise ou malveillante ;
- un script `build.rs` hostile ;
- une macro procédurale hostile ;
- un outil externe compromis ;
- une configuration Cargo manipulée ;
- un processus local concurrent ;
- un attaquant exploitant une course entre vérification et ouverture d'un fichier ;
- un fichier spécialement construit pour provoquer un épuisement de ressources ou un défaut du parseur.

Le dépôt peut également être malformé, incohérent ou conçu pour provoquer des erreurs.

### 2.3 Frontières de confiance

| Frontière | Règle |
|---|---|
| Utilisateur → Primo | L'utilisateur choisit la politique de sécurité |
| Dépôt → Primo | Le dépôt est une donnée non fiable |
| Configuration du dépôt → politique | Aucun pouvoir de réduction des protections |
| Analyseur → parseur | Entrées non fiables et ressources bornées |
| Primo → processus externe | Passage obligatoire par un composant d'exécution contrôlé |
| Sandbox → système hôte | Isolation vérifiée selon la plateforme |
| Processus externe → réseau | Refus par défaut |
| FixEngine → système de fichiers | Modifications vérifiées et contrôlées |

**La configuration fonctionnelle et la politique de sécurité sont deux choses différentes.**

Le dépôt peut demander de désactiver une règle de lint, modifier sa sévérité ou exclure certains fichiers si la configuration l'autorise.

En revanche, il ne peut pas demander à Primo de :

- désactiver le sandbox ;
- autoriser le réseau ;
- augmenter les privilèges ;
- autoriser l'exécution de Cargo ;
- changer le profil de sécurité ;
- élargir les chemins accessibles.

La politique de sécurité doit être fournie par l'utilisateur ou par un environnement de confiance extérieur au dépôt.

### 2.4 Scénarios d'attaque

#### A. Exécution indirecte de code

Un dépôt contient un script de compilation ou une macro procédurale malveillante.

**Risque :** exécution de code arbitraire lors d'une commande Cargo.

**Protections attendues :**

- l'analyse native ne lance pas Cargo ;
- toute exécution passe par l'Execution Broker ;
- l'autorisation utilisateur et l'isolation sont deux conditions distinctes ;
- les processus enfants héritent des restrictions ;
- l'absence de backend conforme entraîne un refus.

#### B. Détournement de configuration

Un dépôt contient une configuration Cargo qui modifie les registres, les wrappers ou les commandes utilisées.

**Risque :** exécution d'un programme inattendu, accès réseau ou détournement de la toolchain.

**Protections attendues :**

- environnement de processus construit explicitement ;
- configuration Cargo contrôlée ;
- wrappers non hérités implicitement ;
- répertoires Cargo isolés ;
- chemins des exécutables contrôlés ;
- mode hors ligne pour la phase de compilation.

#### C. Exfiltration réseau

Un script tente d'envoyer des fichiers ou des secrets vers un serveur externe.

**Risque :** fuite de données.

**Protections attendues :**

- réseau interdit par défaut ;
- aucune variable d'environnement contenant inutilement des secrets ;
- téléchargement des dépendances séparé de l'exécution de compilation ;
- toute exception réseau passe par une permission explicite et limitée.

#### D. Évasion du périmètre de fichiers

Un dépôt utilise des liens symboliques, des chemins relatifs ou des modifications concurrentes pour atteindre un fichier situé hors du workspace.

**Risque :** lecture ou modification de fichiers de l'hôte.

**Protections attendues :**

- accès relatif à une racine de workspace contrôlée ;
- vérification des composants de chemin ;
- ouverture sans suivre les liens lorsque possible ;
- vérification des objets réellement ouverts ;
- prise en compte des courses entre vérification et ouverture.

Une simple utilisation de `canonicalize()` ne suffit pas à garantir l'absence de TOCTOU : le système de fichiers peut changer entre la vérification et l'utilisation.

#### E. Épuisement des ressources

Un fichier ou un processus consomme excessivement du CPU, de la mémoire, du disque ou des descripteurs.

**Risque :** ralentissement ou indisponibilité de la machine.

**Protections attendues :**

- limites de taille des fichiers ;
- limites du nombre de diagnostics ;
- délais maximaux ;
- limites mémoire et CPU lorsque la plateforme le permet ;
- limites du nombre de processus ;
- limites de sortie standard et d'erreur ;
- arrêt contrôlé de l'arbre de processus.

#### F. Corruption lors d'un autofix

Un autre processus modifie un fichier après son analyse mais avant l'application d'une correction.

**Risque :** écrasement d'une modification utilisateur.

**Protections attendues :**

- planification des modifications avant écriture ;
- vérification de la version du contenu ;
- détection des conflits ;
- préparation des fichiers temporaires ;
- application contrôlée ;
- vérification après modification.

La restauration en cas d'interruption doit être documentée. Une transaction multi-fichiers parfaitement atomique ne peut pas être supposée disponible sur tous les systèmes de fichiers.

---

## 3. Architecture de sécurité proposée

### 3.1 Profils de sécurité

Trois profils sont proposés.

| Profil | Analyse native | Exécution externe | Isolation |
|---|---|---|---|
| `local` | Autorisée | Après accord explicite | Protection limitée, aucune garantie de sandbox |
| `restricted` | Autorisée | Après accord explicite | Backend d'isolation requis |
| `strict` | Autorisée | Après accord explicite | Garanties renforcées et vérifiées, sinon refus |

Ces profils ne sont pas trois niveaux de consentement.

Une permission utilisateur ne constitue pas une isolation. Inversement, la présence d'un sandbox ne constitue pas une autorisation d'exécution.

Il faut donc deux contrôles indépendants :

1. **Permission :** l'utilisateur autorise-t-il cette opération ?
2. **Isolation :** le système peut-il l'exécuter avec les garanties requises ?

Si l'un des deux contrôles échoue, l'exécution n'a pas lieu.

#### Profil `local`

Ce profil privilégie la compatibilité avec l'environnement de développement.

- L'analyse native reste sans exécution du dépôt.
- Cargo reste soumis à un accord explicite.
- L'exécution autorisée peut utiliser l'environnement local.
- Primo avertit clairement que ce profil ne garantit pas l'isolation contre un dépôt hostile.

Ce profil ne doit jamais être présenté comme sûr pour l'exécution de code non fiable.

#### Profil `restricted`

Ce profil impose une isolation avant toute exécution externe.

- L'accès au workspace est limité.
- Le réseau est refusé par défaut.
- Les variables d'environnement sont contrôlées.
- Les ressources sont bornées.
- Les processus enfants sont suivis.
- Si le backend ne peut pas fournir les restrictions demandées, l'exécution est refusée.

#### Profil `strict`

Ce profil exige des garanties renforcées.

- Aucun repli silencieux vers `local`.
- Aucun repli silencieux vers `restricted`.
- Aucun lancement externe sans backend validé.
- Aucun accès réseau implicite.
- Refus lorsque les garanties demandées ne sont pas disponibles.
- Résultat indiquant précisément les garanties obtenues et celles qui manquent.

Le profil `strict` reste indisponible sur une plateforme tant que son backend n'a pas passé les tests de conformité définis.

### 3.2 Composants

L'architecture proposée repose sur six responsabilités.

#### `LintEngine`

Coordonne les analyses et produit le rapport final. Il ne doit pas créer directement des processus ni implémenter les restrictions système.

#### `SecurityPolicy`

Représente les choix de sécurité effectifs :

- profil ;
- autorisation d'exécution ;
- politique réseau ;
- chemins accessibles ;
- limites de ressources ;
- garanties exigées.

La politique est construite à partir d'une source de confiance.

#### `ExecutionBroker`

Point de passage obligatoire pour les opérations externes.

Responsabilités :

- vérifier les permissions ;
- vérifier les capacités disponibles ;
- préparer l'environnement ;
- demander au backend d'isolation de lancer le processus ;
- appliquer les limites ;
- surveiller et arrêter les processus ;
- collecter les résultats.

Aucun analyseur ne doit lancer directement `cargo`, `rustc`, `clippy-driver` ou un autre outil externe.

#### `SandboxBackend`

Interface vers les mécanismes natifs de chaque système.

Responsabilités :

- établir les restrictions ;
- lancer le processus dans cet environnement ;
- exposer les capacités réellement garanties ;
- refuser les configurations impossibles.

Le backend ne doit pas annoncer une garantie simplement parce qu'il a tenté d'activer une option système.

#### `WorkspaceManager`

Responsable de l'accès contrôlé aux fichiers :

- découverte ;
- ouverture ;
- vérification ;
- lecture ;
- préparation des modifications ;
- gestion des chemins et des liens.

Il doit réduire les risques TOCTOU autant que le permettent les API de chaque plateforme.

#### `FixEngine`

Prépare et applique les corrections. Il ne doit pas modifier directement les fichiers pendant la phase d'analyse.

Son fonctionnement repose sur un plan de modifications, une vérification des préconditions et une validation après application.

### 3.3 Organisation du traitement

Le parcours normal proposé est :

1. Charger la politique de sécurité.
2. Découvrir les fichiers sans exécuter le dépôt.
3. Effectuer les analyses natives.
4. Déterminer si une analyse externe apporterait une information supplémentaire.
5. Vérifier la permission utilisateur.
6. Vérifier les garanties du backend.
7. Préparer l'environnement contrôlé.
8. Exécuter uniquement les outils autorisés.
9. Normaliser les résultats.
10. Produire un rapport indiquant le niveau réel de couverture.

L'analyse native doit rester utile même lorsqu'aucune exécution externe n'est autorisée.

---

## 4. Concepts Rust nécessaires

### 4.1 Séparer les données et les capacités

La politique de sécurité ne doit pas être un simple booléen.

Un champ comme `trust_cargo_execution` ne permet pas de représenter les différentes permissions, les garanties attendues ou les capacités disponibles.

Il faut distinguer :

- la demande de l'utilisateur ;
- la politique calculée ;
- les capacités du backend ;
- le résultat effectif de l'opération.

Exemple conceptuel :

```rust
enum SecurityProfile {
    Local,
    Restricted,
    Strict,
}

struct SecurityPolicy {
    profile: SecurityProfile,
    cargo_execution_allowed: bool,
    network_allowed: bool,
}
```

Cet exemple n'est pas encore le modèle définitif. Il montre seulement que la politique devient un objet explicite.

À terme, les permissions et les garanties devront être suffisamment précises pour éviter les combinaisons incohérentes.

### 4.2 Utiliser les types pour empêcher les états invalides

Un processus ne devrait pas pouvoir être lancé avec une politique non vérifiée.

L'architecture devra distinguer un projet de lancement demandé d'un lancement effectivement autorisé.

On peut notamment utiliser des types séparés :

- `ExecutionRequest` ;
- `ValidatedExecution` ;
- `SandboxCapabilities` ;
- `ExecutionResult`.

L'objectif est de rendre difficile l'appel accidentel d'une opération dangereuse.

### 4.3 Traits et implémentations par plateforme

Le backend peut être représenté par un trait Rust.

```rust
trait SandboxBackend {
    fn capabilities(&self) -> SandboxCapabilities;

    fn launch(
        &self,
        request: ValidatedExecution,
    ) -> Result<ExecutionResult, ExecutionError>;
}
```

Ce code est une esquisse d'architecture, pas une API à figer.

Les implémentations Linux, Windows et macOS pourront partager le contrat tout en utilisant des mécanismes différents.

Il faudra éviter de prétendre que des capacités portant le même nom offrent automatiquement le même niveau de protection sur chaque système.

### 4.4 Erreurs explicites

Les erreurs de sécurité doivent être distinguées des erreurs ordinaires d'analyse.

Exemples :

- exécution non autorisée ;
- backend indisponible ;
- garantie non satisfaite ;
- limite de ressources atteinte ;
- processus impossible à arrêter ;
- accès au workspace refusé.

Un refus de sécurité ne doit pas être transformé en simple avertissement qui laisserait croire que l'analyse externe a été effectuée.

---

## 5. Implémentation proposée

### 5.1 Première étape : clarifier les responsabilités existantes

Avant d'ajouter des fichiers, il faut examiner précisément :

- où `trust_cargo_execution` est lu ;
- où la décision d'exécuter Cargo est prise ;
- comment les processus sont construits ;
- comment les variables d'environnement sont transmises ;
- comment les chemins du workspace sont utilisés ;
- comment les résultats partiels sont représentés.

La première modification devra remplacer la décision booléenne par une décision de politique centralisée, sans introduire immédiatement un sandbox incomplet.

### 5.2 Organisation des modules

Organisation cible indicative :

```text
lint/src/
├── engine.rs
├── model.rs
├── discovery.rs
├── security/
│   ├── mod.rs
│   └── policy.rs
├── execution/
│   ├── mod.rs
│   ├── broker.rs
│   └── sandbox/
│       ├── mod.rs
│       ├── linux.rs
│       ├── windows.rs
│       └── macos.rs
└── fix/
    ├── mod.rs
    └── ...
```

Cette arborescence est une cible possible, pas une obligation immédiate. Chaque fichier ne sera créé que lorsqu'une responsabilité suffisamment distincte le justifiera. Il ne faut pas créer trois backends vides simplement pour afficher une architecture multiplateforme.

### 5.3 Exécution Cargo

Le traitement Cargo doit être séparé en phases.

**Phase A — Découverte**

- Lire les manifestes.
- Identifier les dépendances.
- Examiner les lockfiles existants.
- Ne pas exécuter de script de compilation.
- Ne pas lancer de macro procédurale.

**Phase B — Préparation**

- Déterminer les dépendances nécessaires.
- Contrôler les sources de configuration.
- Préparer un environnement Cargo dédié.
- Éviter les variables héritées qui pourraient détourner l'exécution.
- Séparer l'acquisition réseau de l'exécution de compilation.

**Phase C — Autorisation**

- Vérifier l'accord explicite de l'utilisateur.
- Vérifier le profil.
- Vérifier les capacités du backend.
- Refuser si les garanties sont insuffisantes.

**Phase D — Exécution**

- Utiliser un environnement contrôlé.
- Refuser le réseau par défaut.
- Appliquer les limites de ressources.
- Suivre les processus enfants.
- Capturer les sorties dans des limites définies.

L'utilisation de `--offline` est une mesure utile, mais elle ne constitue pas à elle seule un sandbox. Elle ne garantit pas non plus que les autres chemins d'accès du processus soient sûrs.

### 5.4 Backends système

Les mécanismes à étudier sont différents selon les plateformes.

**Linux — pistes à évaluer :**

- namespaces ;
- seccomp ;
- Landlock ;
- cgroups ;
- restrictions des identifiants et des capacités.

Il faudra vérifier les prérequis du noyau et les permissions disponibles.

**Windows — pistes à évaluer :**

- restricted tokens ;
- AppContainer ;
- Job Objects ;
- ACL ;
- restrictions réseau adaptées.

La disponibilité et la combinaison réelle de ces mécanismes devront être validées sur les versions Windows ciblées.

**macOS**

Les mécanismes de confinement disponibles devront être étudiés en tenant compte des contraintes de signature, d'entitlements et des interfaces système maintenues.

Il ne faudra pas baser le profil `strict` sur un mécanisme déprécié ou sur une garantie que macOS ne permet pas de vérifier dans notre contexte de distribution.

**Décision :** aucun backend ne sera déclaré conforme sur la seule base de son existence. Il devra démontrer ses garanties par des tests d'intégration.

### 5.5 Système de fichiers

La découverte actuelle ignore les liens symboliques et trie les entrées, ce qui constitue une bonne base. Cela ne suffit toutefois pas à éliminer les courses entre découverte, vérification et ouverture.

La conception devra privilégier :

- une racine de workspace contrôlée ;
- des accès relatifs à cette racine ;
- des ouvertures sans suivi de liens lorsque possible ;
- une validation des objets effectivement ouverts ;
- une gestion explicite des erreurs de permissions ;
- une détection des changements concurrents.

Il faudra étudier les API propres à chaque plateforme avant de choisir une abstraction commune.

### 5.6 Dépendances

Aucune dépendance de sandbox ne doit être ajoutée à ce stade.

Pour chaque dépendance envisagée, nous devrons documenter :

1. La fonctionnalité exacte qu'elle apporte.
2. Les plateformes supportées.
3. Les garanties qu'elle fournit réellement.
4. Les garanties qu'elle ne fournit pas.
5. Sa maintenance et son historique.
6. Les alternatives natives.
7. Son coût de maintenance pour Primo.

---

## 6. Tests

Les tests de sécurité doivent vérifier des propriétés observables, pas seulement la présence de fonctions dans le code.

### 6.1 Tests de politique

- Le dépôt ne peut pas réduire le profil de sécurité.
- Une configuration de projet ne peut pas autoriser Cargo.
- Une demande d'exécution sans permission est refusée.
- Une permission sans backend conforme est refusée en `restricted` et `strict`.
- `strict` ne bascule jamais automatiquement vers un profil moins protecteur.

### 6.2 Tests d'exécution

- Aucun `build.rs` n'est exécuté pendant l'analyse native.
- Aucune macro procédurale n'est exécutée pendant l'analyse native.
- Les processus enfants sont également restreints.
- Un processus dépassant son délai est arrêté.
- L'arbre de processus est nettoyé après un échec.
- Les sorties trop volumineuses sont limitées.

### 6.3 Tests réseau

- Une tentative de connexion est bloquée dans les profils qui interdisent le réseau.
- Une configuration Cargo ne peut pas contourner cette restriction.
- Une erreur de configuration réseau entraîne un refus, pas un repli permissif.

### 6.4 Tests de fichiers

- Un lien symbolique ne permet pas de sortir du workspace.
- Un changement concurrent de chemin ne provoque pas un accès hors périmètre.
- Les fichiers non autorisés ne sont pas modifiés.
- Un fichier remplacé pendant l'analyse n'est pas écrasé par un autofix.
- Les erreurs d'accès sont rapportées clairement.

### 6.5 Tests de ressources

- Les limites mémoire sont respectées lorsque le backend les annonce.
- Les limites CPU et de durée sont appliquées.
- Le nombre de processus reste borné.
- Les fichiers et sorties volumineux ne provoquent pas d'épuisement non contrôlé.

### 6.6 Tests multiplateformes

Chaque backend devra disposer de tests de conformité propres à sa plateforme.

La matrice CI existante sur Ubuntu, Windows et macOS est un bon point de départ, mais elle ne démontre pas à elle seule l'isolation. Il faudra ajouter des tests qui tentent réellement de violer les restrictions annoncées.

---

## 7. Validation et critères d'acceptation

Une fonctionnalité de sécurité ne sera considérée comme terminée que si ses garanties sont démontrées.

### 7.1 Politique

- Les permissions sont distinctes du profil.
- La politique n'est pas contrôlable par le dépôt.
- Les refus sont explicites.
- Aucun repli permissif n'est possible.

### 7.2 Exécution

- Aucun analyseur ne lance directement un processus externe.
- Toute exécution passe par le broker.
- L'environnement transmis au processus est contrôlé.
- Les processus enfants sont suivis.
- Les limites annoncées sont vérifiées.

### 7.3 Sandbox

- Chaque garantie annoncée correspond à une protection réellement activée.
- Les tests adversariaux passent sur la plateforme concernée.
- L'absence d'une capacité obligatoire provoque un refus.
- Aucun niveau de sécurité n'est annoncé par analogie avec une autre plateforme.

### 7.4 Corrections

- Les conflits sont détectés avant écriture.
- Les modifications utilisateur concurrentes ne sont pas écrasées silencieusement.
- Le comportement en cas d'interruption est documenté et testé.
- Une vérification post-correction est effectuée.

### 7.5 Limites assumées

Primo ne doit pas prétendre être une machine virtuelle ou garantir une protection absolue contre :

- une compromission du noyau ;
- une vulnérabilité du mécanisme de sandbox ;
- une compromission de l'hôte ;
- une toolchain entièrement compromise ;
- une attaque physique ;
- une vulnérabilité inconnue dans un composant système.

Le modèle de menace doit annoncer clairement ces limites.

---

## 8. Ordre de réalisation recommandé

L'ordre recommandé est :

1. **Modèle de menace** — faire valider les actifs, frontières et scénarios.
2. **Politique de sécurité** — remplacer le booléen actuel par une politique explicite.
3. **Séparation des configurations** — empêcher le dépôt de modifier les protections.
4. **Execution Broker** — centraliser toutes les demandes d'exécution.
5. **Contrat SandboxBackend** — décrire les capacités et garanties nécessaires.
6. **Étude des plateformes** — vérifier la faisabilité réelle de chaque backend.
7. **Backend et tests adversariaux** — implémenter une plateforme à la fois.
8. **Filesystem et FixEngine** — renforcer les accès et les modifications.
9. **Documentation utilisateur** — expliquer les profils et leurs limites.

### Décision d'architecture centrale

La priorité n'est pas de faire exécuter Cargo dans un environnement qui semble isolé.

La priorité est de construire une architecture dans laquelle **aucun composant ne peut exécuter du code non fiable en contournant la politique de sécurité**.

C'est cette propriété qui doit guider les prochains choix de conception.
