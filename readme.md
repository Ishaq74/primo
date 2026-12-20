# Primo

**Modular Development Environment**

> Construire, intégrer, automatiser et réutiliser des capacités logicielles dans un environnement cohérent, extensible et maîtrisable.

## 1. Présentation

Primo est un environnement de développement modulaire dont l'ambition est de réunir les outils, les services, les bibliothèques et les capacités nécessaires à la création, à la maintenance et à l'évolution de projets logiciels.

Le projet vise à développer un écosystème capable de combiner :

- Des composants développés nativement.
- Des bibliothèques et outils existants.
- Des services externes.
- Des automatisations.
- Des interfaces utilisateur.
- Des agents et des intelligences artificielles.
- Des mécanismes communs de configuration, d'intégration et de validation.

Primo ne cherche pas à réimplémenter systématiquement les solutions existantes, ni à simplement les réunir derrière une interface commune.

Il doit être capable de déterminer quand développer une fonctionnalité, quand réutiliser une solution, quand intégrer un service et quand laisser un composant fonctionner indépendamment.

L'objectif est de construire un environnement durable dans lequel les capacités peuvent être utilisées seules, combinées ou intégrées à des workflows plus complexes.

## 2. Vision et positionnement

Primo doit répondre à un problème courant du développement logiciel : la fragmentation des outils, des configurations, des méthodes et des connaissances.

Un développeur doit fréquemment reconstruire des mécanismes déjà développés ailleurs, adapter des outils qui ne communiquent pas naturellement ou maintenir plusieurs environnements techniques sans cohérence globale.

Primo cherche à réduire cette fragmentation sans imposer une uniformisation artificielle.

Son approche repose sur quatre possibilités complémentaires :

- **Coexistence :** des technologies et des approches différentes peuvent fonctionner dans un même environnement sans devoir converger.
- **Interopérabilité :** des composants peuvent communiquer lorsqu'un besoin commun existe.
- **Composition :** plusieurs capacités peuvent être combinées pour réaliser des opérations plus complexes.
- **Autonomie :** chaque composant peut conserver son identité, ses responsabilités et son mode de fonctionnement.

La convergence est une possibilité, pas une obligation.

Primo doit pouvoir accueillir des solutions différentes, y compris lorsqu'elles reposent sur des choix techniques ou des philosophies de conception incompatibles.

Cette diversité ne dispense cependant pas du respect des contrats, de la sécurité et de l'intégrité des composants.

## 3. Objectifs principaux

### 3.1. Centralisation fonctionnelle

Mettre à disposition un ensemble cohérent de capacités techniques sans imposer que tous les composants soient développés ou exécutés de la même manière.

### 3.2. Réutilisation

Éviter de reconstruire les mêmes fonctionnalités dans chaque projet.

Les composants doivent pouvoir être réutilisés dans Primo, dans d'autres applications ou directement par leurs utilisateurs.

### 3.3. Extensibilité

Permettre l'ajout de nouvelles capacités, de nouveaux langages, de nouveaux fournisseurs et de nouveaux services sans nécessiter une refonte générale.

### 3.4. Automatisation

Réduire les tâches répétitives et faciliter la construction de processus automatisés, reproductibles et vérifiables.

### 3.5. Accessibilité

Permettre à différents profils d'utiliser les mêmes capacités avec des niveaux d'accompagnement adaptés.

### 3.6. Maîtrise technique

Favoriser la compréhension, la prévisibilité, la traçabilité et le contrôle des opérations.

### 3.7. Pérennité

Éviter les dépendances excessives, les architectures artificiellement complexes et les choix qui rendent l'évolution difficile.

## 4. Domaines fonctionnels

Les domaines suivants constituent le périmètre fonctionnel envisagé pour Primo.

Ils représentent des responsabilités, pas nécessairement des modules indépendants ni des technologies imposées.

### 4.1. Lint

Analyse et validation de projets logiciels.

Fonctionnalités envisagées :

- Analyse statique.
- Analyse syntaxique.
- Vérification des conventions.
- Détection des erreurs potentielles.
- Détection des incohérences.
- Application de règles personnalisées.
- Analyse de plusieurs langages et formats.
- Suggestions de correction.
- Corrections automatiques contrôlées.
- Rapports structurés et explicatifs.

Le système doit distinguer :

- Les erreurs certaines.
- Les violations de règles explicites.
- Les risques techniques.
- Les incohérences.
- Les conventions.
- Les préférences.
- Les recommandations.

Une préférence ne doit pas être présentée comme une erreur technique.

L'implémentation est isolée dans [`lint/`](lint/README.md), avec son code, ses tests, sa documentation, ses benchmarks et ses cibles de fuzzing. Depuis la racine du dépôt, elle s'exécute avec `cargo run --manifest-path lint/Cargo.toml -- lint`.

### 4.2. Documentation

Gestion et exploitation des connaissances techniques.

Fonctionnalités envisagées :

- Documentation de projet.
- Documentation des composants.
- Génération documentaire.
- Validation des liens et références.
- Vérification de cohérence.
- Documentation des API.
- Gestion des décisions architecturales.
- Aide à la compréhension du code.

La documentation doit rester liée à la réalité de l'implémentation.

### 4.3. Testing

Ensemble des mécanismes de vérification logicielle.

Fonctionnalités envisagées :

- Tests unitaires.
- Tests d'intégration.
- Tests système.
- Tests de non-régression.
- Tests de compatibilité.
- Tests de performance.
- Tests automatisés.
- Gestion des résultats et rapports.

### 4.4. Automation

Automatisation des opérations de développement.

Fonctionnalités envisagées :

- Scripts.
- Commandes.
- Tâches récurrentes.
- Workflows.
- Chaînes de traitement.
- Automatisation de maintenance.
- Exécution contrôlée d'opérations.

### 4.5. UI

Création et intégration d'interfaces utilisateur.

Fonctionnalités envisagées :

- Interfaces graphiques.
- Composants réutilisables.
- Interfaces d'administration.
- Visualisation des résultats.
- Interfaces de configuration.
- Interaction avec les capacités de Primo.

### 4.6. Database

Gestion et intégration des systèmes de données.

Fonctionnalités envisagées :

- Connexions aux bases de données.
- Gestion des requêtes.
- Migrations.
- Modèles de données.
- Validation.
- Transactions.
- Abstraction des accès lorsque pertinente.
- Intégration de différents moteurs.

### 4.7. Messaging et SMTP

Gestion des communications.

Fonctionnalités envisagées :

- Envoi d'emails.
- Intégration SMTP.
- Gestion des modèles de messages.
- Gestion des erreurs.
- Gestion des fournisseurs.
- Notifications.
- Interfaces de communication extensibles.

### 4.8. Agents

Mécanismes destinés aux agents autonomes et aux assistants de développement.

Fonctionnalités envisagées :

- Définitions d'agents.
- Instructions.
- Outils.
- Capacités accessibles.
- Workflows.
- Permissions.
- Gestion du contexte.
- Traçabilité.
- Validation des opérations.

### 4.9. AI

Intégration des technologies d'intelligence artificielle.

Fonctionnalités envisagées :

- Connexion à différents fournisseurs.
- Utilisation de modèles locaux ou distants.
- Interfaces communes lorsque pertinentes.
- Gestion des configurations.
- Gestion des capacités.
- Exploitation de modèles spécialisés.
- Intégration dans les workflows.
- Gestion des erreurs et des limites des fournisseurs.

L'intégration de plusieurs modèles ne doit pas imposer une dépendance à un fournisseur unique.

## 5. Utilisateurs et expériences

Primo doit être exploitable par plusieurs catégories d'utilisateurs.

### Débutants

L'environnement doit faciliter l'apprentissage et la compréhension.

Les outils doivent pouvoir expliquer leurs actions, leurs résultats, les erreurs rencontrées et les concepts nécessaires.

L'utilisateur ne doit pas être obligé de maîtriser toute l'architecture interne pour utiliser une capacité.

### Développeurs expérimentés

Les utilisateurs avancés doivent pouvoir accéder directement aux fonctionnalités, configurer les comportements, composer les composants et contrôler les mécanismes internes.

L'accompagnement ne doit jamais devenir une contrainte.

### Agents et intelligences artificielles

Les agents doivent pouvoir découvrir et exploiter les capacités disponibles au moyen de contrats explicites et de résultats structurés.

Ils doivent pouvoir comprendre :

- Ce qu'une capacité réalise.
- Les paramètres nécessaires.
- Les résultats attendus.
- Les erreurs possibles.
- Les permissions requises.
- Les limites de son utilisation.

Les capacités doivent rester vérifiables indépendamment de l'intelligence artificielle qui les utilise.

## 6. Exigences architecturales

L'architecture de Primo doit satisfaire les exigences suivantes.

### 6.1. Modularité

Les responsabilités doivent être clairement délimitées.

Un composant ne doit pas absorber les responsabilités d'un autre sans justification.

### 6.2. Autonomie

Les composants doivent pouvoir fonctionner indépendamment lorsque leur nature le permet.

L'utilisation d'une capacité ne doit pas imposer le chargement de l'ensemble de Primo.

### 6.3. Interopérabilité

Les communications doivent reposer sur des interfaces explicites, documentées et testables.

### 6.4. Faible couplage

Une modification interne ne doit pas provoquer inutilement des modifications dans l'ensemble de l'écosystème.

### 6.5. Extensibilité

L'ajout d'une capacité ou d'une intégration doit être possible sans compromettre les composants existants.

### 6.6. Substituabilité

Lorsqu'une responsabilité peut être assurée par plusieurs implémentations, l'architecture doit permettre leur remplacement lorsque cela est techniquement pertinent.

### 6.7. Configuration

La configuration doit être compréhensible, prévisible et adaptée au contexte.

Les paramètres communs ne doivent pas empêcher les composants de conserver leurs propres besoins.

### 6.8. Compatibilité

Les interfaces publiques et les formats d'échange doivent évoluer de manière maîtrisée.

### 6.9. Portabilité

La conception doit éviter les dépendances inutiles à un système d'exploitation ou à un environnement particulier.

### 6.10. Simplicité justifiée

La complexité n'est acceptable que lorsqu'elle répond à un besoin réel.

Une abstraction, une couche ou une dépendance doit apporter une valeur identifiable.

## 7. Choix technologiques

### Rust

Rust constitue le langage principal de développement de Primo.

Il sera privilégié pour les composants nécessitant :

- Fiabilité.
- Performance.
- Sécurité mémoire.
- Contrôle des ressources.
- Interfaces système.
- Exécution prévisible.
- Distribution de composants autonomes.

### Technologies complémentaires

D'autres langages et environnements pourront être utilisés lorsqu'ils sont plus adaptés à une responsabilité donnée.

Les choix pourront notamment concerner :

- TypeScript.
- Python.
- PHP.
- SQL.
- Markdown.
- Technologies Web.
- Protocoles et API standards.

Le choix d'une technologie doit être justifié par son utilité, sa maturité, sa maintenabilité et son coût d'intégration.

Rust est une orientation principale, pas une obligation artificielle pour toutes les fonctionnalités.

## 8. Intégration des solutions externes

Primo doit savoir exploiter l'écosystème logiciel existant.

Avant de développer une fonctionnalité, il convient d'étudier :

1. Les solutions existantes.
2. Leur maturité.
3. Leur licence.
4. Leur maintenance.
5. Leurs performances.
6. Leur sécurité.
7. Leurs possibilités d'intégration.
8. Le coût de leur dépendance.
9. Les possibilités de remplacement.

Trois stratégies sont possibles :

- Développer une solution native.
- Intégrer une solution existante.
- Combiner plusieurs solutions.

Le choix doit être effectué en fonction du besoin réel.

Primo ne doit pas réimplémenter un outil simplement pour pouvoir prétendre posséder sa propre implémentation.

Inversement, une dépendance externe ne doit pas être adoptée sans comprendre son fonctionnement et ses conséquences.

## 9. Qualité logicielle

La qualité est une exigence transversale.

Chaque composant doit disposer d'un niveau de validation adapté à ses responsabilités.

Les exigences comprennent :

- Tests unitaires.
- Tests d'intégration.
- Tests de non-régression.
- Validation des entrées.
- Gestion explicite des erreurs.
- Vérification des dépendances.
- Analyse statique.
- Documentation technique.
- Vérification des interfaces.
- Contrôle des comportements inattendus.

Les résultats doivent être exploitables par les développeurs et les outils automatisés.

Les tests ne sont pas une étape facultative ajoutée après le développement : ils font partie de la définition et de l'implémentation des fonctionnalités.

## 10. Sécurité et fiabilité

La sécurité doit être intégrée dès la conception.

Les composants doivent notamment prendre en compte :

- Validation des données entrantes.
- Gestion sécurisée des secrets.
- Permissions minimales.
- Contrôle des accès.
- Isolation des opérations lorsque nécessaire.
- Gestion des erreurs.
- Protection des données.
- Traçabilité des opérations sensibles.
- Vérification des dépendances.
- Limitation des actions automatisées.

Les opérations destructrices ou sensibles doivent faire l'objet de mécanismes de contrôle adaptés.

Aucune automatisation ne doit être considérée comme sûre uniquement parce qu'elle est exécutée par Primo.

## 11. Intelligence artificielle et automatisation maîtrisée

L'intelligence artificielle constitue une capacité d'assistance et d'automatisation, pas une autorité technique incontestable.

Les mécanismes déterministes doivent rester privilégiés pour les opérations qui nécessitent des résultats reproductibles.

L'IA peut notamment :

- Expliquer du code.
- Proposer des corrections.
- Analyser des résultats.
- Aider à construire des workflows.
- Exploiter les capacités disponibles.
- Produire de la documentation.
- Assister les développeurs.

Les résultats produits par l'IA doivent pouvoir être examinés et validés.

Les actions doivent être encadrées par des permissions, des contrats et des mécanismes de contrôle adaptés.

L'objectif est de permettre une collaboration efficace entre humains, outils et intelligences artificielles sans rendre le fonctionnement opaque.

## 12. Documentation et transmission

Chaque composant doit transmettre les connaissances nécessaires à son utilisation et à sa maintenance.

La documentation doit expliquer :

- Son objectif.
- Son fonctionnement.
- Ses responsabilités.
- Ses interfaces.
- Ses dépendances.
- Sa configuration.
- Ses limites.
- Ses erreurs.
- Ses tests.
- Ses conditions d'utilisation.

Les décisions architecturales importantes doivent être documentées avec leurs motivations et leurs compromis.

La documentation doit évoluer avec le code et ne pas devenir une description obsolète du système.

## 13. Méthode de développement

Le développement de Primo suit une méthode commune à chaque composant.

### Étape 1 — Objectif

Définir le problème à résoudre, les utilisateurs concernés, le périmètre et les résultats attendus.

### Étape 2 — Architecture

Déterminer les responsabilités, les interfaces, les dépendances et les interactions.

Justifier les choix et étudier les alternatives pertinentes.

### Étape 3 — Concepts techniques

Étudier les notions nécessaires à la compréhension de l'implémentation.

Pour Rust, cela comprend notamment la propriété, les emprunts, les durées de vie, les types, les traits, les erreurs, les modules et la concurrence lorsque ces notions sont pertinentes.

### Étape 4 — Implémentation

Développer progressivement.

Chaque fichier doit avoir une raison d'exister, une responsabilité identifiable et un fonctionnement compris.

Le code doit être expliqué précisément, fichier par fichier, sans masquer les mécanismes importants.

### Étape 5 — Tests

Définir et exécuter les tests nécessaires.

Vérifier les cas normaux, les cas limites, les erreurs et les régressions.

### Étape 6 — Validation

Analyser les résultats, les erreurs, les limites et les compromis.

Une fonctionnalité n'est pas considérée comme validée simplement parce qu'elle compile.

## 14. Exigences de collaboration et de développement

Les règles suivantes constituent les exigences de travail du projet.

### Compréhension avant implémentation

Aucun code ne doit être introduit sans comprendre son fonctionnement.

Les décisions doivent être expliquées et les mécanismes importants étudiés.

### Dépendances justifiées

Aucune dépendance ne doit être ajoutée sans expliquer :

- Pourquoi elle est nécessaire.
- Ce qu'elle apporte.
- Comment elle fonctionne à notre niveau d'utilisation.
- Quelles alternatives existent.
- Quel coût de maintenance elle implique.

### Fichiers justifiés

Aucun fichier ne doit être créé uniquement pour anticiper une possibilité hypothétique.

Chaque fichier doit correspondre à une responsabilité réelle.

### Architecture maîtrisée

Pas de complexité artificielle pour donner une impression de professionnalisme.

Pas de raccourcis qui compromettent la maintenabilité.

Pas de duplication inutile.

Pas d'abstraction sans justification.

### Documentation obligatoire

Les décisions, les interfaces et les comportements doivent être documentés.

### Tests obligatoires

Les tests font partie intégrante du développement.

### Transparence

Les incertitudes, les limitations et les compromis doivent être signalés.

Une hypothèse ne doit jamais être présentée comme un fait établi.

## 15. Principes de collaboration avec les assistants IA

Les assistants IA participant au développement de Primo doivent respecter les exigences suivantes.

1. Comprendre le contexte du projet avant de proposer des changements.
2. Consulter les fichiers et la documentation pertinents lorsqu'ils sont disponibles.
3. Ne pas inventer des fonctionnalités, des fichiers, des résultats ou des décisions.
4. Ne pas imposer prématurément une architecture.
5. Étudier plusieurs approches lorsque le problème le justifie.
6. Rechercher la solution techniquement la plus adaptée, pas simplement la plus rapide à proposer.
7. Expliquer les choix, les dépendances et les compromis.
8. Signaler les risques et les incertitudes.
9. Préserver les conventions et les décisions validées.
10. Ne pas modifier le périmètre d'une tâche sans le signaler.
11. Ne pas déclarer une opération réussie sans vérification.
12. Fournir des résultats reproductibles et vérifiables.

L'assistant doit agir comme un partenaire technique responsable : analyser, proposer, justifier, vérifier et reconnaître ses erreurs.

Il ne doit pas se limiter à exécuter littéralement des demandes lorsque leur réalisation risque de compromettre les objectifs du projet.

Il doit également être capable de remettre en question ses propres propositions.

## 16. Critères de réussite

Primo doit progressivement devenir un environnement dans lequel :

- Une capacité peut être utilisée sans installer inutilement tout l'écosystème.
- Plusieurs composants peuvent collaborer sans dépendances artificielles.
- Des solutions externes peuvent être intégrées sans perdre leur autonomie.
- Les développeurs peuvent comprendre les outils qu'ils utilisent.
- Les agents IA peuvent exploiter des interfaces explicites et vérifiables.
- Les fonctionnalités peuvent être testées et distribuées indépendamment lorsque cela est pertinent.
- Les configurations peuvent être adaptées aux projets.
- Les composants peuvent évoluer sans déstabiliser inutilement les autres.
- Les connaissances et les solutions peuvent être réutilisées.

La réussite ne se mesure pas au nombre de fonctionnalités, de répertoires ou de dépendances, mais à leur utilité, leur qualité et leur capacité à fonctionner ensemble.

## 17. État du projet

**Statut : phase initiale de conception et de construction.**

Éléments actuellement établis :

- Environnement Rust installé.
- Toolchain stable configurée.
- Compilation de validation réussie sous Windows x86_64 MSVC.
- Orientation générale du projet définie.
- Domaines fonctionnels identifiés.
- Méthode de développement définie.
- Exigences de qualité et de collaboration établies.

Éléments restant à concevoir ou à implémenter :

- Architecture technique générale.
- Modèle de composants.
- Interfaces et contrats.
- Stratégie de configuration.
- Gestion des dépendances.
- Modèle d'intégration des outils externes.
- Première capacité fonctionnelle.
- Infrastructure de tests.
- Processus de validation et de distribution.

Les éléments envisagés ne doivent pas être considérés comme déjà disponibles.

## 18. Licence

À définir.

---

**Primo — Un environnement de développement modulaire, réutilisable et extensible.**
