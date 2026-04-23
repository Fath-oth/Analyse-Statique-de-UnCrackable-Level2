# Analyse Statique de UnCrackable-Level2 (Approche Native)

---

## A) Informations Générales

| Champ | Détail |
|---|---|
| **Titre** | Analyse statique de UnCrackable-Level2 (Approche Native) |
| **APK analysé** | `UnCrackable-Level2.apk` |
| **Référentiel** | OWASP Mobile Security — UnCrackable Apps |
| **Niveau** | Level 2 |
| **Outils utilisés** | JADX GUI, Ghidra, Python 3 |
| **Date d'analyse** | 2025 |
| **Analyste** | FATH Othmane |

### Rôle des outils

- **JADX GUI** : Décompilation du bytecode Dalvik (`.dex`) vers du code Java lisible, analyse de la couche applicative et du pont JNI.
- **Ghidra** : Désassemblage et décompilation de la bibliothèque native `libfoo.so` (architecture ARM/x86), identification des fonctions JNI et des chaînes de caractères obfusquées.
- **Python 3** : Décodage de la séquence hexadécimale extraite et inversion de la chaîne ASCII pour reconstituer le secret en clair.

---

## B) Résumé Exécutif

> **Niveau de risque global : 🔴 CRITIQUE**

L'application Android `UnCrackable-Level2` constitue une évolution directe du niveau 1 dans sa stratégie de dissimulation de la logique de sécurité. Là où le niveau précédent reposait sur une vérification entièrement écrite en Java (facilement décompilable via JADX), ce second niveau **déporte la validation du secret dans une bibliothèque native compilée en C/C++** (`libfoo.so`), chargée dynamiquement via le mécanisme JNI (*Java Native Interface*).

Cette approche vise à compliquer significativement l'ingénierie inverse : le code natif ne se décompile pas en Java lisible, et les outils classiques de décompilation Android deviennent insuffisants. L'analyste doit alors recourir à un désassembleur de binaires bas-niveau tel que **Ghidra**.

Cependant, cette protection demeure **fondamentalement insuffisante** : le secret reste stocké **en clair dans le binaire compilé**, sous une forme simplement inversée et encodée en hexadécimal. Une analyse statique ciblée avec Ghidra, combinée à un décodage trivial en Python, permet de reconstituer le secret en quelques minutes. L'application ne déploie par ailleurs **aucune protection anti-analyse, anti-debug ou anti-tamper**, rendant l'attaque entièrement passive et sans risque de détection.

---

## C) Constats Détaillés

---

### Constat #1 — Utilisation de code natif pour la sécurité (Obfuscation par JNI)

**Sévérité : 🟠 Élevée**  
**CWE : CWE-656 — Reliance on Security Through Obscurity**

#### Description

L'analyse du code Java décompilé via **JADX** révèle l'architecture suivante :

1. La `MainActivity` collecte la saisie utilisateur (le mot de passe) et la transmet à la classe `CodeCheck`.
2. La classe `CodeCheck` **charge dynamiquement** la bibliothèque native via :
   ```java
   System.loadLibrary("foo");
   ```
3. Elle déclare une méthode native dont l'implémentation réelle est dans le binaire C/C++ :
   ```java
   private native boolean bar(String s);
   ```
4. La méthode `bar()` est appelée avec la saisie utilisateur. Si elle retourne `true`, l'accès est accordé.

#### Analyse du pont JNI

La déclaration `native` en Java signifie que la **totalité de la logique de validation** — comparaison de chaîne, gestion du secret, décision d'accès — est implémentée dans `libfoo.so`. Le bytecode Dalvik ne contient aucune logique exploitable directement.

Ce pattern est couramment utilisé pour compliquer l'ingénierie inverse, car :
- JADX et les décompilateurs Java ne peuvent pas analyser le contenu de `.so`.
- L'analyste doit extraire l'APK manuellement (`unzip`), localiser `libfoo.so` dans `lib/<abi>/`, puis l'importer dans Ghidra.

#### Conclusion

Cette architecture **n'est pas une protection réelle**, mais une **obscurcissement par couche supplémentaire**. Elle ralentit l'analyse sans l'empêcher.

---

### Constat #2 — Stockage de secret statique dans le binaire natif

**Sévérité : 🔴 Critique**  
**CWE : CWE-798 — Use of Hard-coded Credentials**

#### Description

L'importation de `libfoo.so` dans **Ghidra** et l'identification de la fonction JNI :

```
Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
```

révèlent que la validation repose sur un appel à **`strncmp`** — une fonction C standard de comparaison de chaînes de caractères — entre l'entrée utilisateur et une valeur secrète stockée statiquement dans le segment de données du binaire.

#### Extraction et décodage du secret

**Étape 1 — Extraction hexadécimale (Ghidra)**

L'analyse du segment `.data` ou `.rodata` dans Ghidra permet d'identifier la séquence hexadécimale suivante, utilisée comme argument de `strncmp` :

```
6873696620656874206c6c6120726f6620736b6e616854
```

**Étape 2 — Conversion Hex → ASCII (Python)**

```python
hex_secret = "6873696620656874206c6c6120726f6620736b6e616854"
ascii_string = bytes.fromhex(hex_secret).decode('ascii')
print(ascii_string)
# Résultat : hsif eht lla rof sknahT
```

**Étape 3 — Inversion de la chaîne**

```python
reversed_string = ascii_string[::-1]
print(reversed_string)
# Résultat : Thanks for all the fish
```

#### Secret final reconstruit

```
Thanks for all the fish
```

#### Analyse de la vulnérabilité

Même dans un binaire compilé en code machine ARM ou x86, **les chaînes de caractères littérales restent présentes en clair** dans les sections de données du fichier ELF. L'encodage hexadécimal et l'inversion de la chaîne constituent une obfuscation triviale qui :

- N'est **pas du chiffrement** (absence de clé, opération réversible sans connaissance secrète).
- Est **entièrement transparente** pour un outil d'analyse statique comme Ghidra.
- Peut être automatiquement détectée par des scripts de recherche de chaînes (`strings`, `binwalk`, Ghidra Search → Strings).

La nature statique du secret — identique pour tous les utilisateurs, toutes les installations, et non lié à aucun contexte d'exécution — en fait une vulnérabilité permanente et non remediable sans mise à jour de l'application.

---

### Constat #3 — Absence de protections anti-analyse (Anti-Ghidra / Anti-Debug)

**Sévérité : 🟠 Élevée**  
**CWE : CWE-693 — Protection Mechanism Failure**

#### Description

L'analyse complète de `libfoo.so` et de la couche Java révèle l'**absence totale** de mécanismes de protection contre l'analyse statique et dynamique :

| Protection | Présente ? | Impact |
|---|---|---|
| Détection de débogueur (`ptrace`, `TracerPid`) | ❌ Non | Analyse dynamique sans entrave |
| Détection d'émulateur (propriétés système) | ❌ Non | Exécution en émulateur AVD possible |
| Vérification d'intégrité de l'APK (signature) | ❌ Non | Repackaging sans détection |
| Vérification root / environnement Frida | ❌ Non | Hooking JNI trivial avec Frida |
| Obfuscation du flux de contrôle (CFG) | ❌ Non | Logique `strncmp` directement lisible dans Ghidra |
| Chiffrement des chaînes (String encryption) | ❌ Non | Secret lisible après décodage trivial |
| Certificate Pinning | ❌ Non | Interception réseau possible |

#### Conséquences

L'absence de ces protections signifie que l'attaque menée dans ce rapport est **entièrement passive** (aucune modification de l'application, aucune exécution requise). Un attaquant peut reconstituer le secret :
- **Sans exécuter l'application**.
- **Sans dispositif physique** (analyse hors-ligne du fichier `.so`).
- **Sans risque de détection** par un quelconque mécanisme de monitoring.

---

## D) Remédiations Recommandées

---

### Recommandation #1 — Obfuscation du code natif (LLVM Obfuscator)

**Priorité : Haute**

Le recours au code natif seul est insuffisant. Il est recommandé d'appliquer des transformations de **protection du flux de contrôle** au niveau du compilateur via des outils tels que :

- **LLVM-Obfuscator** (ollvm) : Applique des passes d'obfuscation (Control Flow Flattening, Bogus Control Flow, Instruction Substitution) directement lors de la compilation C/C++.
- **FOSS alternatives** : Hikari, Pluto-Obfuscator.

Ces techniques complexifient significativement la lecture du code désassemblé dans Ghidra en rendant le graphe de flux de contrôle artificiel et difficile à suivre.

> ⚠️ **Limitation** : L'obfuscation du flux de contrôle ne protège pas les données statiques. Elle doit être combinée avec les recommandations suivantes.

---

### Recommandation #2 — Suppression des secrets statiques des bibliothèques `.so`

**Priorité : Critique**

Un secret stocké en clair dans un binaire — quelle que soit sa forme d'encodage (inversion, base64, XOR avec clé fixe) — est **toujours récupérable** par analyse statique. Les bonnes pratiques recommandent :

- **Ne jamais stocker de secret dans le binaire** : Toute valeur statique est analysable.
- **Vérification par dérivation cryptographique** : Plutôt que de comparer `input == secret`, comparer `hash(input) == stored_hash` (ex : PBKDF2, Argon2). Même si `stored_hash` est extrait, le secret original n'est pas récupérable par simple inversion.
- **Génération du secret côté serveur** : Le secret n'est jamais présent sur le client. La validation se fait via une API sécurisée (HTTPS + Certificate Pinning).
- **Liaison au contexte d'exécution** : Utiliser Android Keystore pour lier des clés cryptographiques à l'appareil, rendant l'extraction hors-ligne sans valeur.

---

### Recommandation #3 — Implémentation de contrôles d'intégrité au runtime

**Priorité : Haute**

Pour détecter et répondre aux tentatives d'analyse dynamique, il est recommandé d'implémenter les protections runtime suivantes :

**a) Détection de débogueur**
```c
// Dans la bibliothèque native, au démarrage JNI_OnLoad
#include <sys/ptrace.h>
if (ptrace(PTRACE_TRACEME, 0, 0, 0) < 0) {
    // Débogueur détecté — terminer ou altérer le comportement
    exit(1);
}
```

**b) Vérification de l'intégrité de l'APK**  
Recalculer le hash SHA-256 du fichier APK au runtime et le comparer à une valeur de référence pour détecter tout repackaging.

**c) Détection de Frida / Hooking**  
Scanner la mémoire pour détecter la présence de bibliothèques d'instrumentation dynamique (`frida-agent.so`, `substrate.so`).

**d) Attestation via Play Integrity API (Google)**  
Utiliser l'API officielle de Google pour obtenir une attestation cryptographique que l'application s'exécute sur un appareil non compromis et avec un APK non modifié.

> ⚠️ **Rappel** : Ces protections élèvent le coût de l'attaque mais ne la rendent pas impossible. Elles doivent s'inscrire dans une **défense en profondeur**, jamais comme unique mécanisme de sécurité.

---

## Synthèse des Risques

| # | Constat | Sévérité | Facilité d'exploitation | Remédiation |
|---|---|---|---|---|
| 1 | Vérification déportée en natif (JNI) | 🟠 Élevée | Moyenne | Obfuscation LLVM |
| 2 | Secret statique dans `libfoo.so` | 🔴 Critique | Faible (triviale) | Validation serveur / dérivation cryptographique |
| 3 | Absence de protections anti-analyse | 🟠 Élevée | Faible (triviale) | Runtime integrity checks |

---

## Conclusion

L'analyse de `UnCrackable-Level2` démontre que le **recours au code natif n'est pas une mesure de sécurité en soi**, mais uniquement une tentative d'obscurcissement. La vulnérabilité fondamentale — stocker un secret statique directement accessible dans le binaire — n'est pas résolue par la compilation en C/C++. Les outils modernes d'analyse de binaires tels que Ghidra permettent d'extraire ce type d'information avec un effort minimal.

Une architecture de sécurité robuste pour une application mobile ne doit jamais reposer sur la confidentialité de son code ou de ses données statiques, mais sur des **primitives cryptographiques éprouvées** et une **validation côté serveur**, hors de portée d'un attaquant ayant accès au binaire.

---

*Rapport généré dans le cadre de l'analyse OWASP UnCrackable Apps — Usage éducatif uniquement.*
