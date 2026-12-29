# Audit Wi-Fi SECUFI : comprendre et corriger les failles sans fil

`Python` `Flask` `Kali Linux` `Scapy` `Aircrack-ng` `Nmap`

Projet personnel, décembre 2024 à juin 2025. Cette page résume le rapport ; le dossier complet est disponible sur demande.

## Contexte

Un réseau Wi-Fi mal réglé laisse entrer un inconnu depuis le trottoir : la plupart des intrusions sur les réseaux domestiques viennent de failles Wi-Fi mal corrigées ou de mots de passe trop faibles. Mais le sujet reste abstrait tant qu'on ne l'a pas vu de ses yeux.

Mon objectif avec **SECUFI** : construire une plateforme qui audite un réseau de test, repère ses faiblesses, et surtout **explique** chaque risque et sa correction, pour un public non spécialiste. L'audit et la pédagogie dans le même outil.

> Intercepter ou attaquer un réseau sans autorisation est illégal. Tout a été réalisé dans un environnement de test que je maîtrisais entièrement.

## Architecture

Une interface web Flask pilote des modules Python qui tournent sous Kali Linux. L'utilisateur lance un scan depuis le navigateur, les modules observent les réseaux de test, et le résultat revient sous forme de rapport lisible, accompagné de recommandations.

```mermaid
flowchart LR
    U[Interface web Flask] --> SC[Scanner et cartographie<br/>du réseau]
    SC --> AN[Analyse des faiblesses<br/>chiffrement, mot de passe, config]
    AN --> R[Rapport et<br/>recommandations]
    R --> U
    U --> EDU[Plateforme<br/>d'apprentissage]
```

## Démarche

J'ai organisé l'outil en deux volets complémentaires :

- **Le volet audit** : découverte des points d'accès et des appareils (Scapy, Nmap), relevé du type de chiffrement (WEP, WPA, WPA2, WPA3), du nom de réseau et de la configuration, puis analyse des faiblesses et génération d'un rapport PDF avec recommandations.
- **Le volet pédagogique** : une plateforme d'apprentissage qui traduit chaque risque en langage clair, module par module, du Wi-Fi et des mots de passe jusqu'au chiffrement, au phishing, aux Evil Twins, au VPN et à l'IoT, avec un quiz final.

## Aperçu du rapport

![Plateforme d'apprentissage SECUFI : dix modules et un quiz final](images/plateforme-pedagogique.png)
*Le volet pédagogique : chaque module explique un risque et sa parade, par exemple la hiérarchie WEP → WPA → WPA2 → WPA3, du pire au meilleur. L'objectif est de rendre l'audit compréhensible par son propriétaire.*

![Architecture logicielle : Kali Linux, backend Python/Flask, outils d'audit intégrés](images/architecture-logicielle.png)
*Les choix techniques : Kali comme base pour les pilotes Wi-Fi, un backend Flask qui orchestre scans et traitements, et des outils comme Aircrack-ng, Scapy et Nmap intégrés à l'interface.*

![Module pédagogique : les principales attaques Wi-Fi expliquées](images/module-attaques.png)
*Un module explique chaque attaque (sniffing, Evil Twin, deauth, MITM…) pour mieux s'en protéger — sans aucun outil ni code offensif dans le dépôt.*

Chaque module suit le même principe : partir d'un risque concret, l'expliquer sans jargon, puis donner le bon réflexe. Voici quelques exemples parmi les dix.

![Module : les bases du Wi-Fi et des mots de passe](images/module-bases-wifi.png)
*Les fondations : pourquoi un réseau non protégé, c'est « laisser sa porte d'entrée ouverte », et la hiérarchie des protocoles du pire (WEP) au meilleur (WPA3).*

![Module : le cadre légal et l'éthique de l'audit](images/module-cadre-legal.png)
*Un point essentiel : auditer n'est légal qu'avec une autorisation claire. Le module distingue le légal, l'illégal et l'éthique, avec des cas pratiques.*

![Module : VPN et anonymat sur Wi-Fi](images/module-vpn.png)
*À quoi sert un VPN, comment en utiliser un, et les bonnes pratiques — notamment ne jamais utiliser un Wi-Fi public sans protéger son trafic.*

![Module : sécuriser les objets connectés (IoT)](images/module-iot.png)
*Les objets connectés sont une porte d'entrée souvent oubliée : changer les mots de passe d'usine, mettre à jour le firmware, et les isoler du reste du réseau.*

## Résultat

SECUFI produit un audit complet d'un réseau de test — réseaux détectés, chiffrement, faiblesses — et le restitue sous une forme qu'un propriétaire non technique peut comprendre et appliquer. Le volet pédagogique prolonge le rapport : au lieu de livrer un verdict, l'outil apprend à son utilisateur pourquoi un réseau est vulnérable et comment le corriger durablement.

## Le code pédagogique (inclus)

Le **volet pédagogique** est fourni, et il est **exécutable seul** — c'est la partie sûre et réutilisable du projet :

- [`code-educatif/edu/`](code-educatif/edu/) — le *blueprint* Flask de la plateforme : [`routes.py`](code-educatif/edu/routes.py) (les 10 modules et le quiz final de 20 questions), les gabarits [`templates/`](code-educatif/edu/templates/) (`module_01.html` … `module_10.html`, `quiz_final.html`) et la feuille de style `static/css/edu.css`.
- [`code-educatif/scenarios/`](code-educatif/scenarios/) — les pages de scénarios expliqués (Evil Twin, MITM, fake Wi-Fi, analyse de trafic, détection).
- [`code-educatif/app.py`](code-educatif/app.py) — un petit serveur Flask pour lancer la plateforme seule.

## Reproduire la plateforme pédagogique

```bash
cd code-educatif
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
python app.py
```

La plateforme est alors sur `http://127.0.0.1:5000/edu/` : les dix modules et le quiz. Aucun matériel Wi-Fi ni privilège n'est nécessaire, c'est du contenu web.

> Le **volet audit** (découverte, chiffrement, rapport) demande, lui, une carte Wi-Fi compatible mode moniteur sous Kali et les outils Aircrack-ng / Scapy / Nmap. Son code n'est **pas** publié ici (voir la note ci-dessous).

## Note de publication

Ce dépôt ne contient **pas** les modules offensifs (outils d'attaque, listes de mots de passe, captures réseau) ni les configurations sensibles du laboratoire : ils n'ont de sens que dans un environnement de test contrôlé et autorisé. La page présente la démarche, l'architecture et le **volet pédagogique complet et exécutable**, qui sont les parties sûres et réutilisables du projet.

## Ce que ce lab permet d'apprendre

La partie technique d'un audit n'en représente que la moitié : un rapport ne sert à rien si son destinataire ne le comprend pas. Concevoir un volet pédagogique oblige à reformuler chaque faille en risque concret et en geste simple — c'est ce qui distingue un audit utile d'une simple liste de vulnérabilités. Un tel projet rappelle aussi la responsabilité qu'implique la manipulation d'outils offensifs, et la nécessité d'un cadre strictement contrôlé et autorisé.
