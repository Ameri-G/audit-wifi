# Audit Wi-Fi SECUFI : comprendre et corriger les failles sans fil

`Python` `Flask` `Kali Linux` `Scapy` `Aircrack-ng` `Reaver` `Nmap`

Projet personnel, décembre 2024 à juin 2025.

> ### Avertissement légal
> Ce dépôt contient des outils d'audit Wi-Fi offensifs. Scanner, intercepter ou attaquer un réseau sans autorisation écrite est **illégal**. Ce code a été conçu et utilisé dans un **laboratoire de test isolé**, sur du matériel dont j'étais entièrement propriétaire. Ne l'utilisez que sur un réseau que vous possédez ou pour lequel vous disposez d'une autorisation explicite.

## Contexte

Un réseau Wi-Fi mal réglé laisse entrer un inconnu depuis le trottoir : la plupart des intrusions sur les réseaux domestiques viennent de failles Wi-Fi mal corrigées ou de mots de passe trop faibles. Mais le sujet reste abstrait tant qu'on ne l'a pas vu de ses yeux.

Mon objectif avec **SECUFI** : construire une plateforme qui audite un réseau de test, repère ses faiblesses, et surtout **explique** chaque risque et sa correction, pour un public non spécialiste. L'audit et la pédagogie dans le même outil.

## Architecture

Une interface web Flask pilote des modules Python qui tournent sous Kali Linux. L'utilisateur lance un scan depuis le navigateur, les modules observent les réseaux de test, et le résultat revient sous forme de rapport lisible, accompagné de recommandations.

```mermaid
flowchart LR
    U[Interface web Flask] --> SC[Scan et cartographie]
    SC --> AT[Modules d'attaque<br/>WEP, WPA, WPS, DoS, MITM]
    AT --> AN[Analyse des faiblesses]
    AN --> R[Rapport PDF et<br/>recommandations]
    R --> U
    U --> EDU[Plateforme<br/>d'apprentissage]
```

L'application s'appuie sur des outils publics et reconnus (Aircrack-ng, Reaver, Scapy, Nmap) : chaque module Python est une surcouche qui orchestre ces outils, enregistre le déroulé et présente le résultat dans l'interface.

## Structure du dépôt

```
code/
  app.py                     Application Flask principale (interface + API)
  requirements.txt           Dépendances Python
  config/
    settings.py              Interfaces réseau, chemins des outils, réseaux autorisés
    hostapd_evil.conf.example Exemple de conf point d'accès (laboratoire)
    dnsmasq_evil.conf.example Exemple de conf DHCP/DNS (laboratoire)
    wordlists/               Petites listes de test (génériques)
  core/
    attacks/                 Modules d'attaque : WEP, WPA, WPS, DoS, MITM, scan de ports
    scanner/                 Scan et cartographie du réseau
    utils/                   Journalisation, mode moniteur, génération du rapport PDF
  labs/                      Scénarios web expliqués (Evil Twin, MITM, fake Wi-Fi, détection)
  modules/edu/               Plateforme pédagogique : 10 modules + quiz final
  templates/                 Interface principale
images/                      Captures d'écran de la plateforme
```

## Les deux volets

- **Le volet audit** (`code/core/`) : découverte des points d'accès et des appareils (Scapy, Nmap), relevé du type de chiffrement (WEP, WPA, WPA2, WPA3), puis modules d'attaque qui éprouvent chaque faiblesse dans le laboratoire (cassage WEP, capture de handshake WPA, Pixie Dust WPS, déauthentification, MITM, scan de ports). Le résultat est consolidé dans un rapport PDF avec recommandations.
- **Le volet pédagogique** (`code/modules/edu/`) : une plateforme d'apprentissage qui traduit chaque risque en langage clair, module par module, du Wi-Fi et des mots de passe jusqu'au chiffrement, au phishing, aux Evil Twins, au VPN et à l'IoT, avec un quiz final de 20 questions.

## Aperçu

![Plateforme d'apprentissage SECUFI : dix modules et un quiz final](images/plateforme-pedagogique.png)
*Le volet pédagogique : chaque module explique un risque et sa parade, par exemple la hiérarchie WEP vers WPA, WPA2 puis WPA3, du pire au meilleur. L'objectif est de rendre l'audit compréhensible par son propriétaire.*

![Architecture logicielle : Kali Linux, backend Python/Flask, outils d'audit intégrés](images/architecture-logicielle.png)
*Les choix techniques : Kali comme base pour les pilotes Wi-Fi, un backend Flask qui orchestre scans et traitements, et des outils comme Aircrack-ng, Scapy et Nmap intégrés à l'interface.*

![Module pédagogique : les principales attaques Wi-Fi expliquées](images/module-attaques.png)
*Un module explique chaque attaque (sniffing, Evil Twin, deauth, MITM) pour mieux s'en protéger.*

![Module : les bases du Wi-Fi et des mots de passe](images/module-bases-wifi.png)
*Les fondations : pourquoi un réseau non protégé revient à laisser sa porte d'entrée ouverte, et la hiérarchie des protocoles du pire (WEP) au meilleur (WPA3).*

![Module : le cadre légal et l'éthique de l'audit](images/module-cadre-legal.png)
*Un point essentiel : auditer n'est légal qu'avec une autorisation claire. Le module distingue le légal, l'illégal et l'éthique, avec des cas pratiques.*

![Module : VPN et anonymat sur Wi-Fi](images/module-vpn.png)
*À quoi sert un VPN, comment en utiliser un, et les bonnes pratiques, notamment ne jamais utiliser un Wi-Fi public sans protéger son trafic.*

![Module : sécuriser les objets connectés (IoT)](images/module-iot.png)
*Les objets connectés sont une porte d'entrée souvent oubliée : changer les mots de passe d'usine, mettre à jour le firmware, et les isoler du reste du réseau.*

## Reproduire ce lab

### Ce qu'il vous faut

- Une machine sous **Kali Linux** (ou une VM Kali), car les pilotes et les outils Wi-Fi y sont déjà présents.
- Une **carte Wi-Fi compatible mode moniteur et injection** (par exemple une carte à base de chipset Atheros AR9271 ou Ralink RT3070).
- Un **réseau de test que vous possédez** : votre propre box ou un petit point d'accès dédié, isolé de tout réseau réel.
- Python 3.11 ou plus récent.

### 1. Récupérer le code et installer les dépendances

```bash
cd code
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
```

Les outils système (aircrack-ng, reaver, hostapd, dnsmasq, nmap) s'installent avec la distribution :

```bash
sudo apt update && sudo apt install -y aircrack-ng reaver hostapd dnsmasq nmap
```

### 2. Passer la carte Wi-Fi en mode moniteur

```bash
sudo airmon-ng start wlan0
# la carte devient wlan0mon
```

Vérifiez dans `config/settings.py` que `MONITOR_INTERFACE` et `MANAGED_INTERFACE` correspondent à vos interfaces. Le champ `ALLOWED_NETWORKS` limite les cibles aux plages de test ; gardez-le restreint à votre laboratoire.

### 3. Lancer l'application

```bash
sudo python app.py
```

L'interface est alors disponible sur `http://127.0.0.1:5000/`. Les privilèges root sont nécessaires pour piloter la carte Wi-Fi. Depuis le navigateur vous pouvez lancer un scan, puis, **sur un réseau de test vous appartenant**, éprouver chaque faiblesse et générer le rapport.

### 4. La plateforme pédagogique seule (sans matériel)

Le volet pédagogique est accessible sur `http://127.0.0.1:5000/edu/` une fois l'application lancée. Il ne demande ni carte Wi-Fi ni privilège : c'est du contenu web (dix modules et le quiz), utile pour réviser ou présenter le sujet.

### Listes de mots de passe

Le dépôt ne contient que de **petites listes de test génériques** (`config/wordlists/`), suffisantes pour démontrer un cassage sur un mot de passe volontairement faible. Pour un test plus réaliste, la liste publique **rockyou.txt** (environ 130 Mo) n'est pas incluse ici ; sous Kali elle se trouve dans `/usr/share/wordlists/rockyou.txt.gz` (à décompresser avec `gunzip`).

## Ce que ce dépôt contient, et ce qu'il ne contient pas

**Inclus** : l'application Flask complète, les modules d'attaque (WEP, WPA, WPS, DoS, MITM, scan de ports), le scanner, la génération de rapport, les scénarios web et la plateforme pédagogique complète.

**Volontairement retiré** pour des raisons de confidentialité et de sécurité :

- Les **journaux et résultats d'exécution** (`logs/`, fichiers `attacks.json`, `WEP_*.json`, `WPA_*.json`) : ils contenaient de vraies adresses MAC de réseaux voisins et des clés récupérées pendant mes tests.
- Les **adresses MAC et noms de réseaux réels** qui figuraient en dur dans quelques modules ont été remplacés par des valeurs d'exemple de laboratoire.
- **rockyou.txt** (liste publique volumineuse), les **captures réseau** et les brouillons de développement.

Aucune donnée personnelle (nom, e-mail, adresse IP ou réseau réel) ne figure dans ce dépôt.

## Ce que ce lab permet d'apprendre

La partie technique d'un audit n'en représente que la moitié : un rapport ne sert à rien si son destinataire ne le comprend pas. Concevoir un volet pédagogique oblige à reformuler chaque faille en risque concret et en geste simple, c'est ce qui distingue un audit utile d'une simple liste de vulnérabilités. Un tel projet rappelle aussi la responsabilité qu'implique la manipulation d'outils offensifs, et la nécessité d'un cadre strictement contrôlé et autorisé.
