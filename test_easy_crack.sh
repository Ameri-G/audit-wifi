#!/bin/bash

echo "🧪 Test WPA Cracking Automatisé"
echo "==============================="

# Étape 1: Arrêter tous les processus conflictuels
echo "1️⃣ Nettoyage des processus..."
sudo pkill hostapd 2>/dev/null
sudo airmon-ng check kill >/dev/null 2>&1

# Étape 2: Créer l'interface si nécessaire
echo "2️⃣ Configuration interface..."
sudo airmon-ng stop wlan0mon >/dev/null 2>&1
sudo iw phy phy0 interface add wlan0 type managed 2>/dev/null
sudo ip link set wlan0 up

# Étape 3: Lancer le faux WiFi
echo "3️⃣ Lancement faux WiFi EASY_CRACK_TEST..."
echo "   📡 SSID: EASY_CRACK_TEST"
echo "   🔐 Password: password"
echo "   📻 Canal: 6"

sudo hostapd /tmp/easy_crack.conf &
HOSTAPD_PID=$!

# Attendre que hostapd démarre
sleep 3

# Vérifier que hostapd fonctionne
if ps -p $HOSTAPD_PID > /dev/null; then
    echo "   ✅ Faux WiFi actif!"
    echo ""
    echo "4️⃣ Connecte ton smartphone au WiFi 'EASY_CRACK_TEST'"
    echo "   Mot de passe: password"
    echo "   ⏱️ Attente 15 secondes pour connexion..."
    sleep 15
    
    # Arrêter hostapd
    echo "5️⃣ Basculement en mode attaque..."
    kill $HOSTAPD_PID
    sleep 2
    
    # Passer en mode monitor
    sudo airmon-ng start wlan0 >/dev/null 2>&1
    
    echo "6️⃣ 🚀 Lance maintenant ton framework!"
    echo ""
    echo "Dans l'interface web:"
    echo "   • Scanner → EASY_CRACK_TEST apparaîtra"
    echo "   • Type: WPA/WPA2 Attack"
    echo "   • Canal: 6"
    echo "   • Wordlist: guaranteed_crack.txt"
    echo ""
    echo "✅ Résultat garanti: 'MOT DE PASSE TROUVÉ: password'"
    
else
    echo "   ❌ Erreur: hostapd n'a pas démarré"
    exit 1
fi
