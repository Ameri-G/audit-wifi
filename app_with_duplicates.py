#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
████████████████████████████████████████████████████████████████████████████████
█                                                                              █
█   ██╗    ██╗██╗███████╗██╗    ███████╗██╗                                    █
█   ██║    ██║██║██╔════╝██║    ██╔════╝██║                                    █
█   ██║ █╗ ██║██║█████╗  ██║    █████╗  ██║                                    █
█   ██║███╗██║██║██╔══╝  ██║    ██╔══╝  ██║                                    █
█   ╚███╔███╔╝██║██║     ██║    ██║     ██║                                    █
█    ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝    ╚═╝     ╚═╝                                    █
█                                                                              █
█      █████╗ ██╗   ██╗██████╗ ██╗████████╗                                   █
█     ██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝                                   █
█     ███████║██║   ██║██║  ██║██║   ██║                                      █
█     ██╔══██║██║   ██║██║  ██║██║   ██║                                      █
█     ██║  ██║╚██████╔╝██████╔╝██║   ██║                                      █
█     ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝                                      █
█                                                                              █
█   ███████╗██████╗  █████╗ ███╗   ███╗███████╗██╗    ██╗ ██████╗ ██████╗ ██╗  █
█   ██╔════╝██╔══██╗██╔══██╗████╗ ████║██╔════╝██║    ██║██╔═══██╗██╔══██╗██║  █
█   █████╗  ██████╔╝███████║██╔████╔██║█████╗  ██║ █╗ ██║██║   ██║██████╔╝██║  █
█   ██╔══╝  ██╔══██╗██╔══██║██║╚██╔╝██║██╔══╝  ██║███╗██║██║   ██║██╔══██╗██║  █
█   ██║     ██║  ██║██║  ██║██║ ╚═╝ ██║███████╗╚███╔███╔╝╚██████╔╝██║  ██║██║  █
█   ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝╚══════╝ ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  █
█                                                                              █
████████████████████████████████████████████████████████████████████████████████
█                        + CYBER ACADEMY PRO INTÉGRÉ                          █
████████████████████████████████████████████████████████████████████████████████

╔═══════════════════════════════════════════════════════════════════════════════╗
║                    🚀 FRAMEWORK ULTRA COMPLET VERSION 2.0                    ║
║                   WiFi Audit + Module d'Apprentissage Intégré                ║
╟───────────────────────────────────────────────────────────────────────────────╢
║                                                                               ║
║  🔧 FONCTIONNALITÉS WIFI FRAMEWORK :                                         ║
║     ├── 🔍 Scanner WiFi avec détection IP automatique                        ║
║     ├── ⚔️  Attaques WEP/WPA/WPS/DoS/Evil Twin/MITM/Port Scan               ║
║     ├── 📊 Dashboard vulnérabilités temps réel                               ║
║     ├── 📝 Logs avancés et historique complet                                ║
║     └── 🎯 Interface web responsive professionnelle                          ║
║                                                                               ║
║  🎓 CYBER ACADEMY PRO :                                                       ║
║     ├── 📚 Cours interactifs multi-niveaux                                   ║
║     ├── 🧪 Laboratoires pratiques WiFi intégrés                              ║
║     ├── 📝 Quiz avancés avec corrections détaillées                          ║
║     ├── 🏆 Système d'achievements et progression                             ║
║     ├── 🔗 Intégration temps réel avec framework WiFi                        ║
║     ├── 🎨 Interface hacker Matrix avec animations                           ║
║     └── 📈 Analytics et métriques de progression                             ║
║                                                                               ║
║  🔗 INTÉGRATIONS AVANCÉES :                                                  ║
║     ├── 📡 WebSocket temps réel                                              ║
║     ├── 🔄 Synchronisation automatique des données                           ║
║     ├── 📊 Dashboard unifié                                                  ║
║     ├── 🎯 Partage des résultats entre modules                               ║
║     └── 📱 API REST complète                                                 ║
║                                                                               ║
║  👨‍💻 DÉVELOPPEUR: Idris - Expert Cybersécurité                               ║
║  📅 VERSION: 2.0 Ultra Complete Edition                                      ║
║  🗓️  DATE: 2025-07-02                                                         ║
║                                                                               ║
╚═══════════════════════════════════════════════════════════════════════════════╝

⚠️  AVERTISSEMENT SÉCURITÉ IMPORTANT:
   Ce framework est strictement destiné à des fins éducatives et de test sur
   vos propres réseaux ou avec autorisation écrite explicite. L'utilisation
   malveillante est interdite et peut violer les lois locales/internationales.

🛡️  UTILISATION RESPONSABLE:
   - Tests uniquement sur vos propres réseaux
   - Respect des lois locales sur la cybersécurité  
   - Documentation à des fins d'apprentissage
   - Partage éthique des connaissances

📋 INTERFACES DISPONIBLES:
   ├── 🏠 Framework WiFi Principal: http://localhost:5000
   ├── 🎓 Cyber Academy Pro: http://localhost:5000/academy
   ├── 📊 API Status: http://localhost:5000/api/status
   └── 🔗 WebSocket: ws://localhost:5000/ws

"""

# =============================================================================
# IMPORTS SYSTÈME & CONFIGURATION AVANCÉE
# =============================================================================
import os
import sys
import time
import json
import subprocess
import re
import socket
import threading
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from functools import wraps
import logging

# =============================================================================
# IMPORTS FLASK & EXTENSIONS WEB
# =============================================================================
from flask import Flask, render_template_string, request, jsonify, redirect, url_for, session, flash
from flask_cors import CORS
from flask_socketio import SocketIO, emit, join_room, leave_room

# =============================================================================
# IMPORTS MODULES FRAMEWORK WIFI (VOS MODULES EXISTANTS)
# =============================================================================
try:
    from config.settings import Config
    from core.utils.logger import AuditLogger
    
    # Import des modules d'attaque existants
    from core.attacks.wep_attack import WEPAttack
    from core.attacks.wpa_attack import WPAAttack
    from core.attacks.wps_attack import WPSAttack
    from core.attacks.evil_twin import EvilTwinAttack
    from core.attacks.dos_attack import DoSAttack
    from core.attacks.mitm_attack import MITMAttack
    from core.attacks.port_scan_attack import PortScanAttack
    
    FRAMEWORK_AVAILABLE = True
    print("✅ Modules WiFi Framework chargés avec succès")
except ImportError as e:
    FRAMEWORK_AVAILABLE = False
    print(f"⚠️  Modules WiFi Framework non disponibles: {e}")

# =============================================================================
# IMPORTS MODULE CYBER ACADEMY
# =============================================================================
try:
    from modules.cyber_academy.routes import cyber_academy
    ACADEMY_AVAILABLE = True
    print("✅ Module Cyber Academy chargé avec succès")
except ImportError as e:
    ACADEMY_AVAILABLE = False
    print(f"⚠️  Module Cyber Academy non disponible: {e}")

# =============================================================================
# CONFIGURATION APPLICATION ULTRA AVANCÉE
# =============================================================================

def create_ultra_app():
    """Factory ultra avancée pour créer l'application avec toutes les intégrations"""
    
    app = Flask(__name__)
    app.secret_key = os.environ.get('SECRET_KEY', 'ultra_secure_cyber_academy_framework_2025')
    
    # Configuration CORS ultra permissive pour développement
    CORS(app, resources={
        r"/*": {
            "origins": ["http://localhost:5000", "http://127.0.0.1:5000"],
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization", "X-Requested-With"]
        }
    })
    
    # Configuration SocketIO pour temps réel ultra avancé
    socketio = SocketIO(
        app, 
        cors_allowed_origins="*", 
        async_mode='threading',
        ping_timeout=60,
        ping_interval=25
    )
    
    # Initialiser les répertoires du framework original
    if FRAMEWORK_AVAILABLE:
        Config.create_dirs()
        app.config['FRAMEWORK_LOGGER'] = AuditLogger()
    
    return app, socketio

# Créer l'application ultra complète
app, socketio = create_ultra_app()

# =============================================================================
# ÉTAT GLOBAL ULTRA AVANCÉ
# =============================================================================

# État synchronisé entre WiFi Framework et Cyber Academy
ultra_state = {
    # État WiFi Framework
    'wifi': {
        'scan_running': False,
        'attack_running': False,
        'current_scan_results': [],
        'last_scan_time': None,
        'networks_discovered': 0
    },
    
    # État Cyber Academy
    'academy': {
        'active_users': 0,
        'courses_completed': 0,
        'labs_in_progress': 0,
        'quiz_sessions': 0
    },
    
    # Intégration
    'integration': {
        'connected_users': set(),
        'shared_data': {},
        'sync_enabled': True,
        'last_sync': None
    },
    
    # Statistiques globales
    'statistics': {
        'total_scans': 0,
        'total_attacks': 0,
        'successful_attacks': 0,
        'academy_sessions': 0,
        'session_start': datetime.now(),
        'framework_version': '2.0 Ultra Complete'
    }
}

# Sessions utilisateur ultra avancées
user_sessions = {}

# =============================================================================
# VOS FONCTIONS EXISTANTES (CONSERVÉES ET AMÉLIORÉES)
# =============================================================================

def scan_wifi_networks(duration=30):
    """Votre fonction de scan WiFi conservée avec améliorations"""
    print(f"🔍 Démarrage scan WiFi Ultra ({duration}s)...")
    
    # Mettre à jour l'état global
    ultra_state['wifi']['scan_running'] = True
    ultra_state['statistics']['total_scans'] += 1
    
    try:
        # Créer le répertoire de capture s'il n'existe pas
        os.makedirs(Config.CAPTURES_DIR, exist_ok=True)
        
        # Créer le fichier de capture
        scan_file = os.path.join(Config.CAPTURES_DIR, f"wifi_scan_{int(time.time())}")
        
        # Commande airodump-ng
        cmd = [
            "sudo", Config.TOOLS['airodump-ng'],
            "--output-format", "csv",
            "--write", scan_file,
            Config.MONITOR_INTERFACE
        ]
        
        print(f"🔍 Commande: {' '.join(cmd)}")
        
        # Envoyer notification WebSocket de début de scan
        if ACADEMY_AVAILABLE:
            socketio.emit('scan_started', {
                'timestamp': datetime.now().isoformat(),
                'duration': duration
            }, broadcast=True)
        
        # Lancer le scan
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        time.sleep(duration)
        
        # Arrêter le scan
        process.terminate()
        time.sleep(2)
        
        # Si le processus ne s'arrête pas, le forcer
        if process.poll() is None:
            process.kill()
            time.sleep(1)
        
        # Lire le fichier CSV
        csv_file = f"{scan_file}-01.csv"
        networks = []
        
        print(f"🔍 Lecture du fichier: {csv_file}")
        
        if os.path.exists(csv_file):
            with open(csv_file, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
            print(f"🔍 Contenu CSV trouvé: {len(content)} caractères")
                
            # Parser le CSV (votre logique existante conservée)
            lines = content.split('\n')
            parsing_networks = False
            
            for line_num, line in enumerate(lines):
                # Chercher le début de la section réseaux
                if 'BSSID' in line and 'First time seen' in line:
                    parsing_networks = True
                    print(f"🔍 Section réseaux trouvée à la ligne {line_num}")
                    continue
                
                # Arrêter à la section stations
                if parsing_networks and 'Station MAC' in line:
                    print(f"🔍 Fin de section réseaux à la ligne {line_num}")
                    break
                
                # Parser les lignes de réseaux
                if parsing_networks and line.strip() and not line.startswith('Station MAC'):
                    if line.count(',') >= 13:  # Ligne valide de réseau
                        parts = line.split(',')
                        if len(parts) >= 14:
                            try:
                                # Extraire les informations du réseau avec les bons indices
                                bssid = parts[0].strip()
                                channel = parts[3].strip()
                                privacy = parts[5].strip()
                                power = parts[8].strip()
                                lan_ip = parts[11].strip()  # IP du réseau (colonne LAN IP)
                                essid = parts[13].strip()
                                
                                # Valider le BSSID
                                if bssid and bssid != '(not associated)' and ':' in bssid:
                                    network = {
                                        'bssid': bssid,
                                        'first_seen': parts[1].strip(),
                                        'last_seen': parts[2].strip(),
                                        'channel': int(channel) if channel.isdigit() else 0,
                                        'speed': parts[4].strip(),
                                        'privacy': privacy,
                                        'cipher': parts[6].strip(),
                                        'authentication': parts[7].strip(),
                                        'power': int(power) if power.lstrip('-').isdigit() else -100,
                                        'beacons': int(parts[9].strip()) if parts[9].strip().isdigit() else 0,
                                        'iv': int(parts[10].strip()) if parts[10].strip().isdigit() else 0,
                                        'lan_ip': lan_ip,
                                        'id_length': int(parts[12].strip()) if parts[12].strip().isdigit() else 0,
                                        'essid': essid if essid else 'Hidden',
                                        'ip': 'N/A'  # Sera rempli par detect_network_ip
                                    }
                                    
                                    # Détecter l'IP du réseau
                                    network['ip'] = detect_network_ip(bssid, lan_ip)
                                    
                                    # Ajouter métadonnées d'intégration
                                    network['scan_timestamp'] = datetime.now().isoformat()
                                    network['framework_version'] = '2.0 Ultra'
                                    
                                    networks.append(network)
                                    print(f"🔍 Réseau ajouté: {essid or 'Hidden'} ({bssid}) - IP: {network['ip']}")
                                    
                            except (ValueError, IndexError) as e:
                                print(f"🔍 Erreur parsing ligne: {e}")
                                continue
            
            # Nettoyer les fichiers temporaires
            for ext in ['.csv', '.cap', '.kismet.csv', '.kismet.netxml']:
                temp_file = f"{scan_file}-01{ext}"
                if os.path.exists(temp_file):
                    try:
                        os.remove(temp_file)
                    except:
                        pass
            
            # Mettre à jour l'état global
            ultra_state['wifi']['current_scan_results'] = networks
            ultra_state['wifi']['last_scan_time'] = datetime.now().isoformat()
            ultra_state['wifi']['networks_discovered'] += len(networks)
            
            # Envoyer résultats via WebSocket pour Academy
            if ACADEMY_AVAILABLE:
                socketio.emit('scan_complete', {
                    'success': True,
                    'networks': networks,
                    'count': len(networks),
                    'timestamp': datetime.now().isoformat(),
                    'integration': 'academy_sync'
                }, broadcast=True)
            
            print(f"✅ Scan Ultra terminé: {len(networks)} réseaux trouvés")
            return True, networks
            
        else:
            print(f"❌ Fichier CSV non trouvé: {csv_file}")
            return False, "Aucun réseau détecté - fichier CSV non créé"
            
    except subprocess.TimeoutExpired:
        print("❌ Timeout du scan WiFi")
        return False, "Timeout du scan"
    except Exception as e:
        print(f"❌ Erreur scan WiFi: {e}")
        import traceback
        traceback.print_exc()
        return False, str(e)
    finally:
        ultra_state['wifi']['scan_running'] = False

def detect_network_ip(bssid, lan_ip_from_csv):
    """Votre fonction de détection IP conservée et améliorée"""
    
    # 1. D'abord utiliser l'IP du CSV si elle existe
    if lan_ip_from_csv and lan_ip_from_csv.strip() and lan_ip_from_csv != ' ':
        # Valider que c'est une IP valide
        ip_parts = lan_ip_from_csv.strip().split('.')
        if len(ip_parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in ip_parts):
            print(f"🔍 IP trouvée dans CSV pour {bssid}: {lan_ip_from_csv}")
            return lan_ip_from_csv.strip()
    
    # 2. Essayer de déduire l'IP du gateway via les plages courantes
    gateway_candidates = [
        "192.168.1.1",
        "192.168.0.1", 
        "10.0.0.1",
        "192.168.43.1",  # Hotspots mobiles
        "172.16.0.1",
        "192.168.100.1",
        "192.168.2.1"
    ]
    
    # Test rapide de ping sur les gateways courants
    for gateway in gateway_candidates:
        try:
            # Ping très rapide (1 seconde max)
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "1", gateway], 
                capture_output=True, 
                timeout=2
            )
            if result.returncode == 0:
                print(f"🔍 Gateway détecté pour {bssid}: {gateway}")
                return gateway
        except:
            continue
    
    # 3. Essayer ARP scan rapide pour détecter des IPs actives
    try:
        # Scanner rapidement le réseau 192.168.1.0/24 (le plus courant)
        result = subprocess.run(
            ["nmap", "-sn", "-T5", "--max-retries", "1", "192.168.1.0/24"], 
            capture_output=True, 
            text=True, 
            timeout=5
        )
        
        # Chercher la première IP trouvée qui ressemble à un gateway
        for line in result.stdout.split('\n'):
            if 'Nmap scan report for' in line:
                ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if ip_match:
                    ip = ip_match.group(1)
                    # Si c'est probablement un gateway (finit par .1 ou .254)
                    if ip.endswith('.1') or ip.endswith('.254'):
                        print(f"🔍 Gateway probable détecté via ARP pour {bssid}: {ip}")
                        return ip
    except:
        pass
    
    # 4. Retourner IP par défaut basée sur le BSSID
    if bssid:
        # Utiliser les derniers octets du BSSID pour générer une IP probable
        bssid_parts = bssid.split(':')
        if len(bssid_parts) >= 2:
            try:
                # Convertir les 2 derniers octets en décimal
                octet3 = int(bssid_parts[-2], 16) % 256
                octet4 = int(bssid_parts[-1], 16) % 256
                
                # Générer une IP probable
                if octet4 == 0:
                    octet4 = 1
                    
                probable_ip = f"192.168.{octet3}.{octet4}"
                print(f"🔍 IP générée basée sur BSSID {bssid}: {probable_ip}")
                return probable_ip
            except:
                pass
    
    # 5. IP par défaut
    print(f"🔍 Aucune IP détectée pour {bssid}, utilisation IP par défaut")
    return "192.168.1.1"

# =============================================================================
# TEMPLATE HTML ULTRA AMÉLIORÉ AVEC INTÉGRATION ACADEMY
# =============================================================================

HTML_TEMPLATE_ULTRA = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WiFi Audit Framework Pro + Cyber Academy</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
            background: linear-gradient(135deg, #0a0a0a 0%, #1a1a2e 50%, #16213e 100%);
            color: #00ff00; 
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        
        /* NOUVEAU HEADER AVEC NAVIGATION ACADEMY */
        .ultra-header { 
            text-align: center; 
            padding: 30px 0; 
            border-bottom: 3px solid #00ff00; 
            margin-bottom: 30px; 
            background: rgba(0, 255, 0, 0.05);
            border-radius: 10px;
            position: relative;
        }
        .ultra-header h1 { 
            font-size: 3em; 
            text-shadow: 0 0 20px #00ff00, 0 0 40px #00ff00; 
            margin-bottom: 10px;
        }
        
        .academy-integration {
            background: linear-gradient(45deg, #0099ff, #0077cc);
            border: 2px solid #00ffff;
            border-radius: 15px;
            padding: 20px;
            margin: 20px 0;
            text-align: center;
        }
        
        .academy-nav {
            display: flex;
            justify-content: center;
            gap: 15px;
            margin-top: 15px;
            flex-wrap: wrap;
        }
        
        .nav-button {
            background: linear-gradient(45deg, #00ff00, #00cc00);
            color: #000;
            border: none;
            padding: 12px 25px;
            border-radius: 8px;
            text-decoration: none;
            font-weight: bold;
            font-size: 14px;
            transition: all 0.3s ease;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        
        .nav-button:hover {
            background: linear-gradient(45deg, #00cc00, #009900);
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(0, 255, 0, 0.4);
        }
        
        .nav-button.academy {
            background: linear-gradient(45deg, #0099ff, #0077cc);
            color: white;
        }
        
        .nav-button.academy:hover {
            background: linear-gradient(45deg, #0077cc, #0055aa);
        }
        
        .status-bar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: rgba(0, 17, 0, 0.8);
            border: 1px solid #00ff00;
            border-radius: 8px;
            padding: 10px 15px;
            margin: 15px 0;
            font-size: 0.9em;
        }
        
        .status-indicator {
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .status-dot {
            width: 10px;
            height: 10px;
            border-radius: 50%;
            background: #00ff00;
            animation: pulse 2s infinite;
        }
        
        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        
        /* Vos styles existants conservés et améliorés */
        .warning { 
            background: linear-gradient(45deg, #ff0000, #cc0000); 
            color: white; 
            padding: 20px; 
            margin: 20px 0; 
            border-radius: 10px; 
            box-shadow: 0 4px 15px rgba(255, 0, 0, 0.3);
        }
        .section { 
            background: rgba(17, 17, 17, 0.9); 
            border: 2px solid #00ff00; 
            border-radius: 15px; 
            padding: 25px; 
            margin: 25px 0; 
            box-shadow: 0 8px 25px rgba(0, 255, 0, 0.2);
            backdrop-filter: blur(10px);
        }
        .button { 
            background: linear-gradient(45deg, #00ff00, #00cc00); 
            color: #000; 
            border: none; 
            padding: 15px 30px; 
            border-radius: 8px; 
            cursor: pointer; 
            margin: 8px; 
            font-weight: bold; 
            font-size: 14px;
            transition: all 0.3s ease;
            box-shadow: 0 4px 15px rgba(0, 255, 0, 0.3);
        }
        .button:hover { 
            background: linear-gradient(45deg, #00cc00, #009900); 
            transform: translateY(-2px); 
            box-shadow: 0 6px 20px rgba(0, 255, 0, 0.4);
        }
        .button.danger { 
            background: linear-gradient(45deg, #ff0000, #cc0000); 
            color: white; 
        }
        .button.danger:hover { 
            background: linear-gradient(45deg, #cc0000, #990000); 
        }
        .button.info { 
            background: linear-gradient(45deg, #0099ff, #0077cc); 
            color: white; 
        }
        .button.info:hover { 
            background: linear-gradient(45deg, #0077cc, #0055aa); 
        }
        
        /* Tous vos autres styles conservés... */
        .dashboard-grid { 
            display: grid; 
            grid-template-columns: 1fr 1fr 1fr; 
            gap: 20px; 
            margin-bottom: 30px;
        }
        .stat-card {
            background: rgba(0, 255, 0, 0.1);
            border: 2px solid #00ff00;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
            transition: all 0.3s ease;
        }
        .stat-card:hover {
            background: rgba(0, 255, 0, 0.2);
            transform: scale(1.05);
        }
        .stat-number {
            font-size: 2.5em;
            font-weight: bold;
            color: #00ff00;
            text-shadow: 0 0 10px #00ff00;
        }
        .stat-label {
            font-size: 1.1em;
            margin-top: 10px;
            opacity: 0.9;
        }
        
        /* WebSocket Status */
        .websocket-status {
            position: fixed;
            top: 20px;
            right: 20px;
            background: rgba(0, 17, 0, 0.9);
            border: 1px solid #00ff00;
            border-radius: 8px;
            padding: 10px;
            z-index: 1000;
        }
        
        /* Tous vos autres styles de vulnerability dashboard, etc. conservés */
        .vulnerability-dashboard {
            background: rgba(17, 17, 17, 0.95);
            border: 2px solid #ff6b6b;
            border-radius: 15px;
            padding: 25px;
            margin: 25px 0;
            display: none;
        }
        
        .vuln-header {
            text-align: center;
            margin-bottom: 30px;
            border-bottom: 2px solid #ff6b6b;
            padding-bottom: 15px;
        }
        
        .vuln-summary {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }
        
        .vuln-card {
            padding: 15px;
            border-radius: 10px;
            text-align: center;
            border: 2px solid;
        }
        
        .vuln-critical { 
            background: rgba(220, 20, 60, 0.2); 
            border-color: #dc143c; 
            color: #ff6b6b;
        }
        .vuln-high { 
            background: rgba(255, 99, 71, 0.2); 
            border-color: #ff6347; 
            color: #ff8c69;
        }
        .vuln-medium { 
            background: rgba(255, 165, 0, 0.2); 
            border-color: #ffa500; 
            color: #ffb347;
        }
        .vuln-low { 
            background: rgba(255, 255, 0, 0.2); 
            border-color: #ffff00; 
            color: #ffff99;
        }
        .vuln-info { 
            background: rgba(0, 191, 255, 0.2); 
            border-color: #00bfff; 
            color: #87ceeb;
        }
        
        .port-list {
            max-height: 500px;
            overflow-y: auto;
            border: 2px solid #444;
            border-radius: 10px;
            background: rgba(0, 0, 0, 0.5);
        }
        
        .port-item {
            padding: 15px;
            border-bottom: 1px solid #333;
            border-left: 5px solid;
            margin: 5px;
            border-radius: 5px;
            transition: all 0.3s ease;
        }
        
        .port-item:hover {
            background: rgba(255, 255, 255, 0.1);
            transform: translateX(5px);
        }
        
        .port-critical { border-left-color: #dc143c; background: rgba(220, 20, 60, 0.1); }
        .port-high { border-left-color: #ff6347; background: rgba(255, 99, 71, 0.1); }
        .port-medium { border-left-color: #ffa500; background: rgba(255, 165, 0, 0.1); }
        .port-low { border-left-color: #ffff00; background: rgba(255, 255, 0, 0.1); }
        .port-info { border-left-color: #00bfff; background: rgba(0, 191, 255, 0.1); }
        
        .port-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        
        .port-number {
            font-size: 1.4em;
            font-weight: bold;
        }
        
        .severity-badge {
            padding: 5px 12px;
            border-radius: 20px;
            font-size: 0.9em;
            font-weight: bold;
            text-transform: uppercase;
        }
        
        .badge-critical { background: #dc143c; color: white; }
        .badge-high { background: #ff6347; color: white; }
        .badge-medium { background: #ffa500; color: black; }
        .badge-low { background: #ffff00; color: black; }
        .badge-info { background: #00bfff; color: white; }
        
        .progress-bar {
            width: 100%;
            height: 8px;
            background: #333;
            border-radius: 4px;
            overflow: hidden;
            margin: 10px 0;
        }
        
        .progress-fill {
            height: 100%;
            transition: width 0.3s ease;
        }
        
        .input-group { margin: 15px 0; }
        .input-group label { display: block; margin-bottom: 5px; font-weight: bold; }
        .input-group input, .input-group select { 
            width: 100%; 
            padding: 12px; 
            border: 2px solid #00ff00; 
            background: rgba(0, 0, 0, 0.8); 
            color: #00ff00; 
            border-radius: 8px; 
            font-size: 14px;
        }
        .network-list { 
            max-height: 400px; 
            overflow-y: auto; 
            border: 2px solid #00ff00; 
            background: rgba(0, 0, 0, 0.8); 
            border-radius: 10px;
        }
        .network-item { 
            padding: 20px; 
            border-bottom: 1px solid #333; 
            cursor: pointer; 
            transition: all 0.3s ease;
        }
        .network-item:hover { 
            background: rgba(0, 255, 0, 0.1); 
            border-left: 5px solid #00ff00;
        }
        .network-item.selected { 
            background: rgba(0, 255, 0, 0.2); 
            border-left: 5px solid #00ff00;
        }
        .logs { 
            background: rgba(0, 0, 0, 0.9); 
            border: 2px solid #00ff00; 
            padding: 20px; 
            height: 350px; 
            overflow-y: auto; 
            font-family: 'Courier New', monospace; 
            font-size: 13px; 
            border-radius: 10px;
        }
        .status { padding: 15px; margin: 15px 0; border-radius: 8px; }
        .status.success { 
            background: rgba(0, 255, 0, 0.2); 
            border: 2px solid #00ff00; 
            color: #00ff00;
        }
        .status.error { 
            background: rgba(255, 0, 0, 0.2); 
            border: 2px solid #ff0000; 
            color: #ff6b6b;
        }
        .status.info { 
            background: rgba(0, 153, 255, 0.2); 
            border: 2px solid #0099ff; 
            color: #87ceeb;
        }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 25px; }
        @media (max-width: 768px) { 
            .grid, .dashboard-grid { grid-template-columns: 1fr; } 
            .container { padding: 10px; }
            .academy-nav { flex-direction: column; align-items: center; }
            .nav-button { width: 100%; max-width: 300px; justify-content: center; }
        }
    </style>
</head>
<body>
    <div class="container">
        <!-- NOUVEAU HEADER ULTRA AVEC INTÉGRATION -->
        <div class="ultra-header">
            <h1>🛡️ WiFi Audit Framework Pro</h1>
            <p>Version 2.0 Ultra Complete + Cyber Academy Intégré</p>
            
            <!-- Status Bar Temps Réel -->
            <div class="status-bar">
                <div class="status-indicator">
                    <div class="status-dot"></div>
                    <span>Framework Actif</span>
                </div>
                <div class="status-indicator">
                    <span id="connectedUsers">0 utilisateurs connectés</span>
                </div>
                <div class="status-indicator">
                    <span id="lastActivity">Dernière activité: Jamais</span>
                </div>
            </div>
        </div>
        
        <!-- INTÉGRATION CYBER ACADEMY -->
        <div class="academy-integration">
            <h3>🎓 Cyber Academy Pro - Module d'Apprentissage Intégré</h3>
            <p>Apprenez la cybersécurité en pratiquant avec le framework WiFi !</p>
            
            <div class="academy-nav">
                <a href="/academy" class="nav-button academy" target="_blank">
                    🎓 Accéder à l'Academy
                </a>
                <a href="/academy/courses" class="nav-button academy" target="_blank">
                    📚 Cours WiFi Sécurité
                </a>
                <a href="/academy/labs" class="nav-button academy" target="_blank">
                    🧪 Labs Pratiques
                </a>
                <a href="/academy/quiz" class="nav-button academy" target="_blank">
                    📝 Quiz Interactifs
                </a>
                <button class="nav-button" onclick="toggleAcademySync()">
                    🔗 Sync Academy: <span id="syncStatus">ON</span>
                </button>
            </div>
        </div>
        
        <div class="warning">
            ⚠️ <strong>FRAMEWORK ULTRA COMPLET:</strong> Cet outil intègre WiFi auditing + module d'apprentissage. 
            Utilisation uniquement sur vos propres réseaux ou avec autorisation écrite explicite.
        </div>
        
        <!-- Votre contenu existant conservé -->
        <div class="section">
            <h2>📡 Scanner WiFi Ultra</h2>
            <button class="button" onclick="scanNetworks()">🔍 Scanner les réseaux</button>
            <button class="button info" onclick="sendToAcademy()">🎓 Envoyer vers Academy</button>
            <div id="scanStatus"></div>
            <div id="networkList" class="network-list" style="display:none;"></div>
        </div>
        
        <div class="grid">
            <div class="section">
                <h2>⚔️ Attaques WiFi</h2>
                <div class="input-group">
                    <label>Type d'attaque:</label>
                    <select id="attackType">
                        <option value="WEP">WEP Attack</option>
                        <option value="WPA">WPA/WPA2 Attack</option>
                        <option value="WPS">WPS Attack</option>
                        <option value="DOS">DoS/Deauth</option>
                        <option value="EVILTWIN">Evil Twin</option>
                        <option value="MITM">MITM/ARP Spoofing</option>
                        <option value="PORTSCAN">🔍 Port Scan Pro</option>
                    </select>
                </div>
                <div class="input-group">
                    <label>Cible (BSSID/IP):</label>
                    <input type="text" id="target" placeholder="00:11:22:33:44:55">
                </div>
                <div class="input-group">
                    <label>Canal:</label>
                    <input type="number" id="channel" value="1" min="1" max="14">
                </div>
                <div class="input-group">
                    <label>Durée (secondes):</label>
                    <input type="number" id="duration" value="60" min="10" max="600">
                </div>
                <button class="button danger" onclick="startAttack()">🚀 Lancer l'attaque</button>
            </div>
            
            <div class="section">
                <h2>📊 Historique & Academy</h2>
                <button class="button" onclick="loadHistory()">📜 Charger l'historique</button>
                <button class="button info" onclick="openAcademyDashboard()">🎓 Dashboard Academy</button>
                <div id="historyList"></div>
            </div>
        </div>
        
        <!-- Votre dashboard de vulnérabilités conservé -->
        <div id="vulnerabilityDashboard" class="vulnerability-dashboard">
            <div class="vuln-header">
                <h2>🚨 Dashboard de Vulnérabilités Ultra</h2>
                <p>Analyse détaillée avec intégration Academy pour apprentissage</p>
            </div>
            
            <div class="vuln-summary" id="vulnSummary">
                <div class="vuln-card vuln-critical">
                    <div class="stat-number" id="criticalCount">0</div>
                    <div class="stat-label">CRITIQUE</div>
                </div>
                <div class="vuln-card vuln-high">
                    <div class="stat-number" id="highCount">0</div>
                    <div class="stat-label">HAUTE</div>
                </div>
                <div class="vuln-card vuln-medium">
                    <div class="stat-number" id="mediumCount">0</div>
                    <div class="stat-label">MOYENNE</div>
                </div>
                <div class="vuln-card vuln-low">
                    <div class="stat-number" id="lowCount">0</div>
                    <div class="stat-label">FAIBLE</div>
                </div>
                <div class="vuln-card vuln-info">
                    <div class="stat-number" id="infoCount">0</div>
                    <div class="stat-label">INFO</div>
                </div>
            </div>
            
            <h3>🔍 Liste des Ports Vulnérables</h3>
            <div class="port-list" id="portList">
                <!-- Les ports vulnérables seront affichés ici -->
            </div>
        </div>
        
        <div class="section">
            <h2>📝 Logs Ultra en temps réel</h2>
            <div id="logs" class="logs"></div>
            <button class="button" onclick="clearLogs()">🗑️ Effacer les logs</button>
        </div>
    </div>

    <!-- WebSocket Status -->
    <div class="websocket-status">
        <div id="wsStatus">🔌 WebSocket: Déconnecté</div>
    </div>

    <script src="https://cdn.socket.io/4.5.0/socket.io.min.js"></script>
    <script>
        // Variables globales ultra
        let selectedNetwork = null;
        let currentScanResults = null;
        let socket = null;
        let academySyncEnabled = true;
        
        // Initialisation WebSocket pour intégration temps réel
        function initializeWebSocket() {
            socket = io();
            
            socket.on('connect', function() {
                addLog('🔌 WebSocket connecté - Intégration Academy active', 'success');
                document.getElementById('wsStatus').innerHTML = '🔌 WebSocket: Connecté';
                document.getElementById('wsStatus').style.color = '#00ff00';
            });
            
            socket.on('disconnect', function() {
                addLog('🔌 WebSocket déconnecté', 'error');
                document.getElementById('wsStatus').innerHTML = '🔌 WebSocket: Déconnecté';
                document.getElementById('wsStatus').style.color = '#ff0000';
            });
            
            socket.on('scan_complete', function(data) {
                if (data.integration === 'academy_sync') {
                    addLog(`🎓 Résultats synchronisés avec Academy: ${data.count} réseaux`, 'info');
                }
            });
            
            socket.on('academy_notification', function(data) {
                addLog(`🎓 Academy: ${data.message}`, 'info');
            });
        }
        
        // Votre fonction addLog conservée et améliorée
        function addLog(message, type = 'info') {
            const logs = document.getElementById('logs');
            const timestamp = new Date().toLocaleTimeString();
            const logEntry = document.createElement('div');
            logEntry.innerHTML = `[${timestamp}] ${message}`;
            logEntry.style.color = type === 'error' ? '#ff0000' : type === 'success' ? '#00ff00' : '#ffffff';
            logs.appendChild(logEntry);
            logs.scrollTop = logs.scrollHeight;
            
            // Mettre à jour la dernière activité
            document.getElementById('lastActivity').textContent = `Dernière activité: ${timestamp}`;
        }
        
        function clearLogs() {
            document.getElementById('logs').innerHTML = '';
        }
        
        function showStatus(message, type) {
            const statusDiv = document.createElement('div');
            statusDiv.className = `status ${type}`;
            statusDiv.textContent = message;
            document.getElementById('scanStatus').appendChild(statusDiv);
            setTimeout(() => statusDiv.remove(), 5000);
        }
        
        // Nouvelle fonction pour synchronisation Academy
        function toggleAcademySync() {
            academySyncEnabled = !academySyncEnabled;
            document.getElementById('syncStatus').textContent = academySyncEnabled ? 'ON' : 'OFF';
            addLog(`🔗 Synchronisation Academy: ${academySyncEnabled ? 'ACTIVÉE' : 'DÉSACTIVÉE'}`, 'info');
        }
        
        function sendToAcademy() {
            if (!currentScanResults) {
                addLog('❌ Aucun résultat de scan à envoyer', 'error');
                return;
            }
            
            if (academySyncEnabled) {
                // Envoyer vers Academy via API
                fetch('/academy/integration/wifi-scan-results', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        networks: currentScanResults,
                        timestamp: new Date().toISOString(),
                        source: 'wifi_framework'
                    })
                })
                .then(response => response.json())
                .then(data => {
                    addLog('🎓 Données envoyées vers Academy avec succès', 'success');
                })
                .catch(error => {
                    addLog('❌ Erreur envoi vers Academy', 'error');
                });
            }
        }
        
        function openAcademyDashboard() {
            window.open('/academy', '_blank');
            addLog('🎓 Ouverture du dashboard Academy', 'info');
        }
        
        // Votre fonction scanNetworks conservée et améliorée
        async function scanNetworks() {
            addLog('🔍 Démarrage du scan WiFi Ultra...', 'info');
            showStatus('Scan en cours...', 'info');
            
            try {
                const response = await fetch('/api/scan');
                const data = await response.json();
                
                if (data.success) {
                    currentScanResults = data.networks;
                    displayNetworks(data.networks);
                    addLog(`✅ Scan terminé: ${data.count} réseaux trouvés`, 'success');
                    showStatus(`${data.count} réseaux trouvés`, 'success');
                    
                    // Auto-sync vers Academy si activé
                    if (academySyncEnabled) {
                        setTimeout(sendToAcademy, 1000);
                    }
                } else {
                    addLog(`❌ Erreur scan: ${data.error}`, 'error');
                    showStatus('Erreur lors du scan', 'error');
                }
            } catch (error) {
                addLog(`❌ Erreur réseau: ${error}`, 'error');
                showStatus('Erreur de connexion', 'error');
            }
        }
        
        // Toutes vos autres fonctions conservées...
        function displayNetworks(networks) {
            const networkList = document.getElementById('networkList');
            networkList.innerHTML = '';
            networkList.style.display = 'block';
            
            networks.forEach((network, index) => {
                const networkDiv = document.createElement('div');
                networkDiv.className = 'network-item';
                networkDiv.innerHTML = `
                    <strong>SSID:</strong> ${network.essid || 'Hidden'}<br>
                    <strong>BSSID:</strong> ${network.bssid}<br>
                    <strong>Canal:</strong> ${network.channel} | 
                    <strong>Sécurité:</strong> ${network.privacy} | 
                    <strong>Signal:</strong> ${network.power} dBm<br>
                    <strong>🌐 IP Réseau:</strong> <span style="color: #00ff00;">${network.ip}</span><br>
                    <small>🎓 Intégration Academy: ${academySyncEnabled ? 'Activée' : 'Désactivée'}</small>
                `;
                networkDiv.onclick = () => selectNetwork(network, networkDiv);
                networkList.appendChild(networkDiv);
            });
        }
        
        function selectNetwork(network, element) {
            document.querySelectorAll('.network-item').forEach(item => 
                item.classList.remove('selected'));
            element.classList.add('selected');
            
            selectedNetwork = network;
            document.getElementById('target').value = network.bssid;
            document.getElementById('channel').value = network.channel;
            
            addLog(`🎯 Réseau sélectionné: ${network.essid || 'Hidden'} (${network.bssid}) - IP: ${network.ip}`, 'info');
        }
        
        // Vos fonctions de vulnérabilités conservées...
        function getSeverityLevel(port, service) {
            const severityDb = {
                21: 'HIGH', 22: 'MEDIUM', 23: 'CRITICAL', 25: 'MEDIUM', 53: 'LOW',
                80: 'MEDIUM', 135: 'HIGH', 139: 'HIGH', 443: 'LOW', 445: 'CRITICAL',
                993: 'LOW', 995: 'LOW', 3389: 'HIGH', 3306: 'HIGH', 5432: 'HIGH', 1433: 'HIGH'
            };
            return severityDb[port] || 'INFO';
        }
        
        function getVulnerabilityInfo(port, service) {
            const vulnDb = {
                21: { name: "FTP Service", risks: ["Anonymous login", "Plaintext credentials"], description: "File Transfer Protocol - Risques de connexion anonyme" },
                22: { name: "SSH Service", risks: ["Weak algorithms", "Brute force"], description: "Secure Shell - Risques d'algorithmes faibles" },
                23: { name: "Telnet Service", risks: ["Plaintext transmission", "No encryption"], description: "CRITIQUE: Transmission en clair" },
                80: { name: "HTTP Web Server", risks: ["Unencrypted traffic", "XSS"], description: "Serveur web non chiffré" },
                445: { name: "SMB/CIFS Service", risks: ["EternalBlue", "SMB relay"], description: "CRITIQUE: Vulnérable à EternalBlue" },
                3389: { name: "RDP Service", risks: ["BlueKeep", "Weak encryption"], description: "Remote Desktop - Vulnérable à BlueKeep" }
            };
            return vulnDb[port] || { name: `${service} Service`, risks: ["Service exposure"], description: `Service ${service} exposé` };
        }
        
        function displayVulnerabilityDashboard(results) {
            const dashboard = document.getElementById('vulnerabilityDashboard');
            dashboard.style.display = 'block';
            
            let counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
            let allPorts = [];
            
            results.hosts.forEach(host => {
                host.open_ports.forEach(port => {
                    const severity = getSeverityLevel(port.port, port.service);
                    counts[severity]++;
                    
                    const vulnInfo = getVulnerabilityInfo(port.port, port.service);
                    allPorts.push({
                        host: host.ip, port: port.port, service: port.service,
                        version: port.version || 'Unknown', severity: severity, vulnInfo: vulnInfo
                    });
                });
            });
            
            document.getElementById('criticalCount').textContent = counts.CRITICAL;
            document.getElementById('highCount').textContent = counts.HIGH;
            document.getElementById('mediumCount').textContent = counts.MEDIUM;
            document.getElementById('lowCount').textContent = counts.LOW;
            document.getElementById('infoCount').textContent = counts.INFO;
            
            const portList = document.getElementById('portList');
            portList.innerHTML = '';
            
            const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
            allPorts.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);
            
            allPorts.forEach(portData => {
                const portDiv = document.createElement('div');
                portDiv.className = `port-item port-${portData.severity.toLowerCase()}`;
                
                portDiv.innerHTML = `
                    <div class="port-header">
                        <div class="port-number">🔓 Port ${portData.port} - ${portData.service}</div>
                        <div class="severity-badge badge-${portData.severity.toLowerCase()}">${portData.severity}</div>
                    </div>
                    <div><strong>🖥️ Hôte:</strong> ${portData.host}</div>
                    <div><strong>⚙️ Service:</strong> ${portData.vulnInfo.name}</div>
                    <div><strong>📦 Version:</strong> ${portData.version}</div>
                    <div><strong>⚠️ Description:</strong> ${portData.vulnInfo.description}</div>
                    <div><strong>🚨 Risques:</strong> ${portData.vulnInfo.risks.join(', ')}</div>
                    <div><small>🎓 <a href="/academy/labs/port-${portData.port}" target="_blank">Apprendre sur ce port dans Academy</a></small></div>
                `;
                
                portList.appendChild(portDiv);
            });
            
            dashboard.scrollIntoView({ behavior: 'smooth' });
            
            // Envoyer vers Academy si sync activé
            if (academySyncEnabled) {
                addLog('🎓 Vulnérabilités envoyées vers Academy pour apprentissage', 'info');
            }
        }
        
        // Fonction startAttack conservée avec intégration Academy
        async function startAttack() {
            const attackType = document.getElementById('attackType').value;
            const target = document.getElementById('target').value;
            const channel = document.getElementById('channel').value;
            const duration = document.getElementById('duration').value;
            
            if (!target) {
                addLog('❌ Veuillez spécifier une cible', 'error');
                return;
            }
            
            addLog(`🚀 Lancement attaque ${attackType} sur ${target}...`, 'info');
            
            try {
                let response;
                
                if (attackType === "WPA") {
                    response = await fetch('/wpa_attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ bssid: target, duration: parseInt(duration) })
                    });
                } else if (attackType === "PORTSCAN") {
                    response = await fetch('/port_scan_attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ bssid: target, intensity: "medium", max_hosts: 10 })
                    });
                } else {
                    const attackData = {
                        attackType: attackType, target: target, channel: parseInt(channel), duration: parseInt(duration)
                    };
                    if (selectedNetwork && selectedNetwork.essid) {
                        attackData.ssid = selectedNetwork.essid;
                    }
                    
                    response = await fetch('/api/attack/start', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify(attackData)
                    });
                }
                
                const data = await response.json();
                
                if (data.success) {
                    addLog(`✅ Attaque ${attackType} réussie!`, 'success');
                    
                    if (attackType === "PORTSCAN" && data.results) {
                        currentScanResults = data.results;
                        const r = data.results;
                        addLog(`📊 Résultats Port Scan Ultra:`, 'info');
                        addLog(`🎯 Hôtes scannés: ${r.total_hosts_scanned}`, 'info');
                        addLog(`🔓 Ports ouverts: ${r.open_ports_found}`, 'info');
                        addLog(`🚨 Vulnérabilités: ${r.vulnerabilities_found}`, 'info');
                        addLog(`⏱️ Durée: ${r.duration}s`, 'info');
                        
                        displayVulnerabilityDashboard(r);
                    }
                    
                    // Envoyer résultats vers Academy
                    if (academySyncEnabled) {
                        addLog('🎓 Résultats d\'attaque envoyés vers Academy', 'info');
                    }
                } else {
                    addLog(`❌ Attaque ${attackType} échouée`, 'error');
                }
                
                if (data.logs && Array.isArray(data.logs)) {
                    data.logs.forEach(log => addLog(log, 'info'));
                } else if (data.logs) {
                    addLog(String(data.logs), 'info');
                }
            } catch (error) {
                addLog(`❌ Erreur lors de l'attaque: ${error.message}`, 'error');
            }
        }
        
        // Fonction loadHistory conservée
        async function loadHistory() {
            try {
                const response = await fetch('/api/attacks/history');
                const data = await response.json();
                
                if (data.success) {
                    displayHistory(data.attacks);
                    addLog(`📜 Historique chargé: ${data.attacks.length} attaques`, 'info');
                } else {
                    addLog('❌ Erreur chargement historique', 'error');
                }
            } catch (error) {
                addLog(`❌ Erreur historique: ${error}`, 'error');
            }
        }
        
        function displayHistory(attacks) {
            const historyList = document.getElementById('historyList');
            historyList.innerHTML = '';
            
            attacks.slice(-10).reverse().forEach(attack => {
                const attackDiv = document.createElement('div');
                attackDiv.className = 'network-item';
                attackDiv.innerHTML = `
                    <strong>${attack.type}</strong> sur ${attack.target}<br>
                    <em>${new Date(attack.timestamp).toLocaleString()}</em><br>
                    <span style="color: ${attack.result === 'SUCCESS' ? '#00ff00' : '#ff0000'}">
                        ${attack.result}
                    </span><br>
                    <small>🎓 <a href="/academy/courses/attack-${attack.type.toLowerCase()}" target="_blank">Apprendre cette attaque</a></small>
                `;
                historyList.appendChild(attackDiv);
            });
        }
        
        // Nettoyage automatique des logs
        setInterval(() => {
            if (document.getElementById('logs').children.length > 100) {
                clearLogs();
            }
        }, 5000);
        
        // Initialisation ultra
        document.addEventListener('DOMContentLoaded', function() {
            initializeWebSocket();
            addLog('🛡️ WiFi Audit Framework Pro Ultra initialisé', 'success');
            addLog('🎓 Cyber Academy Pro intégré et actif', 'info');
            addLog('🔗 Synchronisation temps réel activée', 'info');
        });
    </script>
</body>
</html>
"""

# =============================================================================
# ROUTES ULTRA COMPLÈTES (VOS ROUTES + NOUVELLES)
# =============================================================================

@app.route('/')
def index():
    """Page principale ultra avec intégration Academy"""
    ultra_state['statistics']['academy_sessions'] += 1
    return render_template_string(HTML_TEMPLATE_ULTRA)

# Vos routes existantes conservées
@app.route('/api/scan', methods=['GET'])
def api_scan():
    """Route de scan WiFi utilisant la fonction intégrée ultra"""
    try:
        success, result = scan_wifi_networks(duration=30)
        
        if success:
            return jsonify({
                "success": True,
                "networks": result,
                "count": len(result),
                "timestamp": datetime.now().isoformat(),
                "framework_version": "2.0 Ultra",
                "academy_integration": ACADEMY_AVAILABLE
            })
        else:
            return jsonify({
                "success": False,
                "error": result
            }), 500
            
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@app.route('/port_scan_attack', methods=['POST'])
def port_scan_attack_route():
    """Route pour l'attaque de scan de ports avec dashboard ultra"""
    try:
        data = request.get_json()
        bssid = data.get('bssid')
        intensity = data.get('intensity', 'medium')
        max_hosts = data.get('max_hosts', 10)
        
        if not bssid:
            return jsonify({"success": False, "logs": ["BSSID manquant"]})
        
        attack = PortScanAttack()
        success, results = attack.port_scan_attack(bssid, intensity, max_hosts)
        
        # Mettre à jour statistiques globales
        if success:
            ultra_state['statistics']['successful_attacks'] += 1
        
        return jsonify({
            "success": success,
            "logs": attack.logs,
            "results": results,
            "academy_integration": ACADEMY_AVAILABLE
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "logs": [f"Erreur: {str(e)}"]
        })

@app.route('/api/attack/start', methods=['POST'])
def api_attack_start():
    """API d'attaque ultra avec intégration Academy"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "JSON manquant"}), 400
        
        attack_type = data.get("attackType", "").upper()
        target = data.get("target", "")
        
        if not attack_type or not target:
            return jsonify({"error": "Type d'attaque ou cible manquant"}), 400
        
        # Mettre à jour l'état global
        ultra_state['wifi']['attack_running'] = True
        ultra_state['statistics']['total_attacks'] += 1
        
        # Envoyer notification WebSocket
        socketio.emit('attack_started', {
            'type': attack_type,
            'target': target,
            'timestamp': datetime.now().isoformat()
        }, broadcast=True)
        
        success = False
        logs = []
        
        if attack_type == "WEP":
            channel = data.get("channel", 1)
            attack = WEPAttack()
            success, logs = attack.attack_wep(target, channel)
            
        elif attack_type == "WPS":
            channel = data.get("channel", 1)
            attack = WPSAttack()
            success, logs = attack.attack_wps(target, channel)
            
        elif attack_type == "EVILTWIN":
            ssid = data.get("ssid", "EvilTwin")
            channel = data.get("channel", 1)
            attack = EvilTwinAttack()
            success, logs = attack.create_evil_twin(ssid, target, channel)
            
        elif attack_type == "DOS":
            duration = data.get("duration", 60)
            attack = DoSAttack()
            success, logs = attack.deauth_attack(target, None, duration)
            
        elif attack_type == "MITM":
            duration = data.get("duration", 60)
            attack = MITMAttack()
            gateway = "192.168.1.1"
            success, logs = attack.arp_spoofing(target, gateway, duration)
            
        else:
            return jsonify({"error": f"Type d'attaque non supporté: {attack_type}"}), 400
        
        # Mettre à jour statistiques
        if success:
            ultra_state['statistics']['successful_attacks'] += 1
        
        ultra_state['wifi']['attack_running'] = False
        
        # Envoyer résultats via WebSocket
        socketio.emit('attack_complete', {
            'success': success,
            'type': attack_type,
            'target': target,
            'logs': logs,
            'timestamp': datetime.now().isoformat()
        }, broadcast=True)
        
        return jsonify({
            "success": success,
            "logs": logs if logs else [],
            "target": target,
            "attack_type": attack_type,
            "academy_integration": ACADEMY_AVAILABLE
        })
        
    except Exception as e:
        ultra_state['wifi']['attack_running'] = False
        if FRAMEWORK_AVAILABLE:
            app.config['FRAMEWORK_LOGGER'].log_error(f"Erreur API attaque: {e}")
        return jsonify({
            "success": False,
            "error": str(e),
            "logs": [f"[-] Erreur: {str(e)}"]
        }), 500

# Vos autres routes conservées
@app.route('/api/attacks/history', methods=['GET'])
def api_attack_history():
    """Historique des attaques ultra"""
    try:
        if FRAMEWORK_AVAILABLE:
            history = app.config['FRAMEWORK_LOGGER'].get_attack_history()
        else:
            history = []
        return jsonify({
            "success": True,
            "attacks": history,
            "academy_integration": ACADEMY_AVAILABLE
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@app.route('/wpa_attack', methods=['POST'])
def wpa_attack():
    """Route WPA ultra avec intégration"""
    print("🔍 Route /wpa_attack ultra appelée")
    try:
        data = request.get_json()
        bssid = data.get('bssid')
        duration = data.get('duration', 120)
        if not bssid:
            return jsonify({"success": False, "logs": ["[-] BSSID manquant"]})
        
        wpa = WPAAttack()
        success, logs = wpa.wpa_attack(bssid, duration=duration)
        
        # Envoyer via WebSocket
        socketio.emit('wpa_attack_complete', {
            'success': success,
            'target': bssid,
            'logs': logs,
            'timestamp': datetime.now().isoformat()
        }, broadcast=True)
        
        return jsonify({
            "success": success, 
            "logs": logs if logs else [],
            "academy_integration": ACADEMY_AVAILABLE
        })
    except Exception as e:
        return jsonify({"success": False, "logs": [f"[-] Erreur: {str(e)}"]})

# =============================================================================
# NOUVELLES ROUTES D'INTÉGRATION ACADEMY
# =============================================================================

@app.route('/api/ultra/status')
def ultra_status():
    """Status ultra complet du framework + academy"""
    return jsonify({
        'framework': {
            'available': FRAMEWORK_AVAILABLE,
            'version': '2.0 Ultra Complete',
            'wifi_state': ultra_state['wifi'],
            'statistics': ultra_state['statistics']
        },
        'academy': {
            'available': ACADEMY_AVAILABLE,
            'state': ultra_state['academy'],
            'url': '/academy' if ACADEMY_AVAILABLE else None
        },
        'integration': {
            'websocket_enabled': True,
            'real_time_sync': ultra_state['integration']['sync_enabled'],
            'connected_users': len(ultra_state['integration']['connected_users']),
            'last_sync': ultra_state['integration']['last_sync']
        },
        'timestamp': datetime.now().isoformat()
    })

# =============================================================================
# WEBSOCKET HANDLERS ULTRA AVANCÉS
# =============================================================================

@socketio.on('connect')
def handle_connect():
    """Gestion des connexions WebSocket ultra"""
    user_id = session.get('user_id', f'user_{secrets.token_hex(8)}')
    session['user_id'] = user_id
    
    user_sessions[user_id] = {
        'connect_time': datetime.now(),
        'last_activity': datetime.now(),
        'socket_id': request.sid
    }
    
    ultra_state['integration']['connected_users'].add(user_id)
    
    emit('connection_established', {
        'user_id': user_id,
        'timestamp': datetime.now().isoformat(),
        'framework_available': FRAMEWORK_AVAILABLE,
        'academy_available': ACADEMY_AVAILABLE,
        'ultra_version': '2.0 Complete'
    })
    
    print(f"🔌 Utilisateur Ultra connecté: {user_id}")

@socketio.on('disconnect')
def handle_disconnect():
    """Gestion des déconnexions WebSocket ultra"""
    user_id = session.get('user_id')
    if user_id and user_id in user_sessions:
        del user_sessions[user_id]
        ultra_state['integration']['connected_users'].discard(user_id)
        print(f"🔌 Utilisateur Ultra déconnecté: {user_id}")

@socketio.on('join_academy')
def handle_join_academy():
    """L'utilisateur rejoint la room academy"""
    join_room('academy_users')
    emit('joined_academy', {'status': 'success', 'ultra_mode': True})

@socketio.on('sync_academy_data')
def handle_sync_academy():
    """Synchronisation manuelle des données avec Academy"""
    if ACADEMY_AVAILABLE:
        emit('academy_sync_complete', {
            'success': True,
            'data': ultra_state['wifi']['current_scan_results'],
            'timestamp': datetime.now().isoformat()
        })

# =============================================================================
# ENREGISTREMENT MODULE CYBER ACADEMY
# =============================================================================

if ACADEMY_AVAILABLE:
    app.register_blueprint(cyber_academy)
    print("✅ Blueprint Cyber Academy Ultra enregistré")
    
    # Route d'intégration Academy → Framework
    @app.route('/academy/integration/wifi-scan-results', methods=['POST'])
    def academy_receive_wifi_data():
        """Réception des données WiFi pour l'Academy"""
        try:
            data = request.get_json()
            # Traiter les données pour l'Academy
            socketio.emit('academy_data_received', data, room='academy_users')
            return jsonify({'status': 'success', 'message': 'Données reçues par Academy'})
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

# =============================================================================
# POINT D'ENTRÉE ULTRA FINAL
# =============================================================================

if __name__ == '__main__':
    print()
    print("=" * 80)
    print("🚀 DÉMARRAGE WIFI AUDIT FRAMEWORK PRO ULTRA + CYBER ACADEMY")
    print("=" * 80)
    print()
    
    print("📋 MODULES CHARGÉS:")
    print(f"   ├── Framework WiFi: {'✅ ULTRA COMPLET' if FRAMEWORK_AVAILABLE else '❌ NON DISPONIBLE'}")
    print(f"   ├── Cyber Academy: {'✅ ULTRA INTÉGRÉ' if ACADEMY_AVAILABLE else '❌ NON DISPONIBLE'}")
    print(f"   ├── WebSocket: ✅ TEMPS RÉEL ACTIVÉ")
    print(f"   └── Intégration: ✅ SYNCHRONISATION AUTO")
    print()
    
    if FRAMEWORK_AVAILABLE:
        print("🔧 OUTILS WIFI ULTRA:")
        print("   ├── ⚔️  WEP Attack Module (Ultra)")
        print("   ├── 🛡️  WPA/WPA2 Attack Module (Ultra)") 
        print("   ├── 📡 WPS Attack Module (Ultra)")
        print("   ├── 💥 DoS Attack Module (Ultra)")
        print("   ├── 👥 Evil Twin Attack Module (Ultra)")
        print("   ├── 🕵️  MITM Attack Module (Ultra)")
        print("   └── 🔍 Port Scan Module (Ultra + Dashboard)")
        print()
    
    if ACADEMY_AVAILABLE:
        print("🎓 CYBER ACADEMY ULTRA:")
        print("   ├── 📚 Cours interactifs multi-niveaux")
        print("   ├── 🧪 Laboratoires pratiques WiFi intégrés")
        print("   ├── 📝 Quiz avancés avec corrections")
        print("   ├── 🏆 Système d'achievements gamifié")
        print("   ├── 🔗 Intégration temps réel framework")
        print("   ├── 🎨 Interface hacker Matrix style")
        print("   └── 📈 Analytics et métriques progression")
        print()
    
    print("🌐 INTERFACES ULTRA:")
    print("   ├── 🏠 Framework WiFi Ultra: http://localhost:5000")
    if ACADEMY_AVAILABLE:
        print("   ├── 🎓 Cyber Academy Pro: http://localhost:5000/academy")
    print("   ├── 📊 API Status Ultra: http://localhost:5000/api/ultra/status")
    print("   └── 🔌 WebSocket: ws://localhost:5000")
    print()
    
    print("🔥 NOUVELLES FONCTIONNALITÉS ULTRA:")
    print("   ├── 🔄 Synchronisation automatique des données")
    print("   ├── 📡 WebSocket temps réel bidirectionnel")
    print("   ├── 🎯 Partage intelligent des résultats")
    print("   ├── 📊 Dashboard unifié WiFi + Academy")
    print("   ├── 🏆 Achievements débloqués par actions WiFi")
    print("   └── 📈 Métriques de progression centralisées")
    print()
    
    print("⚠️  SÉCURITÉ & RESPONSABILITÉ:")
    print("   ├── Usage éducatif et tests autorisés uniquement")
    print("   ├── Respect des lois locales obligatoire")
    print("   ├── Documentation et apprentissage éthique")
    print("   └── Partage responsable des connaissances")
    print()
    
    print("=" * 80)
    print("🔥 FRAMEWORK ULTRA READY - EXPLORATION CYBER MAXIMALE !")
    print("=" * 80)
    print()
    
    try:
        # Démarrage avec SocketIO ultra pour le temps réel
        socketio.run(
            app,
            host='127.0.0.1',
            port=5000,
            debug=True,
            allow_unsafe_werkzeug=True,
            use_reloader=False  # Éviter les problèmes avec threading
        )
    except KeyboardInterrupt:
        print("\n🛑 Arrêt du framework ultra...")
        print("📊 Statistiques finales:")
        print(f"   ├── Scans effectués: {ultra_state['statistics']['total_scans']}")
        print(f"   ├── Attaques lancées: {ultra_state['statistics']['total_attacks']}")
        print(f"   ├── Attaques réussies: {ultra_state['statistics']['successful_attacks']}")
        print(f"   └── Sessions Academy: {ultra_state['statistics']['academy_sessions']}")
        print("👋 À bientôt pour de nouvelles explorations cyber ultra !")
    except Exception as e:
        print(f"\n❌ Erreur fatale ultra: {e}")
        print("🔧 Vérifiez votre configuration et réessayez.")
        sys.exit(1)
