from flask import Flask, jsonify, request, render_template_string
from flask import send_from_directory
from flask_cors import CORS
import os
import subprocess
import time
import re
import csv
import threading
import json                    
import tempfile
from config.settings import Config
from core.attacks.wep_attack import WEPAttack
from core.attacks.wpa_attack import WPAAttack
from core.attacks.wps_attack import WPSAttack
from core.attacks.dos_attack import DoSAttack
from core.attacks.mitm_attack import MITMAttack
from core.attacks.port_scan_attack import PortScanAttack
from core.utils.logger import AuditLogger
from modules.edu.routes import edu
from flask import send_file, jsonify
from core.utils.pdf_generator import SimplePDFGenerator
from core.utils.logger import AuditLogger
import tempfile
import uuid


            
app = Flask(__name__)
CORS(app)

# Initialiser les répertoires
Config.create_dirs()

logger = AuditLogger()

def scan_wifi_networks(duration=30):
    """
    Scan WiFi – détecte les réseaux + tente de révéler les SSID masqués
    (airodump-ng CSV + kismet.csv en fallback).
    """
    print(f"🔍 Démarrage scan WiFi ({duration}s)...")

    try:
        os.makedirs(Config.CAPTURES_DIR, exist_ok=True)
        scan_file = os.path.join(Config.CAPTURES_DIR, f"wifi_scan_{int(time.time())}")

        # 1) Lancer airodump-ng en CSV + Kismet
        cmd = [
            "sudo", Config.TOOLS['airodump-ng'],
            "--output-format", "csv,kismet",
            "--write", scan_file,
            Config.MONITOR_INTERFACE
        ]
        print("🔍 Commande airodump-ng:", " ".join(cmd))
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(duration)
        proc.terminate()
        time.sleep(1)
        if proc.poll() is None:
            proc.kill()

        csv_path        = f"{scan_file}-01.csv"
        kismet_csv_path = f"{scan_file}-01.kismet.csv"
        if not os.path.exists(csv_path):
            return False, "CSV non trouvé"

        # 2) Parser la section réseaux via CSV standard
        networks = {}
        with open(csv_path, newline='', encoding="utf-8", errors="ignore") as csvfile:
            reader = csv.reader(csvfile)
            header = next(reader)
            # Trouver dynamiquement l'index de la colonne ESSID
            try:
                essid_idx = [h.strip() for h in header].index("ESSID")
            except ValueError:
                essid_idx = 13

            for parts in reader:
                if parts and parts[0].strip() == "Station MAC":
                    break
                if len(parts) > essid_idx and re.match(r"^([0-9A-F:]{17})$", parts[0].strip()):
                    bssid   = parts[0].strip().upper()
                    essid   = parts[essid_idx].strip() or "Hidden"
                    channel = int(parts[3].strip()) if parts[3].strip().isdigit() else 0
                    privacy = parts[5].strip()
                    power   = int(parts[8].strip()) if parts[8].strip().lstrip('-').isdigit() else -100
                    lan_ip  = parts[11].strip()
                    networks[bssid] = {
                        "bssid": bssid,
                        "essid": essid,
                        "channel": channel,
                        "privacy": privacy,
                        "power": power,
                        "ip": detect_network_ip(bssid, lan_ip)
                    }

        print(f"✅ airodump-ng trouvé : {len(networks)} réseaux")
        # Combien sont en "Hidden" ?
        hidden_count = sum(1 for n in networks.values() if n['essid']=="Hidden")

        # 3) Fallback : si des ESSID restent Hidden, utiliser le kismet.csv
        if hidden_count > 0 and os.path.exists(kismet_csv_path):
            print(f"🔄 Fallback kismet.csv ({hidden_count} Hidden)")
            with open(kismet_csv_path, newline='', encoding="utf-8", errors="ignore") as kfile:
                kreader = csv.reader(kfile)
                kheader = next(kreader)
                # Trouver index BSSID et SSID dans kismet.csv
                try:
                    kbssid_idx = [h.strip() for h in kheader].index("BSSID")
                    kssid_idx  = [h.strip() for h in kheader].index("SSID")
                except ValueError:
                    kbssid_idx, kssid_idx = 0, 1  # fallback simplifié

                for parts in kreader:
                    if len(parts) > max(kbssid_idx, kssid_idx):
                        b = parts[kbssid_idx].strip().upper()
                        s = parts[kssid_idx].strip()
                        if b in networks and networks[b]['essid']=="Hidden" and s:
                            networks[b]['essid'] = s
                            print(f"🔍 kismet ESSID révélé : {b} -> {s}")

        # 4) Parser la section stations / probed ESSIDs (optionnel)
        station_section = False
        with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "Station MAC" in line:
                    station_section = True
                    continue
                if station_section and line.strip():
                    parts = line.split(",")
                    if len(parts) >= 7:
                        client_bssid = parts[5].strip().upper()
                        probed       = parts[6].strip()
                        if client_bssid in networks and probed and networks[client_bssid]['essid']=="Hidden":
                            networks[client_bssid]['essid'] = probed
                            print(f"🔍 Probed ESSID révélé : {client_bssid} -> {probed}")

        result = list(networks.values())
        print(f"✅ Scan terminé : {len(result)} réseaux (dont {sum(1 for n in result if n['essid']!='Hidden')} ESSID)")

        return True, result

    except Exception as e:
        import traceback; traceback.print_exc()
        return False, str(e)

def detect_network_ip(bssid, lan_ip_from_csv):
    """Détecter l'IP d'un réseau WiFi"""
    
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

def get_network_details(bssid, channel="1", duration=10):
    """
    Capture rapide centrée sur un BSSID pour ressortir :
    – infos AP détaillées
    – liste des clients connectés
    """
    capture_base = f"/tmp/details_{bssid.replace(':','')}{int(time.time())}"
    cmd = [
        "sudo", Config.TOOLS["airodump-ng"],
        "--bssid", bssid,
        "--channel", str(channel),
        "--write-interval", "1",
        "--output-format", "csv",
        "--write", capture_base,
        Config.MONITOR_INTERFACE
    ]
    
    print(f"🔍 Analyse détaillée de {bssid} sur canal {channel}...")
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(duration)
    proc.terminate()
    time.sleep(1)

    csv_file = f"{capture_base}-01.csv"
    ap_info, clients = {}, []
    
    if not os.path.exists(csv_file):
        return {}, []

    try:
        with open(csv_file, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()

        parsing_ap, parsing_clients = False, False
        for line in lines:
            # Section AP
            if "BSSID, First time seen" in line:
                parsing_ap, parsing_clients = True, False
                continue
            if parsing_ap and "Station MAC" in line:
                parsing_ap, parsing_clients = False, True
                continue

            if parsing_ap and line.strip():
                parts = line.split(",")
                if len(parts) >= 14 and parts[0].strip().upper() == bssid.upper():
                    channel_num = parts[3].strip()
                    privacy = parts[5].strip()
                    cipher = parts[6].strip()
                    auth = parts[7].strip()
                    power = parts[8].strip()
                    beacons = parts[9].strip()
                    iv = parts[10].strip()
                    lan_ip = parts[11].strip()
                    id_length = parts[12].strip()
                    essid = parts[13].strip()
                    
                    # Calculer la fréquence
                    freq = "Unknown"
                    if channel_num.isdigit():
                        ch = int(channel_num)
                        if 1 <= ch <= 14:
                            freq = f"{2412 + (ch-1)*5} MHz"
                    
                    # Déterminer le fabricant basé sur l'OUI
                    vendor = get_vendor_from_oui(bssid)
                    
                    ap_info = {
                        "bssid": bssid,
                        "essid": essid if essid else "(hidden)",
                        "channel": channel_num,
                        "frequency": freq,
                        "privacy": privacy,
                        "cipher": cipher,
                        "authentication": auth,
                        "power": power,
                        "beacons": beacons,
                        "iv_packets": iv,
                        "lan_ip": lan_ip,
                        "id_length": id_length,
                        "first_seen": parts[1].strip(),
                        "last_seen": parts[2].strip(),
                        "vendor": vendor,
                        "speed": parts[4].strip()
                    }

            if parsing_clients and line.strip():
                parts = line.split(",")
                if len(parts) >= 6:
                    sta_mac = parts[0].strip()
                    first_seen = parts[1].strip()
                    last_seen = parts[2].strip()
                    power = parts[3].strip()
                    packets = parts[4].strip()
                    bssid_assoc = parts[5].strip()
                    probes = parts[6].strip() if len(parts) > 6 else ""
                    
                    if sta_mac and sta_mac != "Station MAC":
                        vendor_client = get_vendor_from_oui(sta_mac)
                        clients.append({
                            "mac": sta_mac,
                            "first_seen": first_seen,
                            "last_seen": last_seen,
                            "power": power,
                            "packets": packets,
                            "probes": probes,
                            "vendor": vendor_client
                        })

        # Nettoyer
        try: 
            os.remove(csv_file)
        except: 
            pass
            
        return ap_info, clients
        
    except Exception as e:
        print(f"❌ Erreur parsing détails: {e}")
        return {}, []

def get_vendor_from_oui(mac_address):
    """Identifier le fabricant basé sur l'OUI (3 premiers octets)"""
    if not mac_address or len(mac_address) < 8:
        return "Unknown"
    
    oui = mac_address[:8].upper().replace(':', '')
    
    # Base de données OUI simplifiée
    oui_db = {
        '00143E': 'Linksys',
        '001350': 'Linksys', 
        '14CF92': 'TP-Link',
        'F46D04': 'TP-Link',
        '2062E8': 'Netgear',
        '84832A': 'Netgear',
        '8C858C': 'Apple',
        'AC87A3': 'Apple',
        '342E37': 'Huawei',
        '5C571A': 'Huawei',
        '001B11': 'D-Link',
        '2C56DC': 'Asus',
        '002275': 'Belkin',
        '00E04C': 'Realtek',
        '000C42': 'Cisco',
        '001DD8': 'Tenda'
    }
    
    return oui_db.get(oui, f"Unknown ({oui})")

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WiFi Audit Framework - Dashboard Pro</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
            background: linear-gradient(135deg, #0a0a0a 0%, #1a1a2e 50%, #16213e 100%);
            color: #00ff00; 
            min-height: 100vh;
        }
        .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
        .header { 
            text-align: center; 
            padding: 30px 0; 
            border-bottom: 3px solid #00ff00; 
            margin-bottom: 30px; 
            background: rgba(0, 255, 0, 0.05);
            border-radius: 10px;
        }
        .header-flex {
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
        }
        .logo-title {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .logo {
            font-size: 2.5em;
            filter: drop-shadow(0 0 12px #00ff00aa);
        }
        .main-title {
            font-size: 2.1em;
            font-weight: 600;
            color: #00ff00;
            text-shadow: 0 0 8px #00ff0099;
        }
        .main-nav {
            display: flex;
            gap: 20px;
            align-items: center;
        }
        .nav-link {
            font-size: 1.1em;
            padding: 9px 22px;
            border-radius: 8px;
            text-decoration: none;
            color: #00ff00;
            background: rgba(0,255,0,0.05);
            font-weight: 500;
            letter-spacing: 0.5px;
            transition: background 0.2s, color 0.2s, box-shadow 0.2s;
        }
        .nav-link:hover, .nav-link:focus {
            background: linear-gradient(90deg,#00ff0080 10%,#00cc0080 90%);
            color: #111;
            box-shadow: 0 2px 15px #00ff0060;
        }
        .edu-link {
            background: linear-gradient(90deg, #0099ff 30%, #00ff99 100%);
            color: #000;
            font-weight: bold;
            box-shadow: 0 2px 16px #00ffcc40;
            border: 1px solid #00ffcc80;
            margin-left: 10px;
        }
        .edu-link:hover, .edu-link:focus {
            background: linear-gradient(90deg, #00ff99 10%, #0099ff 90%);
            color: #fff;
            box-shadow: 0 4px 24px #00ffccec;
        }
        .edu-icon {
            font-size: 1.1em;
            margin-right: 6px;
        }
        @media (max-width: 600px) {
            .header-flex {
                flex-direction: column;
                gap: 16px;
                align-items: flex-start;
            }
            .main-nav {
                width: 100%;
                justify-content: flex-start;
                gap: 10px;
            }
            .main-title {
                font-size: 1.4em;
            }
        }
        .header h1 { 
            font-size: 3em; 
            text-shadow: 0 0 20px #00ff00, 0 0 40px #00ff00; 
            margin-bottom: 10px;
        }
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
        
        /* MODAL DÉTAILS RÉSEAU */
        .details-modal {
            display: none;
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0, 0, 0, 0.9);
            z-index: 1000;
            overflow-y: auto;
        }
        .modal-content {
            max-width: 800px;
            margin: 40px auto;
            background: linear-gradient(135deg, #111 0%, #222 100%);
            border: 3px solid #00ff00;
            border-radius: 15px;
            padding: 30px;
            color: #00ff00;
        }
        .modal-header {
            text-align: center;
            margin-bottom: 30px;
            border-bottom: 2px solid #00ff00;
            padding-bottom: 15px;
        }
        .details-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
            margin-bottom: 30px;
        }
        .detail-item {
            background: rgba(0, 255, 0, 0.1);
            padding: 15px;
            border-radius: 8px;
            border-left: 4px solid #00ff00;
        }
        .detail-label {
            font-weight: bold;
            color: #00ff00;
            margin-bottom: 5px;
        }
        .detail-value {
            color: #fff;
            font-family: monospace;
        }
        .clients-section {
            margin-top: 30px;
        }
        .client-item {
            background: rgba(0, 255, 255, 0.1);
            padding: 15px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 4px solid #00ffff;
        }
        @media (max-width: 768px) {
            .details-grid { grid-template-columns: 1fr; }
        }
        
        /* NOUVELLES CLASSES POUR LE DASHBOARD */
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
        .network-item:hovimport csv
er { 
            background: rgba(0, 255, 0, 0.1); 
            border-left: 5px solid #00ff00;
        }
        .network-item.selected { 
            background: rgba(0, 255, 0, 0.2); 
            border-left: 5px solid #00ff00;
        }
        .logs { 
    background: linear-gradient(135deg, #000 0%, #111 100%);
    border: 2px solid #00ff00; 
    padding: 20px; 
    height: 450px; 
    overflow-y: auto; 
    font-family: 'Fira Code', 'Courier New', monospace; 
    font-size: 14px; 
    border-radius: 10px;
    line-height: 1.6;
    white-space: pre-wrap;
}

.logs div {
    margin: 2px 0;
    padding: 1px 0;
}

/* Styles pour différents types de logs */
.log-success { color: #00ff88 !important; font-weight: bold; }
.log-error { color: #ff4444 !important; font-weight: bold; }
.log-warning { color: #ffaa00 !important; }
.log-info { color: #00aaff !important; }
.log-section { color: #ff00ff !important; font-weight: bold; text-decoration: underline; }

/* Modal pour les logs d'attaque */
.attack-logs-modal {
    display: none;
    position: fixed;
    top: 0;
    left: 0;
    width: 100%;
    height: 100%;
    background: rgba(0, 0, 0, 0.95);
    z-index: 1001;
    overflow-y: auto;
}

.attack-logs-content {
    max-width: 1000px;
    margin: 20px auto;
    background: linear-gradient(135deg, #111 0%, #222 100%);
    border: 3px solid #00ff00;
    border-radius: 15px;
    padding: 30px;
    color: #00ff00;
}

.attack-logs-header {
    text-align: center;
    margin-bottom: 20px;
    border-bottom: 2px solid #00ff00;
    padding-bottom: 15px;
}

.attack-logs-display {
    background: linear-gradient(135deg, #000 0%, #111 100%);
    border: 2px solid #00ff00;
    padding: 20px;
    height: 500px;
    overflow-y: auto;
    font-family: 'Fira Code', 'Courier New', monospace;
    font-size: 13px;
    border-radius: 10px;
    line-height: 1.6;
    white-space: pre-wrap;
}

.attack-info-grid {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 15px;
    margin-bottom: 20px;
}

.attack-info-item {
    background: rgba(0, 255, 0, 0.1);
    padding: 10px;
    border-radius: 8px;
    border-left: 4px solid #00ff00;
    text-align: center;
}

.clickable-attack {
    cursor: pointer;
    transition: all 0.3s ease;
}

.training-link {
    background: linear-gradient(90deg, #ff6b6b 30%, #feca57 100%);
    color: #000;
    font-weight: bold;
    box-shadow: 0 2px 16px #ff6b6b40;
    border: 1px solid #ff6b6b80;
    margin-left: 10px;
}
.training-link:hover, .training-link:focus {
    background: linear-gradient(90deg, #feca57 10%, #ff6b6b 90%);
    color: #fff;
    box-shadow: 0 4px 24px #ff6b6bec;
}


.clickable-attack:hover {
    background: rgba(0, 255, 0, 0.15) !important;
    transform: translateX(5px);
    border-left: 5px solid #00ffff !important;
}

.evil-twin-btn {
    background: linear-gradient(45deg, #ff6b6b, #feca57);
    color: white;
    border: none;
    padding: 8px 16px;
    border-radius: 6px;
    cursor: pointer;
    font-weight: bold;
    margin: 2px;
    transition: all 0.3s ease;
}

.evil-twin-btn:hover {
    background: linear-gradient(45deg, #feca57, #ff6b6b);
    transform: translateY(-2px);
    box-shadow: 0 4px 12px rgba(255, 107, 107, 0.4);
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
        }
    </style>
</head>import csv

<body>
    <div class="container">
        <div class="header">
            <div class="header-flex">
                <div class="logo-title">
                    <span class="logo">🛡️</span>
                    <span class="main-title">WiFi Audit Framework Pro</span>
                </div>
                <nav class="main-nav">
                    <a href="/" class="nav-link">Accueil</a>
                    <a href="/edu" class="nav-link edu-link">🎓 Apprentissage</a>
                    <a href="/labs" class="nav-link training-link">🧪 LABS</a>
                </nav>
            </div>
        </div>
        
        <div class="warning">
            ⚠️ <strong>ATTENTION:</strong> Cet outil doit être utilisé uniquement sur vos propres réseaux ou avec autorisation écrite explicite. L'utilisation non autorisée est illégale.
        </div>
        
        <div class="section">
            <h2>📡 Scanner WiFi</h2>
            <button class="button" onclick="scanNetworks()">🔍 Scanner les réseaux</button>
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
                        <option value="PORTSCAN">Scan de Port</option>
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
                                <!-- AJOUTER ICI - OPTIONS WPS -->
                <div class="input-group" id="wpsOptions" style="display:none;">
                    <label>Mode d'attaque WPS:</label>
                    <select id="wpsMode">
                        <option value="auto">🔄 Automatique (recommandé)</option>
                        <option value="simulation">🎭 Simulation (démo rapide)</option>
                        <option value="real">⚔️ Attaque réelle (reaver/bully)</option>
                    </select>
                    <small style="color: #888; margin-top: 5px; display: block;">
                        Auto: scan + attaque | Simulation: démo | Réel: vraie attaque (lent)
                    </small>
                </div>

                <button class="button danger" onclick="startAttack()">🚀 Lancer l'attaque</button>
            </div>
            
            <div class="section">
                <h2>📊 Historique</h2>
                <button class="button" onclick="loadHistory()">📜 Charger l'historique</button>
                <div id="historyList"></div>
            </div>
        </div>
        
        <!-- NOUVEAU DASHBOARD DE VULNÉRABILITÉS -->
        <div id="vulnerabilityDashboard" class="vulnerability-dashboard">
            <div class="vuln-header">
                <h2>🚨 Dashboard de Vulnérabilités de Ports</h2>
                <p>Analyse détaillée des ports vulnérables et niveaux de sécurité</p>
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
            <h2>📝 Logs en temps réel</h2>
            <div id="logs" class="logs"></div>
            <button class="button" onclick="clearLogs()">🗑️ Effacer les logs</button>
        </div>
    </div>

    <!-- MODAL DÉTAILS RÉSEAU -->
    <div id="detailsModal" class="details-modal">
        <div class="modal-content">
            <div class="modal-header">
                <h2>🔍 Analyse Détaillée du Réseau</h2>
                <button class="button" onclick="closeDetails()">✖ Fermer</button>
            </div>
            <div id="detailsContent"></div>
        </div>
    </div>

    <script>
        let selectedNetwork = null;
        let currentScanResults = null;
        
        function addLog(message, type = 'info') {
    const logs = document.getElementById('logs');
    const timestamp = new Date().toLocaleTimeString('fr-FR', {hour12: false});
    const logEntry = document.createElement('div');
    
    // Nettoyer le message (supprimer émojis redondants)
    let cleanMessage = message.replace(/^🔓 \\[WPS\\] /, '');
    
    // Déterminer la classe CSS selon le contenu
    let className = 'log-info';
    if (cleanMessage.includes('✅') || cleanMessage.includes('RÉUSSIE')) {
        className = 'log-success';
    } else if (cleanMessage.includes('❌') || cleanMessage.includes('Erreur')) {
        className = 'log-error';
    } else if (cleanMessage.includes('⚠️')) {
        className = 'log-warning';
    } else if (cleanMessage.includes('===') || cleanMessage.includes('ÉTAPE')) {
        className = 'log-section';
    }
    
    logEntry.className = className;
    logEntry.innerHTML = `[${timestamp}] ${cleanMessage}`;
    
    logs.appendChild(logEntry);
    logs.scrollTop = logs.scrollHeight;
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
        
        async function scanNetworks() {
            addLog('🔍 Démarrage du scan WiFi...', 'info');
            showStatus('Scan en cours...', 'info');
            
            try {
                const response = await fetch('/api/scan');
                const data = await response.json();
                
                if (data.success) {
                    displayNetworks(data.networks);
                    addLog(`✅ Scan terminé: ${data.count} réseaux trouvés`, 'success');
                    showStatus(`${data.count} réseaux trouvés`, 'success');
                } else {
                    addLog(`❌ Erreur scan: ${data.error}`, 'error');
                    showStatus('Erreur lors du scan', 'error');
                }
            } catch (error) {
                addLog(`❌ Erreur réseau: ${error}`, 'error');
                showStatus('Erreur de connexion', 'error');
            }
        }
        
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
                    <small style="color: #888;">🔍 Cliquez pour voir les détails</small>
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
            
            // Récupérer les détails du réseau
            fetchNetworkDetails(network.bssid, network.channel);
        }
        
        async function fetchNetworkDetails(bssid, channel) {
            addLog('🔍 Récupération des détails du réseau...', 'info');
            
            try {
                const response = await fetch('/api/network/details', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ bssid: bssid, channel: channel })
                });
                
                const data = await response.json();
                
                if (data.success) {
                    displayNetworkDetails(data.info, data.clients);
                } else {
                    addLog(`❌ Erreur détails: ${data.error}`, 'error');
                }
            } catch (error) {
                addLog(`❌ Erreur réseau: ${error}`, 'error');
            }
        }
        
        function displayNetworkDetails(info, clients) {
            const content = document.getElementById('detailsContent');
            
            let html = `
                <div class="details-grid">
                    <div class="detail-item">
                        <div class="detail-label">📡 SSID</div>
                        <div class="detail-value">${info.essid}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🔗 BSSID</div>
                        <div class="detail-value">${info.bssid}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">📻 Canal</div>
                        <div class="detail-value">${info.channel}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🌊 Fréquence</div>
                        <div class="detail-value">${info.frequency}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🔒 Sécurité</div>
                        <div class="detail-value">${info.privacy}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🔐 Chiffrement</div>
                        <div class="detail-value">${info.cipher}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">📶 Puissance</div>
                        <div class="detail-value">${info.power} dBm</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🏭 Fabricant</div>
                        <div class="detail-value">${info.vendor}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">📦 Beacons</div>
                        <div class="detail-value">${info.beacons}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🔑 Paquets IV</div>
                        <div class="detail-value">${info.iv_packets}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">🌐 IP LAN</div>
                        <div class="detail-value">${info.lan_ip}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">⚡ Vitesse</div>
                        <div class="detail-value">${info.speed}</div>
                    </div>
                </div>
                
                <div class="clients-section">
                    <h3>👥 Clients Connectés (${clients.length})</h3>
            `;
            
            if (clients.length > 0) {
                clients.forEach(client => {
                    html += `
                        <div class="client-item">
                            <div><strong>📱 MAC:</strong> ${client.mac}</div>
                            <div><strong>🏭 Fabricant:</strong> ${client.vendor}</div>
                            <div><strong>📶 Signal:</strong> ${client.power} dBm</div>
                            <div><strong>📦 Paquets:</strong> ${client.packets}</div>
                            <div><strong>🔍 Probes:</strong> ${client.probes || 'Aucun'}</div>
                            <div><strong>⏰ Première vue:</strong> ${client.first_seen}</div>
                            <div><strong>⏰ Dernière vue:</strong> ${client.last_seen}</div>
                        </div>
                    `;
                });
            } else {
                html += '<p style="color: #888;">Aucun client détecté</p>';
            }
            
            html += '</div>';
            content.innerHTML = html;
            
            // Afficher le modal
            document.getElementById('detailsModal').style.display = 'block';
            
            addLog(`📊 Détails chargés: ${clients.length} clients connectés`, 'success');
        }
        
        function closeDetails() {
            document.getElementById('detailsModal').style.display = 'none';
        }
        
        function getSeverityLevel(port, service) {
            // Base de données des niveaux de sévérité par port
            const severityDb = {
                21: 'HIGH',     // FTP
                22: 'MEDIUM',   // SSH
                23: 'CRITICAL', // Telnet
                25: 'MEDIUM',   // SMTP
                53: 'LOW',      // DNS
                80: 'MEDIUM',   // HTTP
                135: 'HIGH',    // RPC
                139: 'HIGH',    // NetBIOS
                443: 'LOW',     // HTTPS
                445: 'CRITICAL',// SMB
                993: 'LOW',     // IMAPS
                995: 'LOW',     // POP3S
                3389: 'HIGH',   // RDP
                3306: 'HIGH',   // MySQL
                5432: 'HIGH',   // PostgreSQL
                1433: 'HIGH'    // MSSQL
            };
            
            return severityDb[port] || 'INFO';
        }
        
        function getVulnerabilityInfo(port, service) {
            // Base de données des vulnérabilités par port
            const vulnDb = {
                21: {
                    name: "FTP Service",
                    risks: ["Anonymous login", "Plaintext credentials", "Bounce attacks"],
                    description: "File Transfer Protocol - Risques de connexion anonyme et transmission en clair"
                },
                22: {
                    name: "SSH Service", 
                    risks: ["Weak algorithms", "Brute force", "Key exposure"],
                    description: "Secure Shell - Risques d'algorithmes faibles et attaques par force brute"
                },
                23: {
                    name: "Telnet Service",
                    risks: ["Plaintext transmission", "No encryption", "Credential exposure"],
                    description: "CRITIQUE: Transmission en clair, aucun chiffrement"
                },
                25: {
                    name: "SMTP Service",
                    risks: ["Open relay", "Email spoofing", "User enumeration"],
                    description: "Simple Mail Transfer Protocol - Risques de relais ouvert"
                },
                80: {
                    name: "HTTP Web Server",
                    risks: ["Unencrypted traffic", "XSS", "Directory traversal"],
                    description: "Serveur web non chiffré - Vulnérable aux attaques web"
                },
                135: {
                    name: "RPC Endpoint",
                    risks: ["RPC vulnerabilities", "Remote code execution"],
                    description: "Remote Procedure Call - Failles critiques possibles"
                },
                139: {
                    name: "NetBIOS Session",
                    risks: ["Information disclosure", "Null sessions"],
                    description: "NetBIOS - Risques de divulgation d'informations"
                },
                443: {
                    name: "HTTPS Web Server",
                    risks: ["SSL/TLS vulnerabilities", "Certificate issues"],
                    description: "Serveur web sécurisé - Vérifier la configuration SSL/TLS"
                },
                445: {
                    name: "SMB/CIFS Service",
                    risks: ["EternalBlue", "SMB relay", "Credential theft"],
                    description: "CRITIQUE: Vulnérable à EternalBlue et autres failles SMB"
                },
                3389: {
                    name: "RDP Service",
                    risks: ["BlueKeep", "Weak encryption", "Brute force"],
                    description: "Remote Desktop - Vulnérable à BlueKeep et attaques par force brute"
                },
                3306: {
                    name: "MySQL Database",
                    risks: ["Default credentials", "SQL injection", "Version disclosure"],
                    description: "Base de données MySQL - Risques de credentials par défaut"
                }
            };
            
            return vulnDb[port] || {
                name: `${service} Service`,
                risks: ["Service exposure", "Potential vulnerabilities"],
                description: `Service ${service} exposé - Analyse recommandée`
            };
        }
        
        function displayVulnerabilityDashboard(results) {
            const dashboard = document.getElementById('vulnerabilityDashboard');
            dashboard.style.display = 'block';
            
            // Compter les vulnérabilités par sévérité
            let counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
            let allPorts = [];
            
            // Parcourir tous les hôtes et leurs ports
            results.hosts.forEach(host => {
                host.open_ports.forEach(port => {
                    const severity = getSeverityLevel(port.port, port.service);
                    counts[severity]++;
                    
                    const vulnInfo = getVulnerabilityInfo(port.port, port.service);
                    allPorts.push({
                        host: host.ip,
                        port: port.port,
                        service: port.service,
                        version: port.version || 'Unknown',
                        severity: severity,
                        vulnInfo: vulnInfo
                    });
                });
            });
            
            // Mettre à jour les compteurs
            document.getElementById('criticalCount').textContent = counts.CRITICAL;
            document.getElementById('highCount').textContent = counts.HIGH;
            document.getElementById('mediumCount').textContent = counts.MEDIUM;
            document.getElementById('lowCount').textContent = counts.LOW;
            document.getElementById('infoCount').textContent = counts.INFO;
            
            // Afficher la liste des ports
            const portList = document.getElementById('portList');
            portList.innerHTML = '';
            
            // Trier par sévérité (CRITICAL en premier)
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
                `;
                
                portList.appendChild(portDiv);
            });
            
            // Faire défiler vers le dashboard
            dashboard.scrollIntoView({ behavior: 'smooth' });
        }
        
        // Fonction pour lancer l'attaque Evil Twin
function launchEvilTwin(bssid, ssid, channel) {
    if (!confirm(`⚠️ Lancer l'attaque Evil Twin sur '${ssid}' ?\n\nCette attaque est à des fins éducatives uniquement.`)) {
        return;
    }
    
    addLog(`🛰️ Lancement attaque Evil Twin sur ${ssid}...`);
    
    const duration = document.getElementById('evilTwinDuration')?.value || 300;
    
    fetch('/evil_twin_attack', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            bssid: bssid,
            ssid: ssid,
            channel: channel,
            duration: parseInt(duration)
        })
    })
    .then(response => response.json())
    .then(data => {
        if (data.success) {
            data.logs.forEach(log => addLog(log));
            addLog('✅ Attaque Evil Twin terminée');
            
            // Vérifier les credentials capturés
            checkEvilTwinCredentials();
        } else {
            data.logs.forEach(log => addLog(log));
            addLog('❌ Attaque Evil Twin échouée');
        }
    })
    .catch(error => {
        addLog(`❌ Erreur: ${error.message}`);
    });
}

// Fonction pour vérifier les credentials capturés
function checkEvilTwinCredentials() {
    fetch('/evil_twin_status')
    .then(response => response.json())
    .then(data => {
        if (data.success && data.credentials_count > 0) {
            addLog(`🎯 Credentials capturés: ${data.credentials_count}`);
            data.credentials.forEach(cred => {
                addLog(`📝 ${cred}`);
            });
        }
    })
    .catch(error => {
        console.error('Erreur vérification credentials:', error);
    });
}

// Ajouter le bouton Evil Twin dans l'interface réseau
function addEvilTwinButton(networkElement, bssid, ssid, channel) {
    const evilTwinBtn = document.createElement('button');
    evilTwinBtn.className = 'attack-btn evil-twin-btn';
    evilTwinBtn.innerHTML = '🛰️ Evil Twin';
    evilTwinBtn.onclick = () => launchEvilTwin(bssid, ssid, channel);
    
    const actionsDiv = networkElement.querySelector('.network-actions') || 
                      networkElement.appendChild(document.createElement('div'));
    actionsDiv.className = 'network-actions';
    actionsDiv.appendChild(evilTwinBtn);
}


        async function startAttack() {
            const attackType = document.getElementById('attackType').value;
            const target = document.getElementById('target').value;
            const channel = document.getElementById('channel').value;
            const duration = document.getElementById('duration').value;
            
            // Gestion spéciale pour WPS
            if (attackType === "WPS") {
                const mode = document.getElementById('wpsMode') ? 
                            document.getElementById('wpsMode').value : 'auto';
                
                addLog(`🚀 Lancement attaque WPS en mode ${mode}...`, 'info');
                
                try {
                    const response = await fetch('/wps_attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            bssid: target || '',  // Peut être vide pour scan auto
                            channel: parseInt(channel) || 6,
                            mode: mode
                        })
                    });
                    
                    const data = await response.json();
                    
                    if (data.success) {
                        addLog(`✅ Attaque WPS ${mode} réussie!`, 'success');
                    } else {
                        addLog(`❌ Attaque WPS ${mode} échouée`, 'error');
                    }
                    
                    if (data.logs && Array.isArray(data.logs)) {
                        data.logs.forEach(log => addLog(log, 'info'));
                    }
                    
                    return; // Sortir de la fonction pour WPS
                    
                } catch (error) {
                    addLog(`❌ Erreur WPS: ${error.message}`, 'error');
                    return;
                }
            }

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
                        body: JSON.stringify({
                            bssid: target,
                            duration: parseInt(duration)
                        })
                    });
                }// Dans startAttack(), ajoute cette condition
                else if (attackType === "WEP") {
                    addLog(`🚀 Lancement attaque WEP...`, 'info');
                    
                    response = await fetch('/wep_attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            bssid: target || '',
                            channel: parseInt(channel) || 6,
                            mode: 'auto'
                        })
                    });
                }
 
                
                else if (attackType === "PORTSCAN") {
                    response = await fetch('/port_scan_attack', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            bssid: target,
                            intensity: "medium",
                            max_hosts: 10
                        })
                    });
                } else {
                    const attackData = {
                        attackType: attackType,
                        target: target,
                        channel: parseInt(channel),
                        duration: parseInt(duration)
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
                    
                    // Affichage spécial pour Port Scan avec Dashboard
                    if (attackType === "PORTSCAN" && data.results) {
                        currentScanResults = data.results;
                        const r = data.results;
                        addLog(`📊 Résultats Port Scan:`, 'info');
                        addLog(`🎯 Hôtes scannés: ${r.total_hosts_scanned}`, 'info');
                        addLog(`🔓 Ports ouverts: ${r.open_ports_found}`, 'info');
                        addLog(`🚨 Vulnérabilités: ${r.vulnerabilities_found}`, 'info');
                        addLog(`⏱️ Durée: ${r.duration}s`, 'info');
                        
                        // Afficher le dashboard de vulnérabilités
                        displayVulnerabilityDashboard(r);
                    }
                } else {
                    addLog(`❌ Attaque ${attackType} échouée`, 'error');
                }
                
                if (data.logs && Array.isArray(data.logs)) {
                    data.logs.forEach(log => addLog(log, 'info'));
                } else if (data.logs) {
                    addLog(String(data.logs), 'info');
                } else {
                    addLog('❌ Aucun log retourné par le serveur', 'error');
                }
            } catch (error) {
                addLog(`❌ Erreur lors de l'attaque: ${error.message}`, 'error');
            }
        }
        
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
    
    attacks.slice(-10).reverse().forEach((attack, index) => {
        const attackDiv = document.createElement('div');
        attackDiv.className = 'network-item clickable-attack';
        
        // Calculer l'index réel dans le tableau original
        const originalIndex = attacks.length - 1 - index;
        
        attackDiv.innerHTML = `
            <strong>${attack.type}</strong> sur ${attack.target}<br>
            <em>${new Date(attack.timestamp).toLocaleString()}</em><br>
            <span style="color: ${attack.result === 'SUCCESS' ? '#00ff00' : '#ff0000'}">
                ${attack.result}
            </span><br>
            <div style="margin-top: 10px; display: flex; gap: 10px; align-items: center;">
                <small style="color: #888;">🔍 Cliquez pour voir les logs détaillés</small>
                <a href="/generate_pdf_by_index/${originalIndex}" target="_blank" 
                   style="background: linear-gradient(45deg, #e74c3c, #c0392b); 
                          color: white; border: none; padding: 5px 10px; 
                          border-radius: 15px; font-size: 11px; text-decoration: none;
                          display: inline-flex; align-items: center; gap: 5px;">
                    📄 PDF
                </a>
            </div>
        `;
        
        attackDiv.onclick = (e) => {
            if (!e.target.closest('a')) {
                showAttackLogs(attack);
            }
        };
        
        historyList.appendChild(attackDiv);
    });
}



async function showAttackLogs(attack) {
    try {
        addLog(`🔍 Chargement des logs de l'attaque ${attack.type}...`, 'info');
        
        const response = await fetch(`/api/attack/logs/${attack.id}`);
        const data = await response.json();
        
        if (data.success) {
            displayAttackLogsModal(data.logs);
        } else {
            addLog(`❌ Erreur: ${data.error}`, 'error');
        }
    } catch (error) {
        addLog(`❌ Erreur lors du chargement: ${error.message}`, 'error');
    }
}

function displayAttackLogsModal(logsData) {
    // Créer le modal s'il n'existe pas
    let modal = document.getElementById('attackLogsModal');
    if (!modal) {
        modal = document.createElement('div');
        modal.id = 'attackLogsModal';
        modal.className = 'attack-logs-modal';
        modal.innerHTML = `
            <div class="attack-logs-content">
                <div class="attack-logs-header">
                    <h2>📋 Logs Détaillés de l'Attaque</h2>
                    <button class="button" onclick="closeAttackLogs()">✖ Fermer</button>
                </div>
                <div class="attack-info-grid" id="attackInfoGrid"></div>
                <div class="attack-logs-display" id="attackLogsDisplay"></div>
            </div>
        `;
        document.body.appendChild(modal);
    }
    
    // Remplir les informations de l'attaque
    const infoGrid = document.getElementById('attackInfoGrid');
    infoGrid.innerHTML = `
        <div class="attack-info-item">
            <div style="font-weight: bold;">Type d'attaque</div>
            <div>${logsData.attack_type}</div>
        </div>
        <div class="attack-info-item">
            <div style="font-weight: bold;">Cible</div>
            <div>${logsData.target}</div>
        </div>
        <div class="attack-info-item">
            <div style="font-weight: bold;">Résultat</div>
            <div style="color: ${logsData.result === 'SUCCESS' ? '#00ff00' : '#ff0000'}">${logsData.result}</div>
        </div>
    `;
    
    // Afficher les logs
    const logsDisplay = document.getElementById('attackLogsDisplay');
    logsDisplay.innerHTML = '';
    
    logsData.logs.forEach(log => {
        const logLine = document.createElement('div');
        
        // Appliquer les styles selon le contenu
        let className = '';
        if (log.includes('✅') || log.includes('RÉUSSIE')) {
            className = 'log-success';
        } else if (log.includes('❌') || log.includes('Erreur')) {
            className = 'log-error';
        } else if (log.includes('⚠️')) {
            className = 'log-warning';
        } else if (log.includes('===') || log.includes('ÉTAPE')) {
            className = 'log-section';
        }
        
        logLine.className = className;
        logLine.textContent = log;
        logsDisplay.appendChild(logLine);
    });
    
    // Afficher le modal
    modal.style.display = 'block';
    
    addLog(`📊 Logs de l'attaque ${logsData.attack_type} affichés`, 'success');
}

function closeAttackLogs() {
    const modal = document.getElementById('attackLogsModal');
    if (modal) {
        modal.style.display = 'none';
    }
}

        
        // Fermer le modal si on clique à l'extérieur
        window.onclick = function(event) {
            const modal = document.getElementById('detailsModal');
            if (event.target === modal) {
                closeDetails();
            }
        }
        
        setInterval(() => {
            if (document.getElementById('logs').children.length > 100) {
                clearLogs();
            }
        }, 5000);
        
        addLog('🛡️ WiFi Audit Framework Pro initialisé', 'success');
        addLog('🔍 Dashboard de vulnérabilités intégré', 'info');
        addLog('📡 Cliquez sur un réseau pour voir les détails', 'info');

     
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/scan', methods=['GET'])
def api_scan():
    """Route de scan WiFi utilisant la fonction intégrée"""
    try:
        success, result = scan_wifi_networks(duration=30)
        
        if success:
            return jsonify({
                "success": True,
                "networks": result,
                "count": len(result)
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

@app.route('/api/network/details', methods=['POST'])
def api_network_details():
    """Route pour récupérer les détails d'un réseau spécifique"""
    try:
        data = request.get_json()
        bssid = data.get("bssid", "")
        channel = data.get("channel", "1")
        
        if not bssid:
            return jsonify({"success": False, "error": "BSSID manquant"}), 400

        info, clients = get_network_details(bssid, channel, duration=15)
        
        return jsonify({
            "success": True,
            "info": info,
            "clients": clients
        })
        
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

@app.route('/port_scan_attack', methods=['POST'])
def port_scan_attack_route():
    """Route pour l'attaque de scan de ports avec dashboard"""
    try:
        data = request.get_json()
        bssid = data.get('bssid')
        intensity = data.get('intensity', 'medium')
        max_hosts = data.get('max_hosts', 10)
        
        if not bssid:
            return jsonify({"success": False, "logs": ["BSSID manquant"]})
        
        attack = PortScanAttack()
        success, results = attack.port_scan_attack(bssid, intensity, max_hosts)
        
        return jsonify({
            "success": success,
            "logs": attack.logs,
            "results": results
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "logs": [f"Erreur: {str(e)}"]
        })

@app.route('/api/attack/start', methods=['POST'])
def api_attack_start():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "JSON manquant"}), 400
        
        attack_type = data.get("attackType", "").upper()
        target = data.get("target", "")
        
        if not attack_type or not target:
            return jsonify({"error": "Type d'attaque ou cible manquant"}), 400
        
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
        
        return jsonify({
            "success": success,
            "logs": logs if logs else [],
            "target": target,
            "attack_type": attack_type
        })
        
    except Exception as e:
        logger.log_error(f"Erreur API attaque: {e}")
        return jsonify({
            "success": False,
            "error": str(e),
            "logs": [f"[-] Erreur: {str(e)}"]
        }), 500

@app.route('/api/attacks/history', methods=['GET'])
def api_attack_history():
    try:
        history = logger.get_attack_history()
        return jsonify({
            "success": True,
            "attacks": history
        })
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500

@app.route('/api/attack/logs/<attack_id>', methods=['GET'])
def api_get_attack_logs(attack_id):
    """Récupérer les logs détaillés d'une attaque"""
    try:
        logs_data = logger.get_attack_logs(attack_id)
        
        if logs_data:
            return jsonify({
                "success": True,
                "logs": logs_data
            })
        else:
            return jsonify({
                "success": False,
                "error": "Logs non trouvés"
            }), 404
            
    except Exception as e:
        return jsonify({
            "success": False,
            "error": str(e)
        }), 500



@app.route('/wpa_attack', methods=['POST'])
def wpa_attack():
    print("🔍 Route /wpa_attack appelée")
    try:
        data = request.get_json()
        bssid = data.get('bssid')
        duration = data.get('duration', 120)
        if not bssid:
            return jsonify({"success": False, "logs": ["[-] BSSID manquant"]})
        wpa = WPAAttack()
        success, logs = wpa.wpa_attack(bssid, duration=duration)
        return jsonify({"success": success, "logs": logs if logs else []})
    except Exception as e:
        return jsonify({"success": False, "logs": [f"[-] Erreur: {str(e)}"]})

@app.route('/wps_attack', methods=['POST'])
def wps_attack_route():
    """Route WPS OneShot Pixie Dust - Version corrigée"""
    try:
        # Validation des données d'entrée
        data = request.get_json()
        if not data:
            return jsonify({
                "success": False,
                "message": "Données JSON requises",
                "logs": ["❌ Aucune donnée JSON reçue"]
            }), 400
        
        # Extraction des paramètres
        bssid = data.get('bssid', '').strip()
        channel = data.get('channel', 6)
        mode = data.get('mode', 'detailed')
        
        print(f"🔓 [WPS] Attaque WPS - BSSID: {bssid or 'AUTO'}, Canal: {channel}")
        
        # Fonction worker asynchrone
        def wps_attack_worker():
            try:
                from core.attacks.wps_attack import WPSAttack
                wps_attacker = WPSAttack()
                success, logs = wps_attacker.attack_wps(
                    target_bssid=bssid if bssid else None,
                    channel=channel,
                    mode=mode
                )
                print(f"[DEBUG] WPS terminé - Succès: {success}")
            except Exception as e:
                print(f"[ERROR] WPS Worker: {e}")
        
        # Lancer l'attaque en arrière-plan
        threading.Thread(target=wps_attack_worker, daemon=True).start()
        
        # Réponse JSON correcte
        response_data = {
            "success": True,
            "message": "Attaque WPS démarrée",
            "logs": [
                f"🚀 Attaque WPS initialisée",
                f"🎯 Cible: {bssid or 'Auto-sélection'}",
                f"📡 Canal: {channel}",
                f"⚡ Mode: {mode}"
            ],
            "attack_type": "WPS_ONESHOT",
            "method": "Pixie Dust"
        }
        
        # Réponse avec Content-Type explicite
        response = jsonify(response_data)
        response.headers['Content-Type'] = 'application/json; charset=utf-8'
        return response
        
    except Exception as e:
        print(f"[ERROR] Route WPS: {e}")
        
        error_response = {
            "success": False,
            "message": f"Erreur WPS: {str(e)}",
            "logs": [f"❌ Erreur: {str(e)}"]
        }
        
        response = jsonify(error_response)
        response.headers['Content-Type'] = 'application/json; charset=utf-8'
        return response, 500


@app.route('/wep_attack', methods=['POST'])
def wep_attack_route():
    """Route WEP Attack propre"""
    try:
        data = request.get_json()
        bssid = data.get('bssid', '')
        channel = data.get('channel', 6)
        mode = data.get('mode', 'auto')
        
        print(f"🔓 [WEP] Attaque IV - BSSID: {bssid}")
        
        wep_attack = WEPAttack()
        success, logs = wep_attack.attack_wep(
            target_bssid=bssid if bssid else None,
            channel=channel,
            mode=mode
        )
        
        return jsonify({
            "success": success,
            "logs": logs,
            "attack_type": "WEP",
            "method": "IV Attack"
        })
        
    except Exception as e:
        return jsonify({
            "success": False,
            "logs": [f"❌ Erreur WEP: {str(e)}"]
        })


@app.route('/download_captures')
def download_captures():
    """Télécharger le fichier des captures"""
    try:
        if os.path.exists('captures/evil_twin_credentials.txt'):
            return send_from_directory('captures', 'evil_twin_credentials.txt', as_attachment=True)
        else:
            return jsonify({'error': 'Aucun fichier de capture trouvé'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

app.register_blueprint(edu)

@app.route('/labs')
def training_interface():
    """Interface d'entraînement avancée"""
    try:
        with open('labs/index.html', 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Module d'entraînement non trouvé", 404    

@app.route('/scenarios/evil-twin')
def evil_twin_scenario():
    try:
        with open('labs/scenarios/evil-twin.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario Evil Twin non trouvé",404

@app.route('/scenarios/evil-twin.html')
def evil_twin_scenario_html():
    return send_from_directory('labs/scenarios','evil-twin.html')

@app.route('/scenarios/detection')
def detection_scenario():  # ✅ Unique name
    try:
        with open('labs/scenarios/detection.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario Detection non trouvé",404

@app.route('/scenarios/detection.html')
def detection_scenario_html():  # ✅ Unique name
    return send_from_directory('labs/scenarios','detection.html')

@app.route('/scenarios/mitm')
def mitm_scenario():  # ✅ Unique name
    try:
        with open('labs/scenarios/mitm.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario MITM non trouvé",404

@app.route('/scenarios/mitm.html')
def mitm_scenario_html():  # ✅ Unique name
    return send_from_directory('labs/scenarios','mitm.html')

@app.route('/scenarios/traffic-analysis')
def traffic_analysis_scenario():  # ✅ Unique name
    try:
        with open('labs/scenarios/traffic-analysis.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario Traffic Analysis non trouvé",404

@app.route('/scenarios/traffic-analysis.html')
def traffic_analysis_scenario_html():  # ✅ Unique name
    return send_from_directory('labs/scenarios','traffic-analysis.html')

@app.route('/scenarios/fake-wifi')
def fake_wifi_scenario():
    try:
        with open('labs/scenarios/fake-wifi.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario Fake WiFi non trouvé",404

@app.route('/scenarios/fake-wifi.html')
def fake_wifi_scenario_html():
    return send_from_directory('labs/scenarios','fake-wifi.html')

# Route pour WiFi Simulation
@app.route('/scenarios/wifi-simulation')
def wifi_simulation_scenario():
    try:
        with open('labs/scenarios/wifi-simulation.html','r',encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return "Scénario WiFi Simulation non trouvé",404

@app.route('/scenarios/wifi-simulation.html')
def wifi_simulation_scenario_html():
    return send_from_directory('labs/scenarios','wifi-simulation.html')

@app.route('/generate_pdf_by_index/<int:attack_index>')
def generate_pdf_by_index(attack_index):
    """Génère un PDF en utilisant l'index de l'attaque - MÉTHODE FIABLE"""
    try:
        attacks_file = "logs/attacks.json"
        if not os.path.exists(attacks_file):
            return jsonify({"error": "Fichier d'historique non trouvé"}), 404
        
        with open(attacks_file, 'r') as f:
            attacks_data = json.load(f)
        
        # Vérifier que l'index est valide
        if attack_index < 0 or attack_index >= len(attacks_data):
            return jsonify({"error": f"Index invalide: {attack_index}"}), 404
        
        target_attack = attacks_data[attack_index]
        
        # Générer le PDF
        pdf_generator = SimplePDFGenerator()
        
        pdf_filename = f"rapport_{target_attack.get('type', 'attack')}_index_{attack_index}.pdf"
        
        temp_dir = tempfile.gettempdir()
        pdf_path = os.path.join(temp_dir, pdf_filename)
        
        success, message = pdf_generator.generate_from_existing_data(target_attack, pdf_path)
        
        if success:
            return send_file(
                pdf_path,
                as_attachment=True,
                download_name=pdf_filename,
                mimetype='application/pdf'
            )
        else:
            return jsonify({"error": f"Erreur génération PDF: {message}"}), 500
            
    except Exception as e:
        return jsonify({"error": f"Erreur: {str(e)}"}), 500



@app.route('/debug_attacks')
def debug_attacks():
    """Route de diagnostic pour voir la structure des attaques"""
    try:
        attacks_file = "logs/attacks.json"
        if os.path.exists(attacks_file):
            with open(attacks_file, 'r') as f:
                attacks_data = json.load(f)
            
            # Afficher les 3 premières attaques pour debug
            debug_info = {
                "total_attacks": len(attacks_data),
                "sample_attacks": attacks_data[:3] if attacks_data else [],
                "available_fields": list(attacks_data[0].keys()) if attacks_data else []
            }
            return jsonify(debug_info)
        else:
            return jsonify({"error": "Fichier attacks.json non trouvé"})
    except Exception as e:
        return jsonify({"error": str(e)})

if __name__ == '__main__':
    print("🔍 WiFi Audit Framework Pro démarré")
    print("📡 Interface web: http://localhost:5000")
    print("🔍 Dashboard de vulnérabilités intégré")
    print("🚨 Interface de sécurité avancée")
    print("📡 Cliquez sur un réseau pour voir les détails complets")
    app.run(host='127.0.0.1', port=5000, debug=True)
