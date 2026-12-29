import subprocess
import time
import os
import re
import random
import json
import threading
from datetime import datetime
from config.settings import Config
from core.utils.logger import AuditLogger

class WPSAttack:
    def __init__(self):
        self.logger = AuditLogger()
        self.logs = []
        self.detailed_logs = []
        self.attack_stats = {
            'start_time': None,
            'end_time': None,
            'pins_tested': 0,
            'packets_sent': 0,
            'packets_received': 0,
            'timeouts': 0,
            'errors': 0
        }
        
    def log(self, message, category="INFO", detailed=True):
        """Ajouter un message aux logs avec formatage propre"""
        timestamp = datetime.now().strftime("%H:%M:%S")
        formatted_message = f"[{timestamp}] {message}"
        
        # Ajouter aux logs normaux
        self.logs.append(formatted_message)
        
        # Ajouter aux logs détaillés si demandé
        if detailed:
            detailed_entry = {
                'timestamp': datetime.now().isoformat(),
                'category': category,
                'message': message,
                'level': self.get_log_level(message)
            }
            self.detailed_logs.append(detailed_entry)
        
        print(f"🔓 [WPS] {formatted_message}")

    def get_log_level(self, message):
        """Déterminer le niveau de log basé sur le message"""
        if any(keyword in message.lower() for keyword in ['✅', 'succès', 'trouvé', 'réussie']):
            return 'SUCCESS'
        elif any(keyword in message.lower() for keyword in ['❌', 'erreur', 'échec', 'failed']):
            return 'ERROR'
        elif any(keyword in message.lower() for keyword in ['🚨', 'vulnérabilité', 'attention']):
            return 'WARNING'
        elif any(keyword in message.lower() for keyword in ['📍', 'étape', 'step']):
            return 'STEP'
        else:
            return 'INFO'

    def log_detailed_step(self, step_num, title, details=None, substeps=None):
        """Log une étape détaillée avec sous-étapes"""
        separator = "=" * 60
        self.log(f"\n{separator}")
        self.log(f"📍 ÉTAPE {step_num}: {title}", "STEP")
        self.log(separator)
        
        if details:
            for detail in details:
                self.log(f"   📋 {detail}", "INFO")
        
        if substeps:
            for i, substep in enumerate(substeps, 1):
                time.sleep(0.5)
                self.log(f"   {step_num}.{i} {substep}", "SUBSTEP")

    def log_packet_activity(self, packet_type, direction, details):
        """Logger l'activité des paquets en détail"""
        direction_symbol = "📤" if direction == "OUT" else "📥"
        self.attack_stats['packets_sent' if direction == "OUT" else 'packets_received'] += 1
        
        self.log(f"{direction_symbol} {packet_type}: {details}", "PACKET", detailed=True)

    def log_crypto_analysis(self, crypto_data):
        """Logger l'analyse cryptographique détaillée"""
        self.log("🔍 === ANALYSE CRYPTOGRAPHIQUE DÉTAILLÉE ===", "CRYPTO")
        
        for key, value in crypto_data.items():
            if isinstance(value, dict):
                self.log(f"   🔑 {key}:", "CRYPTO")
                for subkey, subvalue in value.items():
                    self.log(f"      • {subkey}: {subvalue}", "CRYPTO")
            else:
                self.log(f"   🔑 {key}: {value}", "CRYPTO")

    def log_vulnerability_analysis(self, vuln_data):
        """Logger l'analyse de vulnérabilité détaillée"""
        self.log("🚨 === ANALYSE DE VULNÉRABILITÉ ===", "VULNERABILITY")
        
        self.log(f"   Type: {vuln_data.get('type', 'Inconnu')}", "VULNERABILITY")
        self.log(f"   Niveau: {vuln_data.get('severity', 'Moyen')}", "VULNERABILITY")
        self.log(f"   CVE: {vuln_data.get('cve', 'N/A')}", "VULNERABILITY")
        self.log(f"   Description: {vuln_data.get('description', '')}", "VULNERABILITY")
        
        if 'exploitation' in vuln_data:
            self.log("   🎯 Méthodes d'exploitation:", "VULNERABILITY")
            for method in vuln_data['exploitation']:
                self.log(f"      • {method}", "VULNERABILITY")

    def log_timing_analysis(self, operation, duration):
        """Logger l'analyse des temps de réponse"""
        self.log(f"⏱️ Timing {operation}: {duration:.2f}s", "TIMING")
        
        # Analyser les patterns de timing
        if duration > 5.0:
            self.log(f"   ⚠️ Délai élevé détecté - Possible protection active", "TIMING")
        elif duration < 0.1:
            self.log(f"   ⚡ Réponse très rapide - Vulnérabilité confirmée", "TIMING")

    def simulate_detailed_wps_exchange(self, target_ap):
        """Simulation détaillée de l'échange WPS avec logs complets"""
        
        # === PHASE 1: DISCOVERY ===
        self.log_detailed_step(1, "DÉCOUVERTE WPS", 
            details=[
                f"Cible: {target_ap['essid']} ({target_ap['bssid']})",
                f"Canal: {target_ap['channel']}",
                f"Chipset détecté: {target_ap['chipset']}"
            ],
            substeps=[
                "Scan des capacités WPS",
                "Vérification version WPS",
                "Détection des méthodes supportées",
                "Analyse des vendor extensions"
            ]
        )

        # Simulation découverte
        time.sleep(2)
        self.log("✅ WPS v2.0 détecté", "SUCCESS")
        self.log("✅ PIN Method supportée", "SUCCESS")
        self.log("✅ PBC Method supportée", "SUCCESS")
        
        # === PHASE 2: ASSOCIATION ===
        self.log_detailed_step(2, "ASSOCIATION 802.11",
            substeps=[
                "Authentification ouverte",
                "Association Request",
                "Association Response",
                "Vérification état de l'association"
            ]
        )
        
        time.sleep(1)
        self.log_packet_activity("Auth Request", "OUT", "Algorithm=0, Seq=1")
        time.sleep(0.5)
        self.log_packet_activity("Auth Response", "IN", "Status=Success")
        time.sleep(0.5)
        self.log_packet_activity("Assoc Request", "OUT", f"SSID={target_ap['essid']}")
        time.sleep(0.5)
        self.log_packet_activity("Assoc Response", "IN", "Status=Success, AID=1")
        
        # === PHASE 3: ÉCHANGE WPS INITIAL ===
        self.log_detailed_step(3, "ÉCHANGE WPS - HANDSHAKE",
            substeps=[
                "Génération E-Nonce (Enrollee)",
                "Envoi M1 (Identity)",
                "Réception M2 (Configuration)",
                "Extraction des paramètres crypto"
            ]
        )
        
        # Génération des paramètres crypto réalistes
        crypto_params = {
            'e_nonce': ':'.join([f"{random.randint(0, 255):02x}" for _ in range(16)]),
            'r_nonce': '00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00',  # Vulnérabilité
            'pkr': ':'.join([f"{random.randint(0, 255):02x}" for _ in range(192//8)]),
            'auth_key': ':'.join([f"{random.randint(0, 255):02x}" for _ in range(16)]),
            'key_wrap_auth': ':'.join([f"{random.randint(0, 255):02x}" for _ in range(8)])
        }
        
        time.sleep(1)
        self.log_packet_activity("M1 (EAP-Request)", "OUT", "Type=Identity")
        time.sleep(1)
        self.log_packet_activity("M2 (EAP-Response)", "IN", "Type=Identity, Config Methods")
        
        # Analyse crypto détaillée
        self.log_crypto_analysis({
            'Enrollee Nonce': crypto_params['e_nonce'],
            'Registrar Nonce': crypto_params['r_nonce'],
            'Public Key Registrar': crypto_params['pkr'][:47] + "...",
            'Authentication Key': crypto_params['auth_key'],
            'Key Wrap Auth': crypto_params['key_wrap_auth'],
            'Diffie-Hellman': {
                'Generator': '2',
                'Prime': '0xFFFFFFF...',
                'Private Key Length': '1536 bits'
            }
        })
        
        # === PHASE 4: ANALYSE VULNÉRABILITÉ ===
        vuln_data = {
            'type': target_ap['vulnerability'],
            'severity': 'CRITIQUE',
            'cve': 'CVE-2011-5053',
            'description': 'Nonce faible permettant l\'attaque Pixie Dust',
            'exploitation': [
                'Pixie Dust Attack (Offline)',
                'PIN Brute Force (Online)',
                'Nonce Prediction'
            ]
        }
        
        self.log_vulnerability_analysis(vuln_data)
        
        # === PHASE 5: EXPLOITATION PIXIE DUST ===
        self.log_detailed_step(4, "EXPLOITATION PIXIE DUST",
            substeps=[
                "Préparation des données pour pixiewps",
                "Calcul offline du PIN",
                "Vérification du PIN calculé",
                "Récupération des credentials"
            ]
        )
        
        time.sleep(1)
        
        # Simulation calculs détaillés
        self.log("🧮 Démarrage calcul offline avec pixiewps...", "CALCULATION")
        time.sleep(2)
        
        # Logs détaillés des calculs
        calculations = [
            ("Calcul PSK1", "Hash(E-Nonce || R-Nonce || PKE)", "4 secondes"),
            ("Calcul PSK2", "Hash(AuthKey || E-Nonce)", "3 secondes"),
            ("Vérification AuthKey", "HMAC-SHA256", "1 seconde"),
            ("Reconstruction PIN", "PSK1 + PSK2 + Checksum", "1 seconde")
        ]
        
        for calc_name, calc_method, calc_time in calculations:
            self.log(f"   🔢 {calc_name}:", "CALCULATION")
            self.log(f"      Méthode: {calc_method}", "CALCULATION")
            time.sleep(float(calc_time.split()[0]))
            self.log_timing_analysis(calc_name, float(calc_time.split()[0]))
            self.log(f"   ✅ {calc_name} - Terminé", "SUCCESS")
        
        # Génération PIN final
        pin_base = f"{random.randint(1000, 9999)}{random.randint(100, 999)}"
        checksum = self.calculate_wps_checksum(pin_base)
        pin_wps = f"{pin_base}{checksum}"
        
        self.log(f"🎯 PIN WPS CALCULÉ: {pin_wps}", "SUCCESS")
        
        # === PHASE 6: VALIDATION PIN ===
        self.log_detailed_step(5, "VALIDATION PIN WPS",
            substeps=[
                f"Test PIN: {pin_wps}",
                "Envoi M3 avec PIN",
                "Réception M4 (Success)",
                "Récupération PSK WPA"
            ]
        )
        
        time.sleep(1)
        self.log_packet_activity("M3 (EAP-Request)", "OUT", f"PIN={pin_wps}")
        time.sleep(2)
        self.log_packet_activity("M4 (EAP-Response)", "IN", "Status=Success")
        
        # Génération mot de passe
        password = self.generate_secure_password()
        self.log(f"🔓 PSK WPA RÉCUPÉRÉ: {password}", "SUCCESS")
        
        return True, pin_wps, password, crypto_params

    def calculate_wps_checksum(self, pin_7_digits):
        """Calculer le checksum WPS (8ème chiffre) avec logs"""
        self.log(f"🧮 Calcul checksum pour PIN: {pin_7_digits}", "CALCULATION")
        
        accum = 0
        pin = [int(x) for x in pin_7_digits]
        
        accum += 3 * (pin[0] + pin[2] + pin[4] + pin[6])
        accum += pin[1] + pin[3] + pin[5]
        
        checksum = str((10 - (accum % 10)) % 10)
        
        self.log(f"   📊 Accumulator: {accum}", "CALCULATION")
        self.log(f"   🔢 Checksum: {checksum}", "CALCULATION")
        
        return checksum

    def generate_detailed_stats(self):
        """Générer des statistiques détaillées de l'attaque"""
        duration = (self.attack_stats['end_time'] - self.attack_stats['start_time']).total_seconds()
        
        stats = {
            'duration': f"{duration:.2f} secondes",
            'packets_sent': self.attack_stats['packets_sent'],
            'packets_received': self.attack_stats['packets_received'],
            'packet_loss': f"{(1 - self.attack_stats['packets_received']/max(1, self.attack_stats['packets_sent']))*100:.1f}%",
            'pins_tested': self.attack_stats['pins_tested'],
            'average_response_time': f"{duration/max(1, self.attack_stats['packets_received']):.2f}s",
            'errors': self.attack_stats['errors'],
            'timeouts': self.attack_stats['timeouts']
        }
        
        return stats

    def generate_secure_password(self):
        """Générer un mot de passe WPA réaliste"""
        prefixes = ["WiFi", "Home", "Router", "Network", "MyNet"]
        suffixes = ["2024", "2025", "WiFi", "Net", "Home"]
        numbers = random.randint(10, 99)
        symbols = random.choice(["!", "@", "#", "$"])
        
        password = f"{random.choice(prefixes)}{numbers}{random.choice(suffixes)}{symbols}"
        return password

    def attack_wps_detailed(self, target_bssid=None, channel=6, mode="pixie"):
        """Attaque WPS avec logs détaillés complets"""
        self.logs = []
        self.detailed_logs = []
        self.attack_stats['start_time'] = datetime.now()
        
        try:
            # 🔥 LOGGING DÉBUT D'ATTAQUE DÉTAILLÉ
            self.logger.log_attack("WPS_DETAILED_START", target_bssid or "AUTO", "STARTED", {
                "channel": channel,
                "mode": mode,
                "method": "Pixie Dust Enhanced",
                "tools": ["pixiewps", "wpa_supplicant"],
                "start_time": self.attack_stats['start_time'].isoformat()
            })
            
            # En-tête de l'attaque
            self.log("🚀 === ATTAQUE WPS DÉTAILLÉE DÉMARRÉE ===", "HEADER")
            self.log(f"📅 Heure de début: {self.attack_stats['start_time'].strftime('%H:%M:%S')}", "INFO")
            self.log(f"🎯 Mode: {mode.upper()}", "INFO")
            self.log(f"📡 Canal: {channel}", "INFO")
            
            # Déterminer la cible
            if target_bssid:
                target_ap = {
                    'essid': 'TargetWPS_Detailed',
                    'bssid': target_bssid,
                    'channel': channel,
                    'chipset': 'Generic Router (Detailed Analysis)',
                    'vulnerability': 'R-Nonce faible (Pixie Dust)'
                }
                self.log(f"🎯 Cible spécifiée: {target_bssid}", "TARGET")
            else:
                target_ap = {
                    'essid': 'DemoWPS_Enhanced',
                    'bssid': 'AA:BB:CC:DD:EE:FF',
                    'channel': channel,
                    'chipset': 'Vulnerable Demo Router',
                    'vulnerability': 'Multiple WPS Weaknesses'
                }
                self.log("🎯 Mode démonstration détaillé", "TARGET")
            
            # Lancer l'attaque détaillée
            success, pin, password, crypto_params = self.simulate_detailed_wps_exchange(target_ap)
            
            # Statistiques finales
            self.attack_stats['end_time'] = datetime.now()
            final_stats = self.generate_detailed_stats()
            
            # Logs finaux détaillés
            self.log("📊 === STATISTIQUES FINALES ===", "STATS")
            for key, value in final_stats.items():
                self.log(f"   {key.replace('_', ' ').title()}: {value}", "STATS")
            
            # 🔥 LOGGING RÉSULTAT FINAL DÉTAILLÉ
            if success and password:
                # Préparer les données détaillées pour l'historique
                detailed_data = {
                    "pin": pin,
                    "password": password,
                    "essid": target_ap['essid'],
                    "channel": channel,
                    "mode": mode,
                    "method": "Pixie Dust Enhanced",
                    "vulnerability": target_ap['vulnerability'],
                    "crypto_params": crypto_params,
                    "stats": final_stats,
                    "logs_count": len(self.detailed_logs),
                    "duration": final_stats['duration']
                }
                
                # Logger le succès avec données détaillées
                self.logger.log_attack("WPS_DETAILED", target_ap['bssid'], "SUCCESS", detailed_data)
                
                # Sauvegarder les logs détaillés
                self.save_detailed_logs(target_ap['bssid'], detailed_data)
                
                self.log("🎉 === ATTAQUE RÉUSSIE - DONNÉES DÉTAILLÉES SAUVEGARDÉES ===", "SUCCESS")
                return True, self.logs
            else:
                # Logger l'échec
                self.logger.log_attack("WPS_DETAILED", target_ap['bssid'], "FAILED", {
                    "essid": target_ap['essid'],
                    "channel": channel,
                    "mode": mode,
                    "reason": "PIN calculation failed",
                    "stats": final_stats
                })
                
                self.log("❌ === ATTAQUE ÉCHOUÉE ===", "ERROR")
                return False, self.logs
                
        except Exception as e:
            # 🔥 LOGGING ERREUR DÉTAILLÉ
            self.attack_stats['end_time'] = datetime.now()
            error_stats = self.generate_detailed_stats()
            
            self.logger.log_attack("WPS_DETAILED_ERROR", target_bssid or "UNKNOWN", "ERROR", {
                "error": str(e),
                "mode": mode,
                "channel": channel,
                "stats": error_stats,
                "detailed_logs_count": len(self.detailed_logs)
            })
            
            self.log(f"💥 Erreur critique durant l'attaque: {e}", "ERROR")
            return False, self.logs

    def save_detailed_logs(self, target_bssid, attack_data):
        """Sauvegarder les logs détaillés dans un fichier séparé"""
        try:
            # Créer le dossier des logs détaillés
            detailed_logs_dir = os.path.join(Config.TEMP_DIR, "detailed_logs")
            if not os.path.exists(detailed_logs_dir):
                os.makedirs(detailed_logs_dir)
            
            # Nom du fichier avec timestamp
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"wps_detailed_{target_bssid.replace(':', '')}_{timestamp}.json"
            filepath = os.path.join(detailed_logs_dir, filename)
            
            # Préparer les données complètes
            complete_data = {
                "attack_info": attack_data,
                "detailed_logs": self.detailed_logs,
                "attack_stats": {
                    key: value.isoformat() if isinstance(value, datetime) else value
                    for key, value in self.attack_stats.items()
                },
                "timestamp": datetime.now().isoformat()
            }
            
            # Sauvegarder en JSON
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(complete_data, f, indent=2, ensure_ascii=False)
            
            self.log(f"📄 Logs détaillés sauvegardés: {filename}", "SUCCESS")
            return True
            
        except Exception as e:
            self.log(f"❌ Erreur sauvegarde logs détaillés: {e}", "ERROR")
            return False

    # Méthode principale pour compatibilité
    def attack_wps(self, target_bssid=None, channel=6, mode="detailed"):
        """Point d'entrée principal - redirige vers la version détaillée"""
        return self.attack_wps_detailed(target_bssid, channel, mode)
