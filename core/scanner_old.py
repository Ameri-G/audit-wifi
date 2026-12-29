import subprocess
import re
import time
import os
from scapy.all import *
from config.settings import Config
from core.utils.monitor_mode import MonitorMode
from core.utils.logger import AuditLogger

class WiFiScanner:
    def __init__(self, interface="wlan0"):
        self.interface = interface
        self.monitor = MonitorMode(interface)
        self.logger = AuditLogger()
        self.networks = []
        
    def scan_networks(self, duration=30):
        """Scan des réseaux WiFi environnants"""
        try:
            # Activer le mode monitor
            success, msg = self.monitor.start_monitor_mode()
            if not success:
                return False, msg
            
            capture_file = os.path.join(Config.CAPTURES_DIR, f"scan_{int(time.time())}")
            
            # Lancer airodump-ng pour le scan
            cmd = [
                "sudo", Config.TOOLS['airodump-ng'],
                "--write", capture_file,
                "--output-format", "csv",
                self.monitor.monitor_interface
            ]
            
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            time.sleep(duration)
            process.terminate()
            
            # Parser les résultats
            networks = self._parse_airodump_csv(f"{capture_file}-01.csv")
            self.networks = networks
            
            self.logger.log_scan(len(networks))
            return True, networks
            
        except Exception as e:
            return False, f"Erreur lors du scan: {e}"
        finally:
            self.monitor.stop_monitor_mode()
    
    def _parse_airodump_csv(self, csv_file):
        """Parse le fichier CSV d'airodump-ng"""
        networks = []
        if not os.path.exists(csv_file):
            return networks
            
        try:
            with open(csv_file, 'r') as f:
                lines = f.readlines()
                
            parsing_aps = False
            for line in lines:
                line = line.strip()
                if "BSSID" in line and "ESSID" in line:
                    parsing_aps = True
                    continue
                    
                if parsing_aps and line and not line.startswith("Station MAC"):
                    parts = [p.strip() for p in line.split(',')]
                    if len(parts) >= 14:
                        network = {
                            'bssid': parts[0],
                            'first_seen': parts[1],
                            'last_seen': parts[2],
                            'channel': parts[3],
                            'speed': parts[4],
                            'privacy': parts[5],
                            'cipher': parts[6],
                            'authentication': parts[7],
                            'power': parts[8],
                            'beacons': parts[9],
                            'iv': parts[10],
                            'lan_ip': parts[11],
                            'id_length': parts[12],
                            'essid': parts[13],
                            'key': parts[14] if len(parts) > 14 else ''
                        }
                        networks.append(network)
                        
                elif "Station MAC" in line:
                    break
                    
        except Exception as e:
            self.logger.log_error(f"Erreur parsing CSV: {e}")
            
        return networks
