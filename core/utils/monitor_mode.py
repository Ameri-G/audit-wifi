import subprocess
import os
import time
from config.settings import Config

class MonitorMode:
    def __init__(self, interface="wlan0"):
        self.interface = interface
        self.monitor_interface = self._detect_monitor_interface()
        
    def _detect_monitor_interface(self):
        """Détecte automatiquement l'interface monitor active"""
        # Liste des interfaces possibles en mode monitor
        possible_interfaces = ["wlan0mon", "wlan1mon", "mon0", self.interface]
        
        for iface in possible_interfaces:
            try:
                result = subprocess.run(["iwconfig", iface], 
                                      capture_output=True, text=True)
                if "Mode:Monitor" in result.stdout:
                    return iface
            except:
                continue
                
        return "wlan0mon"  # Fallback par défaut
        
    def start_monitor_mode(self):
        """Vérifie que le mode monitor est actif"""
        try:
            # Détecter l'interface monitor existante
            self.monitor_interface = self._detect_monitor_interface()
            
            # Vérifier qu'elle est bien en mode monitor
            if self.is_monitor_active():
                return True, f"Interface monitor {self.monitor_interface} déjà active"
            else:
                # Essayer de l'activer si elle n'est pas en mode monitor
                subprocess.run(["sudo", "ip", "link", "set", self.interface, "down"], 
                             capture_output=True)
                
                subprocess.run(["sudo", "iw", "dev", self.interface, "set", "type", "monitor"], 
                             capture_output=True, check=True)
                
                subprocess.run(["sudo", "ip", "link", "set", self.interface, "up"], 
                             capture_output=True)
                
                time.sleep(2)
                return True, f"Mode monitor activé sur {self.interface}"
            
        except Exception as e:
            return False, f"Erreur activation mode monitor: {e}"
    
    def stop_monitor_mode(self):
        """Désactive le mode monitor (optionnel)"""
        # On ne désactive pas forcément car l'interface peut être utilisée par d'autres outils
        return True, "Mode monitor maintenu actif"
    
    def is_monitor_active(self):
        """Vérifie si le mode monitor est actif"""
        try:
            result = subprocess.run([
                "iwconfig", self.monitor_interface
            ], capture_output=True, text=True)
            
            return "Mode:Monitor" in result.stdout
        except:
            return False
    
    def get_monitor_interface(self):
        """Retourne le nom de l'interface monitor"""
        return self.monitor_interface
