import os

class Config:
    # Interfaces réseau
    MONITOR_INTERFACE = "wlan0mon"
    MANAGED_INTERFACE = "wlan0"
    
    # Répertoires
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    LOGS_DIR = os.path.join(BASE_DIR, "logs")
    CAPTURES_DIR = os.path.join(BASE_DIR, "captures")
    REPORTS_DIR = os.path.join(BASE_DIR, "reports")
    WORDLISTS_DIR = os.path.join(BASE_DIR, "config", "wordlists")
    
    # Sécurité
    ALLOWED_NETWORKS = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
    MAX_ATTACK_DURATION = 300  # 5 minutes max
    
    # Outils système avec les VRAIS chemins détectés
    TOOLS = {
        'airmon-ng': '/usr/sbin/airmon-ng',
        'airodump-ng': '/usr/sbin/airodump-ng',
        'aireplay-ng': '/usr/sbin/aireplay-ng',
        'aircrack-ng': '/usr/bin/aircrack-ng',
        'reaver': '/usr/bin/reaver',
        'hostapd': '/usr/sbin/hostapd',
        'dnsmasq': '/usr/sbin/dnsmasq'
    }
    
    @classmethod
    def create_dirs(cls):
        for dir_path in [cls.LOGS_DIR, cls.CAPTURES_DIR, cls.REPORTS_DIR]:
            os.makedirs(dir_path, exist_ok=True)
