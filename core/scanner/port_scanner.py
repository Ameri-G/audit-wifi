import subprocess
import time
import socket
import re
import ipaddress
from config.settings import Config
from core.utils.logger import AuditLogger

class PortScanner:
    def __init__(self):
        self.logger = AuditLogger()
        self.logs = []
        
    def log(self, message):
        """Méthode centralisée pour tous les logs"""
        self.logs.append(message)
        print(f"🔍 [PORT] {message}")
        
    def deduce_network_from_bssid(self, bssid):
        """Déduire la plage réseau probable à partir du BSSID"""
        self.log(f"[*] Analyse réseau pour {bssid}")
        
        # Plages IP typiques des routeurs
        network_ranges = [
            "192.168.1.0/24",    # Le plus courant
            "192.168.0.0/24",    # Netgear, TP-Link
            "10.0.0.0/24",       # Apple Airport
            "192.168.43.0/24",   # Hotspots mobiles
            "172.16.0.0/24",     # Entreprise
            "192.168.100.0/24",  # Box FAI
            "192.168.2.0/24",    # TP-Link alternatif
        ]
        
        # Gateways typiques
        gateway_candidates = [
            "192.168.1.1", "192.168.1.254",
            "192.168.0.1", "192.168.0.254",
            "10.0.0.1", "10.0.0.138",
            "192.168.43.1",
            "172.16.0.1",
            "192.168.100.1",
            "192.168.2.1"
        ]
        
        return network_ranges, gateway_candidates
    
    def ping_gateway(self, gateway_ip, timeout=3):
        """Tester si un gateway répond"""
        try:
            cmd = ["ping", "-c", "1", "-W", str(timeout), gateway_ip]
            result = subprocess.run(cmd, capture_output=True, timeout=timeout+2)
            
            if result.returncode == 0:
                self.log(f"[+] Gateway actif: {gateway_ip}")
                return True
            return False
                
        except Exception:
            return False
    
    def scan_gateway_ports(self, gateway_ip, timeout=2):
        """Scanner les ports typiques d'un routeur"""
        self.log(f"[*] Scan ports gateway {gateway_ip}")
        
        # Ports typiques des routeurs
        router_ports = [
            (21, "FTP"),
            (22, "SSH"), 
            (23, "Telnet"),
            (53, "DNS"),
            (80, "HTTP Interface web"),
            (443, "HTTPS Interface web"),
            (8080, "HTTP alternatif"),
            (8443, "HTTPS alternatif"),
            (515, "LPR Imprimante"),
            (631, "IPP Imprimante"),
            (1900, "UPnP"),
            (5000, "UPnP alternatif"),
            (8291, "MikroTik"),
            (9100, "HP JetDirect"),
            (139, "NetBIOS"),
            (445, "SMB"),
        ]
        
        open_ports = []
        
        for port, service in router_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((gateway_ip, port))
                
                if result == 0:
                    port_info = {
                        'ip': gateway_ip,
                        'port': port,
                        'service': service,
                        'protocol': 'TCP',
                        'state': 'open'
                    }
                    open_ports.append(port_info)
                    self.log(f"[+] Port ouvert: {gateway_ip}:{port} ({service})")
                
                sock.close()
                
            except Exception:
                pass
        
        self.log(f"[*] {len(open_ports)} ports ouverts sur {gateway_ip}")
        return open_ports
    
    def discover_hosts_arp(self, network_range):
        """Découvrir les hôtes actifs via nmap"""
        self.log(f"[*] Découverte hôtes {network_range}")
        
        try:
            cmd = [
                "nmap", "-sn",
                "-PR",
                "--max-retries", "1",
                "--host-timeout", "5s",
                network_range
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            active_hosts = []
            for line in result.stdout.split('\n'):
                if 'Nmap scan report for' in line:
                    ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                    if ip_match:
                        ip = ip_match.group(1)
                        active_hosts.append(ip)
                        self.log(f"[+] Hôte actif: {ip}")
            
            self.log(f"[*] {len(active_hosts)} hôtes découverts")
            return active_hosts
            
        except Exception as e:
            self.log(f"[-] Erreur découverte: {e}")
            return []
    
    def scan_host_ports(self, target_ip, scan_type="quick"):
        """Scanner les ports d'un hôte"""
        self.log(f"[*] Scan ports {target_ip} ({scan_type})")
        
        try:
            cmd = ["nmap", "-sS"]
            
            if scan_type == "quick":
                cmd.extend(["--top-ports", "100"])
            else:
                cmd.extend(["-p", "1-1000"])
            
            cmd.extend([
                "-T4",
                "--open",
                "--max-retries", "1",
                "--host-timeout", "30s",
                target_ip
            ])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            open_ports = []
            for line in result.stdout.split('\n'):
                if '/tcp' in line and 'open' in line:
                    parts = line.split()
                    if len(parts) >= 2:
                        port_service = parts[0]
                        port_num = port_service.split('/')[0]
                        service = parts[2] if len(parts) > 2 else 'unknown'
                        
                        port_info = {
                            'ip': target_ip,
                            'port': int(port_num),
                            'service': service,
                            'protocol': 'TCP',
                            'state': 'open'
                        }
                        open_ports.append(port_info)
                        self.log(f"[+] Port: {target_ip}:{port_num} ({service})")
            
            return True, open_ports
            
        except Exception as e:
            self.log(f"[-] Erreur scan {target_ip}: {e}")
            return False, []
    
    def comprehensive_network_scan(self, bssid, max_hosts=10):
        """Scan complet d'un réseau WiFi"""
        self.logs = []
        self.log(f"[*] 🚀 SCAN RÉSEAU COMPLET")
        self.log(f"[*] BSSID: {bssid}")
        self.log(f"[*] Max hôtes: {max_hosts}")
        
        scan_results = {
            'bssid': bssid,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'active_gateways': [],
            'discovered_hosts': [],
            'total_open_ports': 0,
            'scan_duration': 0
        }
        
        start_time = time.time()
        
        try:
            # Étape 1: Identifier les plages réseau
            self.log(f"[*] === ÉTAPE 1/3: ANALYSE RÉSEAU ===")
            network_ranges, gateway_candidates = self.deduce_network_from_bssid(bssid)
            
            # Étape 2: Tester les gateways
            self.log(f"[*] === ÉTAPE 2/3: TEST GATEWAYS ===")
            active_gateways = []
            
            for gateway in gateway_candidates[:6]:
                self.log(f"[*] Test gateway: {gateway}")
                if self.ping_gateway(gateway, timeout=2):
                    active_gateways.append(gateway)
                    
                    gateway_ports = self.scan_gateway_ports(gateway, timeout=1)
                    if gateway_ports:
                        scan_results['active_gateways'].append({
                            'ip': gateway,
                            'ports': gateway_ports,
                            'ports_count': len(gateway_ports)
                        })
                        scan_results['total_open_ports'] += len(gateway_ports)
            
            self.log(f"[+] {len(active_gateways)} gateways actifs")
            
            # Étape 3: Découverte d'hôtes
            self.log(f"[*] === ÉTAPE 3/3: DÉCOUVERTE HÔTES ===")
            all_hosts = []
            
            for network_range in network_ranges[:3]:
                self.log(f"[*] Scan réseau: {network_range}")
                hosts = self.discover_hosts_arp(network_range)
                if hosts:
                    all_hosts.extend(hosts)
            
            # Enlever les gateways déjà scannés
            unique_hosts = list(set(all_hosts))
            unique_hosts = [h for h in unique_hosts if h not in active_gateways]
            hosts_to_scan = unique_hosts[:max_hosts]
            
            # Scan ports des hôtes
            for host in hosts_to_scan:
                self.log(f"[*] Scan ports {host}")
                success, host_ports = self.scan_host_ports(host, "quick")
                
                if success and host_ports:
                    scan_results['total_open_ports'] += len(host_ports)
                    
                    host_info = {
                        'ip': host,
                        'ports': host_ports,
                        'ports_count': len(host_ports)
                    }
                    scan_results['discovered_hosts'].append(host_info)
            
            # Résumé
            scan_results['scan_duration'] = int(time.time() - start_time)
            
            self.log(f"[+] ✅ SCAN TERMINÉ")
            self.log(f"[+] Durée: {scan_results['scan_duration']}s")
            self.log(f"[+] Gateways: {len(scan_results['active_gateways'])}")
            self.log(f"[+] Hôtes: {len(scan_results['discovered_hosts'])}")
            self.log(f"[+] Ports ouverts: {scan_results['total_open_ports']}")
            
            # Log dans l'historique
            self.logger.log_scan("NETWORK_PORT_SCAN", bssid, "SUCCESS", scan_results)
            
            return True, scan_results
            
        except Exception as e:
            self.log(f"[-] Erreur: {e}")
            scan_results['scan_duration'] = int(time.time() - start_time)
            return False, scan_results
