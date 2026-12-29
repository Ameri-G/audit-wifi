import subprocess
import socket
import time
import re
import json
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from config.settings import Config
from core.utils.logger import AuditLogger

class PortScanAttack:
    def __init__(self):
        self.logger = AuditLogger()
        self.logs = []
        self.scan_results = {
            'target_network': '',
            'start_time': '',
            'end_time': '',
            'duration': 0,
            'total_hosts_scanned': 0,
            'total_ports_scanned': 0,
            'open_ports_found': 0,
            'vulnerabilities_found': 0,
            'detailed_ports': [],
            'hosts': [],
            'services': [],
            'vulnerabilities': []
        }
        
    def log(self, message):
        """Ajouter un message aux logs"""
        timestamp = time.strftime('%H:%M:%S')
        log_entry = f"[{timestamp}] {message}"
        self.logs.append(log_entry)
        print(f"🔍 [PORT ATTACK] {log_entry}")
        
    def get_port_list_by_intensity(self, scan_intensity):
        """Obtenir la liste des ports selon l'intensité"""
        if scan_intensity == "light":
            # Top 20 ports les plus courants
            ports = "21,22,23,25,53,80,110,135,139,143,443,993,995,3389,5432,3306,1433,8080,8443,9100"
            self.log(f"PORTS LIGHT (20): {ports}")
            return ports
        elif scan_intensity == "medium":
            # Top 100 ports
            self.log(f"PORTS MEDIUM: Top 100 ports les plus courants")
            return "--top-ports 100"
        elif scan_intensity == "heavy":
            # Top 1000 ports
            self.log(f"PORTS HEAVY: Top 1000 ports")
            return "--top-ports 1000"
        else:  # full
            # Tous les ports
            self.log(f"PORTS FULL: 1-65535 (TOUS)")
            return "1-65535"
    
    def log_detailed_ports(self, scan_intensity):
        """Logger les détails des ports scannés"""
        self.log("=== DÉTAILS DES PORTS SCANNÉS ===")
        
        if scan_intensity == "light":
            ports_details = {
                21: "FTP - File Transfer Protocol",
                22: "SSH - Secure Shell", 
                23: "Telnet",
                25: "SMTP - Simple Mail Transfer Protocol",
                53: "DNS - Domain Name System",
                80: "HTTP - HyperText Transfer Protocol", 
                110: "POP3 - Post Office Protocol",
                135: "RPC - Remote Procedure Call",
                139: "NetBIOS Session Service",
                143: "IMAP - Internet Message Access Protocol",
                443: "HTTPS - HTTP Secure",
                993: "IMAPS - IMAP over SSL",
                995: "POP3S - POP3 over SSL",
                3389: "RDP - Remote Desktop Protocol",
                5432: "PostgreSQL Database",
                3306: "MySQL Database", 
                1433: "Microsoft SQL Server",
                8080: "HTTP Alternate",
                8443: "HTTPS Alternate",
                9100: "HP JetDirect Printer"
            }
            
            for port, desc in ports_details.items():
                self.log(f"  Port {port}: {desc}")
                
        elif scan_intensity == "medium":
            self.log("  Top 100 ports incluent:")
            self.log("  - Services web: 80, 443, 8080, 8443, 8000, 8888")
            self.log("  - Services mail: 25, 110, 143, 993, 995, 587")
            self.log("  - Services réseau: 21, 22, 23, 53, 135, 139, 445")
            self.log("  - Bases de données: 3306, 5432, 1433, 1521, 27017")
            self.log("  - Services spéciaux: 3389, 5900, 6379, 11211")
            
        elif scan_intensity == "heavy":
            self.log("  Top 1000 ports - scan complet des services courants")
            
        else:
            self.log("  SCAN COMPLET: Tous les ports TCP (1-65535)")
            self.log("  ATTENTION: Peut prendre plusieurs heures")
    
    def detect_current_network(self):
        """Détecter le réseau actuel pour optimiser le scan"""
        try:
            # Récupérer l'IP actuelle et le réseau
            result = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=3)
            
            for line in result.stdout.split('\n'):
                # Chercher la ligne de réseau local: 192.168.1.0/24 dev wlan0 scope link
                if '/24 dev' in line and 'scope link' in line:
                    network_match = re.search(r'(\d+\.\d+\.\d+\.\d+/24)', line)
                    if network_match:
                        current_network = network_match.group(1)
                        self.log(f"Réseau actuel détecté: {current_network}")
                        return [current_network]
            
            self.log("Réseau actuel non détecté, utilisation plages par défaut")
            return ["192.168.1.0/24", "192.168.0.0/24"]
            
        except Exception as e:
            self.log(f"Erreur détection réseau: {e}")
            return ["192.168.1.0/24"]
    
    def discover_active_hosts(self, network_range, timeout=5):
        """Découvrir les hôtes actifs - VERSION RAPIDE"""
        self.log(f"Découverte rapide d'hôtes sur {network_range}")
        
        active_hosts = []
        
        try:
            # Version ultra-rapide avec ping système
            import ipaddress
            network = ipaddress.IPv4Network(network_range, strict=False)
            
            # Tester seulement les IPs importantes (gateways + quelques autres)
            important_ips = [
                str(network.network_address + 1),    # .1 (gateway)
                str(network.network_address + 254),  # .254 (gateway alt)
                str(network.network_address + 100),  # .100 (courant)
                str(network.network_address + 10),   # .10 (courant)
            ]
            
            for ip in important_ips:
                try:
                    # Ping ultra-rapide (1 seul ping, 1 sec timeout)
                    result = subprocess.run(
                        ["ping", "-c", "1", "-W", "1", ip], 
                        capture_output=True, 
                        timeout=2
                    )
                    if result.returncode == 0:
                        active_hosts.append(ip)
                        self.log(f"Hôte actif: {ip}")
                except:
                    continue
            
            # Si pas d'hôtes trouvés, utiliser nmap rapide
            if not active_hosts:
                self.log(f"Fallback: nmap rapide sur {network_range}")
                cmd = [
                    "nmap", "-sn", "-T5",  # Timing INSANE
                    "--max-retries", "0",   # 0 retry
                    "--host-timeout", "2s", # 2 sec max par hôte
                    "--max-parallelism", "20", # 20 hôtes en parallèle
                    network_range
                ]
                
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
                
                for line in result.stdout.split('\n'):
                    if 'Nmap scan report for' in line:
                        ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                        if ip_match:
                            ip = ip_match.group(1)
                            active_hosts.append(ip)
                            self.log(f"Hôte nmap: {ip}")
            
            self.log(f"Total hôtes trouvés: {len(active_hosts)}")
            return active_hosts
            
        except Exception as e:
            self.log(f"Erreur découverte: {e}")
            return []
    
    def scan_host_ports(self, host_ip, scan_intensity="medium"):
        """Scanner les ports d'un hôte - VERSION OPTIMISÉE"""
        self.log(f"Scan de ports sur {host_ip} (intensité: {scan_intensity})")
        
        host_data = {
            'ip': host_ip,
            'hostname': '',
            'os': '',
            'open_ports': [],
            'services': [],
            'vulnerabilities': []
        }
        
        try:
            # Construire la commande selon l'intensité
            port_spec = self.get_port_list_by_intensity(scan_intensity)
            
            if scan_intensity == "light":
                cmd = [
                    "nmap", "-sS", "-sV",  # SYN scan + version
                    "-p", port_spec,       # Ports spécifiques
                    "-T4",
                    "--max-retries", "1",
                    "--host-timeout", "30s",
                    "--version-intensity", "2",
                    host_ip
                ]
            elif scan_intensity in ["medium", "heavy"]:
                cmd = [
                    "nmap", "-sS", "-sV",  # SYN scan + version
                    port_spec,             # --top-ports X
                    "-T4",
                    "--max-retries", "1", 
                    "--host-timeout", "60s",
                    "--version-intensity", "3",
                    host_ip
                ]
            else:  # full
                cmd = [
                    "nmap", "-sS", "-sV",  # SYN scan + version
                    "-p", port_spec,       # 1-65535
                    "-T3",  # Plus lent pour éviter timeouts
                    "--max-retries", "2",
                    "--host-timeout", "10m",
                    "--version-intensity", "4",
                    host_ip
                ]
            
            self.log(f"Commande: nmap {' '.join(cmd[1:6])} {host_ip}")
            
            # Timeout selon l'intensité
            timeout = {
                "light": 60,
                "medium": 120, 
                "heavy": 300,
                "full": 1800  # 30 minutes
            }.get(scan_intensity, 120)
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            
            # Parser les résultats
            host_data = self.parse_nmap_output(result.stdout, host_ip)
            
            # Statistiques
            self.scan_results['total_ports_scanned'] += len(host_data['open_ports'])
            self.scan_results['open_ports_found'] += len([p for p in host_data['open_ports'] if p['state'] == 'open'])
            
            return host_data
            
        except subprocess.TimeoutExpired:
            self.log(f"Timeout du scan pour {host_ip}")
            return host_data
        except Exception as e:
            self.log(f"Erreur scan {host_ip}: {e}")
            return host_data
    
    def parse_nmap_output(self, nmap_output, host_ip):
        """Parser la sortie de nmap avec détails complets"""
        host_data = {
            'ip': host_ip,
            'hostname': '',
            'os': '',
            'open_ports': [],
            'services': [],
            'vulnerabilities': []
        }
        
        lines = nmap_output.split('\n')
        
        for i, line in enumerate(lines):
            # Hostname
            if 'Nmap scan report for' in line and host_ip in line:
                hostname_match = re.search(rf'for ([^\s]+) \({host_ip}\)', line)
                if hostname_match:
                    host_data['hostname'] = hostname_match.group(1)
                    self.log(f"Hostname: {host_data['hostname']}")
            
            # OS Detection
            if 'Running:' in line:
                os_match = re.search(r'Running: (.+)', line)
                if os_match:
                    host_data['os'] = os_match.group(1).strip()
                    self.log(f"OS détecté: {host_data['os']}")
            
            # Ports ouverts avec détails complets
            if '/tcp' in line and ('open' in line or 'filtered' in line):
                port_match = re.match(r'(\d+)/tcp\s+(\w+)\s+(.+)', line.strip())
                if port_match:
                    port_num = int(port_match.group(1))
                    state = port_match.group(2)
                    service_info = port_match.group(3)
                    
                    # Extraire service et version
                    service_parts = service_info.split()
                    service_name = service_parts[0] if service_parts else 'unknown'
                    version_info = service_info
                    
                    port_data = {
                        'port': port_num,
                        'protocol': 'tcp',
                        'state': state,
                        'service': service_name,
                        'version': version_info,
                        'banner': service_info
                    }
                    
                    host_data['open_ports'].append(port_data)
                    
                    # Ajouter aux détails globaux
                    self.scan_results['detailed_ports'].append({
                        'host': host_ip,
                        'port': port_num,
                        'service': service_name,
                        'version': version_info,
                        'state': state
                    })
                    
                    if state == 'open':
                        host_data['services'].append({
                            'port': port_num,
                            'service': service_name,
                            'version': version_info,
                            'banner': service_info
                        })
                        
                        self.log(f"PORT OUVERT: {host_ip}:{port_num} ({service_name}) - {version_info}")
            
            # Vulnérabilités CVE
            if 'CVE-' in line:
                cve_matches = re.findall(r'(CVE-\d{4}-\d+)', line)
                for cve in cve_matches:
                    vuln = {
                        'host': host_ip,
                        'cve': cve,
                        'description': line.strip('| ').strip(),
                        'severity': self.assess_cve_severity(line)
                    }
                    host_data['vulnerabilities'].append(vuln)
                    self.log(f"VULNÉRABILITÉ CVE: {cve} sur {host_ip} - {vuln['severity']}")
            
            # Autres problèmes de sécurité
            if any(keyword in line.lower() for keyword in ['vulnerable', 'exploit', 'backdoor', 'weak']):
                if '|' in line and 'Script' not in line:
                    vuln = {
                        'host': host_ip,
                        'type': 'Security Issue',
                        'description': line.strip('| ').strip(),
                        'severity': 'MEDIUM'
                    }
                    host_data['vulnerabilities'].append(vuln)
                    self.log(f"PROBLÈME SÉCURITÉ: {line.strip()[:60]}...")
        
        return host_data
    
    def assess_cve_severity(self, vulnerability_line):
        """Évaluer la sévérité d'une CVE"""
        line_lower = vulnerability_line.lower()
        
        if any(word in line_lower for word in ['critical', 'remote code execution', 'rce']):
            return 'CRITICAL'
        elif any(word in line_lower for word in ['high', 'privilege escalation', 'authentication bypass']):
            return 'HIGH'
        elif any(word in line_lower for word in ['medium', 'denial of service', 'information disclosure']):
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def scan_common_vulnerabilities(self, host_ip, open_ports):
        """Tests de vulnérabilités courantes"""
        self.log(f"Tests de vulnérabilités sur {host_ip}")
        
        vulnerabilities = []
        
        # Base de données des vulnérabilités courantes par port
        common_vulns = {
            21: ["FTP Anonymous Login", "FTP Bounce Attack"],
            22: ["SSH Weak Algorithms", "SSH User Enumeration"],
            23: ["Telnet Clear Text", "Default Credentials"],
            25: ["SMTP Open Relay", "SMTP User Enumeration"],
            53: ["DNS Zone Transfer", "DNS Cache Poisoning"],
            80: ["HTTP Weak Methods", "Directory Traversal", "Default Pages"],
            135: ["RPC Endpoint Mapper", "MS-RPC Vulnerabilities"],
            139: ["SMB Null Session", "NetBIOS Information Leak"],
            443: ["SSL/TLS Weak Ciphers", "Certificate Issues"],
            445: ["SMB Vulnerabilities", "EternalBlue", "SMB Signing"],
            993: ["IMAPS Weak Ciphers"],
            995: ["POP3S Weak Ciphers"],
            3389: ["RDP Weak Encryption", "BlueKeep", "RDP NLA"],
            3306: ["MySQL Default Credentials", "MySQL Version"],
            5432: ["PostgreSQL Default Credentials"],
            1433: ["MSSQL Default Credentials", "MSSQL Version"]
        }
        
        for port_info in open_ports:
            port = port_info['port']
            if port in common_vulns:
                for vuln_type in common_vulns[port]:
                    # Test simple de vulnérabilité
                    if self.test_vulnerability(host_ip, port, vuln_type):
                        vuln = {
                            'host': host_ip,
                            'port': port,
                            'type': vuln_type,
                            'severity': 'MEDIUM',
                            'description': f"Possible {vuln_type} vulnerability on port {port}"
                        }
                        vulnerabilities.append(vuln)
                        self.log(f"VULNÉRABILITÉ POTENTIELLE: {vuln_type} sur {host_ip}:{port}")
        
        return vulnerabilities
    
    def test_vulnerability(self, host_ip, port, vuln_type):
        """Test rapide d'une vulnérabilité spécifique"""
        try:
            if vuln_type == "FTP Anonymous Login" and port == 21:
                return self.test_ftp_anonymous(host_ip, port)
            elif vuln_type == "Telnet Clear Text" and port == 23:
                return True  # Telnet est par nature en clair
            elif vuln_type == "HTTP Weak Methods" and port == 80:
                return self.test_http_methods(host_ip, port)
            elif vuln_type == "SMB Null Session" and port in [139, 445]:
                return self.test_smb_null_session(host_ip, port)
            
            return False
        except:
            return False
    
    def test_ftp_anonymous(self, host_ip, port):
        """Tester l'accès FTP anonyme"""
        try:
            import ftplib
            ftp = ftplib.FTP()
            ftp.connect(host_ip, port, timeout=5)
            ftp.login("anonymous", "anonymous@test.com")
            ftp.quit()
            return True
        except:
            return False
    
    def test_http_methods(self, host_ip, port):
        """Tester les méthodes HTTP dangereuses"""
        try:
            import urllib.request
            
            dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT']
            for method in dangerous_methods:
                try:
                    req = urllib.request.Request(f"http://{host_ip}:{port}/", method=method)
                    response = urllib.request.urlopen(req, timeout=3)
                    if response.getcode() != 405:  # Method not allowed
                        return True
                except:
                    continue
            return False
        except:
            return False
    
    def test_smb_null_session(self, host_ip, port):
        """Tester la session nulle SMB"""
        try:
            result = subprocess.run(
                ["smbclient", "-L", host_ip, "-N"], 
                capture_output=True, 
                timeout=5
            )
            return "NT_STATUS_ACCESS_DENIED" not in result.stderr.decode()
        except:
            return False
    
    def port_scan_attack(self, target_bssid, scan_intensity="medium", max_hosts=10):
        """Attaque complète de scan de ports avec détails complets"""
        self.logs = []
        self.scan_results = {
            'target_network': target_bssid,
            'start_time': time.strftime('%Y-%m-%d %H:%M:%S'),
            'scan_intensity': scan_intensity,
            'max_hosts': max_hosts,
            'total_hosts_scanned': 0,
            'total_ports_scanned': 0,
            'open_ports_found': 0,
            'vulnerabilities_found': 0,
            'detailed_ports': [],
            'hosts': [],
            'services': [],
            'vulnerabilities': []
        }
        
        start_time = time.time()
        
        self.log("🚀 === DÉBUT DE L'ATTAQUE SCAN DE PORTS ===")
        self.log(f"Cible: {target_bssid}")
        self.log(f"Intensité: {scan_intensity}")
        self.log(f"Max hôtes: {max_hosts}")
        
        # Logger les détails des ports
        self.log_detailed_ports(scan_intensity)
        
        try:
            # Étape 1: Détection du réseau actuel
            self.log("=== ÉTAPE 1/4: DÉTECTION RÉSEAU ===")
            current_networks = self.detect_current_network()
            
            # Étape 2: Découverte d'hôtes rapide
            self.log("=== ÉTAPE 2/4: DÉCOUVERTE HÔTES ===")
            all_hosts = []
            
            # Scanner seulement le réseau actuel + quelques gateways
            for network_range in current_networks[:2]:
                hosts = self.discover_active_hosts(network_range, timeout=3)
                all_hosts.extend(hosts)
            
            # Ajouter manuellement quelques gateways importants
            priority_gateways = ["192.168.1.1", "192.168.0.1", "192.168.2.1"]
            all_hosts.extend(priority_gateways)
            
            # Éliminer les doublons et limiter
            unique_hosts = list(set(all_hosts))[:max_hosts]
            self.scan_results['total_hosts_scanned'] = len(unique_hosts)
            
            self.log(f"Total hôtes à scanner: {len(unique_hosts)}")
            
            # Étape 3: Scan de ports intensif
            self.log("=== ÉTAPE 3/4: SCAN DE PORTS DÉTAILLÉ ===")
            
            for i, host in enumerate(unique_hosts):
                self.log(f"Scan {i+1}/{len(unique_hosts)}: {host}")
                
                host_data = self.scan_host_ports(host, scan_intensity)
                
                if host_data['open_ports']:
                    # Étape 4: Tests de vulnérabilités
                    self.log(f"=== ÉTAPE 4/4: VULNÉRABILITÉS {host} ===")
                    common_vulns = self.scan_common_vulnerabilities(host, host_data['open_ports'])
                    host_data['vulnerabilities'].extend(common_vulns)
                    
                    self.scan_results['hosts'].append(host_data)
                    self.scan_results['services'].extend(host_data['services'])
                    self.scan_results['vulnerabilities'].extend(host_data['vulnerabilities'])
            
            # Finaliser
            end_time = time.time()
            self.scan_results['end_time'] = time.strftime('%Y-%m-%d %H:%M:%S')
            self.scan_results['duration'] = int(end_time - start_time)
            self.scan_results['vulnerabilities_found'] = len(self.scan_results['vulnerabilities'])
            
            # Résumé final détaillé
            self.log("=== RÉSUMÉ COMPLET DE L'ATTAQUE ===")
            self.log(f"✅ Attaque terminée en {self.scan_results['duration']} secondes")
            self.log(f"🎯 Hôtes scannés: {self.scan_results['total_hosts_scanned']}")
            self.log(f"🔓 Ports ouverts trouvés: {self.scan_results['open_ports_found']}")
            self.log(f"⚙️ Services identifiés: {len(self.scan_results['services'])}")
            self.log(f"🚨 Vulnérabilités détectées: {self.scan_results['vulnerabilities_found']}")
            
            # Détailler les ports trouvés
            if self.scan_results['detailed_ports']:
                self.log("=== PORTS OUVERTS DÉTAILLÉS ===")
                for port_detail in self.scan_results['detailed_ports']:
                    self.log(f"  {port_detail['host']}:{port_detail['port']} - {port_detail['service']} ({port_detail['version']})")
            
            # Logger l'attaque
            self.logger.log_attack("PORT_SCAN", target_bssid, "SUCCESS", self.scan_results)
            
            return True, self.scan_results
            
        except Exception as e:
            self.log(f"❌ Erreur durant l'attaque: {e}")
            import traceback
            self.log(f"Traceback: {traceback.format_exc()}")
            
            end_time = time.time()
            self.scan_results['duration'] = int(end_time - start_time)
            
            return False, self.scan_results
