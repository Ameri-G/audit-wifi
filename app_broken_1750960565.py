from flask import Flask, jsonify, request, render_template_string, send_file
from flask_cors import CORS
import os
import threading
from config.settings import Config
from core.scanner import WiFiScanner
from core.attacks.wep_attack import WEPAttack
from core.attacks.wpa_attack import WPAAttack
from core.attacks.wps_attack import WPSAttack
from core.attacks.evil_twin import EvilTwinAttack
from core.attacks.dos_attack import DoSAttack
from core.attacks.mitm_attack import MITMAttack
from core.utils.logger import AuditLogger

app = Flask(__name__)
CORS(app)

# Initialiser les répertoires
Config.create_dirs()

# Instances globales
scanner = WiFiScanner()
logger = AuditLogger()

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WiFi Audit Framework</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background: #0a0a0a; color: #00ff00; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        .header { text-align: center; padding: 20px 0; border-bottom: 2px solid #00ff00; margin-bottom: 30px; }
        .header h1 { font-size: 2.5em; text-shadow: 0 0 10px #00ff00; }
        .warning { background: #ff0000; color: white; padding: 15px; margin: 20px 0; border-radius: 5px; }
        .section { background: #111; border: 1px solid #00ff00; border-radius: 10px; padding: 20px; margin: 20px 0; }
        .button { background: #00ff00; color: #000; border: none; padding: 12px 25px; border-radius: 5px; cursor: pointer; margin: 5px; font-weight: bold; }
        .button:hover { background: #00cc00; }
        .button.danger { background: #ff0000; color: white; }
        .button.danger:hover { background: #cc0000; }
        .input-group { margin: 15px 0; }
        .input-group label { display: block; margin-bottom: 5px; font-weight: bold; }
        .input-group input, .input-group select { width: 100%; padding: 10px; border: 1px solid #00ff00; background: #000; color: #00ff00; border-radius: 5px; }
        .network-list { max-height: 400px; overflow-y: auto; border: 1px solid #00ff00; background: #000; }
        .network-item { padding: 15px; border-bottom: 1px solid #333; cursor: pointer; }
        .network-item:hover { background: #222; }
        .network-item.selected { background: #003300; }
        .logs { background: #000; border: 1px solid #00ff00; padding: 15px; height: 300px; overflow-y: auto; font-family: monospace; font-size: 12px; }
        .status { padding: 10px; margin: 10px 0; border-radius: 5px; }
        .status.success { background: #004400; border: 1px solid #00ff00; }
        .status.error { background: #440000; border: 1px solid #ff0000; }
        .status.info { background: #003344; border: 1px solid #0099ff; }
        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        @media (max-width: 768px) { .grid { grid-template-columns: 1fr; } }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ WiFi Audit Framework</h1>
            <p>Framework professionnel d'audit de sécurité WiFi</p>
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
                        <option value="EVILTWIN">Evil Twin</option>
                        <option value="MITM">MITM/ARP Spoofing</option>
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
                <h2>📊 Historique</h2>
                <button class="button" onclick="loadHistory()">📜 Charger l'historique</button>
                <div id="historyList"></div>
            </div>
        </div>
        
        <div class="section">
            <h2>📝 Logs en temps réel</h2>
            <div id="logs" class="logs"></div>
            <button class="button" onclick="clearLogs()">🗑️ Effacer les logs</button>
        </div>
    </div>

    <script>
        let selectedNetwork = null;
        
        function addLog(message, type = 'info') {
            const logs = document.getElementById('logs');
            const timestamp = new Date().toLocaleTimeString();
            const logEntry = document.createElement('div');
            logEntry.innerHTML = `[${timestamp}] ${message}`;
            logEntry.style.color = type === 'error' ? '#ff0000' : type === 'success' ? '#00ff00' : '#ffffff';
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
                    <strong>Signal:</strong> ${network.power} dBm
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
            
            addLog(`🎯 Réseau sélectionné: ${network.essid || 'Hidden'} (${network.bssid})`, 'info');
        }
        
        async function startAttack() {
            const attackType = document.getElementById('attackType').value;
            const target = document.getElementById('target').value;
            const channel = document.getElementById('channel').value;
            const duration = document.getElementById('duration').value;
            
            if (!target) {
                addLog('❌ Veuillez spécifier une cible', 'error');
                return;
            }
            
            const attackData = {
                attackType: attackType,
                target: target,
                channel: parseInt(channel),
                duration: parseInt(duration)
            };
            
            if (selectedNetwork && selectedNetwork.essid) {
                attackData.ssid = selectedNetwork.essid;
            }
            
            addLog(`🚀 Lancement attaque ${attackType} sur ${target}...`, 'info');
            
            try {
                const response = await fetch('/api/attack/start', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(attackData)
                });
                
                const data = await response.json();
                
                if (data.success) {
                    addLog(`✅ Attaque ${attackType} réussie!`, 'success');
                    data.logs.forEach(log => addLog(log, 'info'));
                } else {
                    addLog(`❌ Attaque ${attackType} échouée`, 'error');
                    data.logs.forEach(log => addLog(log, 'error'));
                }
            } catch (error) {
                addLog(`❌ Erreur lors de l'attaque: ${error}`, 'error');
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
            
            attacks.slice(-10).reverse().forEach(attack => {
                const attackDiv = document.createElement('div');
                attackDiv.className = 'network-item';
                attackDiv.innerHTML = `
                    <strong>${attack.type}</strong> sur ${attack.target}<br>
                    <em>${new Date(attack.timestamp).toLocaleString()}</em><br>
                    <span style="color: ${attack.result === 'SUCCESS' ? '#00ff00' : '#ff0000'}">
                        ${attack.result}
                    </span>
                `;
                historyList.appendChild(attackDiv);
            });
        }
        
        // Fonction pour récupérer les logs d'attaque en temps réel
        async function refreshAttackLogs() {
            try {
                const response = await fetch('/api/attack/logs');
                const data = await response.json();
                if (data.success && data.logs.length > 0) {
                    const logs = document.getElementById('logs');
                    // Afficher seulement les nouveaux logs DeAuth
                    data.logs.forEach(log => {
                        if (log.includes('DeAuth') || log.includes('📡') || log.includes('📊')) {
                            addLog(log, 'success');
                        }
                    });
                }
            } catch (error) {
                // Ignore les erreurs silencieuses
            }
        }
        
        // Rafraîchir les logs toutes les 2 secondes pendant les attaques
        setInterval(refreshAttackLogs, 2000);

        // Auto-refresh des logs toutes les 5 secondes
        setInterval(() => {
            if (document.getElementById('logs').children.length > 100) {
                clearLogs();
            }
        }, 5000);
        
        addLog('🛡️ WiFi Audit Framework initialisé', 'success');
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/scan', methods=['GET'])
def api_scan():
    try:
        success, result = scanner.scan_networks(duration=30)
        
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
            
        elif attack_type == "WPA":
            channel = data.get("channel", 1)
            attack = WPAAttack()
            success, logs = attack.attack_wpa(target, channel)
            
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
            gateway = "192.168.1.1"  # À adapter selon le réseau
            success, logs = attack.arp_spoofing(target, gateway, duration)
            
        else:
            return jsonify({"error": f"Type d'attaque non supporté: {attack_type}"}), 400
        
        return jsonify({
            "success": success,
            "logs": logs,
            "target": target,
            "attack_type": attack_type
        })
        
    except Exception as e:
        logger.log_error(f"Erreur API attaque: {e}")
        return jsonify({
            "success": False,
            "error": str(e)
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

@app.route('/wpa_attack', methods=['POST'])
def wpa_attack():
    """Route WPA avec debug ultra-détaillé"""
    print("=" * 60)
    print("🔍 [DEBUG SERVEUR] Route /wpa_attack appelée")
    print(f"🔍 [DEBUG SERVEUR] Méthode: {request.method}")
    print(f"🔍 [DEBUG SERVEUR] Headers: {dict(request.headers)}")
    print(f"🔍 [DEBUG SERVEUR] Content-Type: {request.content_type}")
    
    try:
        # Récupérer les données JSON avec debug
        print("🔍 [DEBUG SERVEUR] Tentative récupération JSON...")
        data = request.get_json()
        print(f"🔍 [DEBUG SERVEUR] Données JSON reçues: {data}")
        print(f"🔍 [DEBUG SERVEUR] Type des données: {type(data)}")
        
        if not data:
            error_response = {
                'success': False,
                'logs': ['[-] [DEBUG] Aucune donnée JSON reçue du client']
            }
            print(f"🔍 [DEBUG SERVEUR] Réponse erreur (pas de data): {error_response}")
            return jsonify(error_response)
        
        bssid = data.get('bssid')
        duration = data.get('duration', 120)
        
        print(f"🔍 [DEBUG SERVEUR] BSSID extrait: {bssid}")
        print(f"🔍 [DEBUG SERVEUR] Duration extraite: {duration}")
        
        if not bssid:
            error_response = {
                'success': False,
                'logs': ['[-] [DEBUG] BSSID manquant dans les données JSON']
            }
            print(f"🔍 [DEBUG SERVEUR] Réponse erreur (pas de BSSID): {error_response}")
            return jsonify(error_response)
        
        print("🔍 [DEBUG SERVEUR] Import de WPAAttack...")
        from core.attacks.wpa_attack import WPAAttack
        print("🔍 [DEBUG SERVEUR] WPAAttack importé avec succès")
        
        print("🔍 [DEBUG SERVEUR] Création instance WPAAttack...")
        wpa = WPAAttack()
        print("🔍 [DEBUG SERVEUR] Instance WPAAttack créée")
        
        print(f"🔍 [DEBUG SERVEUR] Appel wpa.wpa_attack({bssid}, duration={duration})...")
        success, logs = wpa.wpa_attack(bssid, duration=duration)
        print(f"🔍 [DEBUG SERVEUR] Retour wpa_attack: success={success}, logs={logs}")
        print(f"🔍 [DEBUG SERVEUR] Type success: {type(success)}, Type logs: {type(logs)}")
        
        # Construction de la réponse avec vérifications
        response = {
            'success': bool(success) if success is not None else False,
            'logs': logs if isinstance(logs, list) else [str(logs)] if logs else []
        }
        
        print(f"🔍 [DEBUG SERVEUR] Réponse finale construite: {response}")
        print(f"🔍 [DEBUG SERVEUR] Type réponse: {type(response)}")
        print(f"🔍 [DEBUG SERVEUR] Clés réponse: {list(response.keys())}")
        print(f"🔍 [DEBUG SERVEUR] Envoi de la réponse JSON...")
        
        json_response = jsonify(response)
        print(f"🔍 [DEBUG SERVEUR] JSON Response créé: {json_response}")
        print("=" * 60)
        return json_response
        
    except Exception as e:
        import traceback
        error_msg = str(e)
        traceback_str = traceback.format_exc()
        
        print(f"🔍 [DEBUG SERVEUR] EXCEPTION CAPTURÉE: {error_msg}")
        print(f"🔍 [DEBUG SERVEUR] TRACEBACK COMPLET:")
        print(traceback_str)
        
        error_response = {
            'success': False,
            'logs': [
                f'[-] [DEBUG] Erreur serveur: {error_msg}',
                f'[-] [DEBUG] Traceback: {traceback_str}'
            ]
        }
        
        print(f"🔍 [DEBUG SERVEUR] Réponse erreur finale: {error_response}")
        print("=" * 60)
        return jsonify(error_response))
        
    except Exception as e:
        return jsonify({
            "success": False,
            "logs": [f"[-] Erreur: {str(e)}"]
        })


if __name__ == '__main__':
    print("🔍 WiFi Audit Framework démarré")
    print("⚠️  ATTENTION: Utilisation uniquement sur vos propres réseaux!")
    print("📡 Interface web: http://localhost:5000")
    
    app.run(host='127.0.0.1', port=5000, debug=False)

@app.route('/api/attack/logs', methods=['GET'])
def api_attack_logs():
    """API pour récupérer les logs d'attaque en temps réel"""
    try:
        # Lire les derniers logs
        log_file = os.path.join(Config.LOGS_DIR, "audit.log")
        if os.path.exists(log_file):
            with open(log_file, 'r') as f:
                lines = f.readlines()
                recent_logs = lines[-50:]  # 50 dernières lignes
                return jsonify({
                    "success": True,
                    "logs": [line.strip() for line in recent_logs]
                })
        else:
            return jsonify({"success": True, "logs": []})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500

def wpa_attack():
    print("[DEBUG] Route wpa_attack appelée")
    try:
        data = request.get_json()
        print(f"[DEBUG] Données reçues: {data}")
        bssid = data.get("bssid")
        duration = data.get("duration", 120)
        print(f"[DEBUG] BSSID: {bssid}, Duration: {duration}")
        
        if not bssid:
            print("[DEBUG] BSSID manquant")
            return jsonify({
                "success": False,
                "logs": ["[-] BSSID manquant"]
            })
        
        print("[DEBUG] Importing WPAAttack...")
        from core.attacks.wpa_attack import WPAAttack
        print("[DEBUG] Creating WPAAttack instance...")
        wpa = WPAAttack()
        print("[DEBUG] Calling wpa_attack method...")
        success, logs = wpa.wpa_attack(bssid, duration=duration)
        print(f"[DEBUG] Result: success={success}, logs={logs}")
        
        response = {
            "success": success,
            "logs": logs if logs else []
        }
        print(f"[DEBUG] Sending response: {response}")
        return jsonify(response)
        
    except Exception as e:
        print(f"[DEBUG] Exception: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({
            "success": False,
            "logs": [f"[-] Erreur: {str(e)}"]
        })


    try:
        data = request.get_json()
        bssid = data.get('bssid')
        duration = data.get('duration', 120)
        
        if not bssid:
            return jsonify({
                'success': False,
                'logs': ['[-] BSSID manquant']
            })
        
        from core.attacks.wpa_attack import WPAAttack
        wpa = WPAAttack()
        success, logs = wpa.wpa_attack(bssid, duration=duration)
        
        return jsonify({
            'success': success,
            'logs': logs if logs else []
        })
        
    except Exception as e:
        return jsonify({
            'success': False,
            'logs': [f'[-] Erreur: {str(e)}']
        })

