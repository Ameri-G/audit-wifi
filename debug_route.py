import sys

# Lire app.py et remplacer la route wpa_attack par une version avec debug
with open('app.py', 'r') as f:
    content = f.read()

# Nouvelle route avec debug maximum
new_route = '''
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
        return jsonify(error_response)
'''

# Remplacer l'ancienne route par la nouvelle
import re
pattern = r'@app\.route\([\'\"]/wpa_attack[\'\"],[^}]+}[^}]+}'
content = re.sub(pattern, new_route.strip(), content)

# Sauvegarder
with open('app.py', 'w') as f:
    f.write(content)

print("✅ Route debug ajoutée dans app.py")
