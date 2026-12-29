import os
import time
import json
from datetime import datetime
from config.settings import Config

class AuditLogger:
    LOG_FILE = os.path.join(Config.LOGS_DIR, "audit.log")
    HISTORY_FILE = os.path.join(Config.LOGS_DIR, "history.log")
    ATTACK_LOGS_DIR = os.path.join(Config.LOGS_DIR, "attack_logs")

    def __init__(self):
        os.makedirs(Config.LOGS_DIR, exist_ok=True)
        os.makedirs(self.ATTACK_LOGS_DIR, exist_ok=True)

    def log_scan(self, scan_type, message):
        with open(self.LOG_FILE, "a") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [{scan_type}] {message}\n")

    def log_attack(self, attack_type, target, result, details, logs=None):
        """Logger une attaque avec ses logs détaillés"""
        timestamp = time.strftime('%Y-%m-%d %H:%M:%S')
        attack_id = f"{attack_type}_{int(time.time())}"
        
        # ✅ AMÉLIORATION : Ajouter un indicateur de logs détaillés
        entry = {
            "id": attack_id,
            "timestamp": timestamp,
            "type": attack_type,
            "target": target,
            "result": result,
            "details": details,
            "has_detailed_logs": bool(logs),  # ← NOUVEAU
            "logs_count": len(logs) if logs else 0  # ← NOUVEAU
        }
        
        with open(self.HISTORY_FILE, "a") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        
        # Sauvegarder les logs détaillés dans un fichier séparé
        if logs:
            logs_file = os.path.join(self.ATTACK_LOGS_DIR, f"{attack_id}.json")
            logs_data = {
                "id": attack_id,
                "attack_type": attack_type,
                "target": target,
                "timestamp": timestamp,
                "result": result,
                "logs": logs,
                "details": details,
                "summary": self._generate_logs_summary(logs)  # ← NOUVEAU
            }
            
            with open(logs_file, "w", encoding='utf-8') as f:
                json.dump(logs_data, f, indent=2, ensure_ascii=False)
        
        # ✅ AMÉLIORATION : Log de confirmation
        print(f"[LOGGER] Attaque enregistrée: {attack_id} ({'avec' if logs else 'sans'} logs détaillés)")
        return attack_id

    def _generate_logs_summary(self, logs):
        """Générer un résumé des logs pour l'interface"""
        if not logs:
            return None
        
        summary = {
            "total_entries": len(logs),
            "categories": {},
            "key_events": [],
            "duration": None
        }
        
        # Analyser les catégories
        for log_entry in logs:
            if isinstance(log_entry, dict) and 'category' in log_entry:
                category = log_entry['category']
                summary["categories"][category] = summary["categories"].get(category, 0) + 1
            
            # Extraire les événements clés
            if isinstance(log_entry, dict) and log_entry.get('level') in ['SUCCESS', 'ERROR', 'WARNING']:
                summary["key_events"].append({
                    'level': log_entry.get('level'),
                    'message': log_entry.get('message', '')[:100],
                    'timestamp': log_entry.get('timestamp')
                })
        
        # Limiter les événements clés
        summary["key_events"] = summary["key_events"][:10]
        
        return summary

    def log_error(self, message):
        with open(self.LOG_FILE, "a") as f:
            f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [ERROR] {message}\n")

    def get_attack_history(self, limit=None, attack_type=None):
        """Récupérer l'historique des attaques avec filtres"""
        if not os.path.exists(self.HISTORY_FILE):
            return []
        
        attacks = []
        with open(self.HISTORY_FILE, "r", encoding='utf-8') as f:
            for line in f:
                if line.strip():
                    try:
                        attack = json.loads(line.strip())
                        
                        # ✅ AMÉLIORATION : Filtrage par type d'attaque
                        if attack_type and attack.get('type') != attack_type:
                            continue
                        
                        attacks.append(attack)
                    except json.JSONDecodeError:
                        continue
        
        # Trier par timestamp (plus récent en premier)
        attacks.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
        
        # ✅ AMÉLIORATION : Limitation du nombre de résultats
        if limit:
            attacks = attacks[:limit]
        
        return attacks

    def get_attack_logs(self, attack_id):
        """Récupérer les logs détaillés d'une attaque spécifique"""
        logs_file = os.path.join(self.ATTACK_LOGS_DIR, f"{attack_id}.json")
        
        if not os.path.exists(logs_file):
            return None
        
        try:
            with open(logs_file, "r", encoding='utf-8') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return None

    # ✅ NOUVELLES MÉTHODES POUR L'INTERFACE WEB

    def get_attacks_by_target(self, target):
        """Récupérer toutes les attaques pour une cible spécifique"""
        all_attacks = self.get_attack_history()
        return [attack for attack in all_attacks if attack.get('target') == target]

    def get_attack_stats(self):
        """Récupérer des statistiques globales"""
        attacks = self.get_attack_history()
        
        stats = {
            'total_attacks': len(attacks),
            'successful_attacks': len([a for a in attacks if a.get('result') == 'SUCCESS']),
            'attack_types': {},
            'recent_activity': attacks[:5] if attacks else []
        }
        
        # Compter par type d'attaque
        for attack in attacks:
            attack_type = attack.get('type', 'UNKNOWN')
            stats['attack_types'][attack_type] = stats['attack_types'].get(attack_type, 0) + 1
        
        return stats

    def search_attacks(self, query, field='target'):
        """Rechercher dans l'historique des attaques"""
        attacks = self.get_attack_history()
        results = []
        
        query = query.lower()
        for attack in attacks:
            if field == 'target' and query in attack.get('target', '').lower():
                results.append(attack)
            elif field == 'type' and query in attack.get('type', '').lower():
                results.append(attack)
            elif field == 'all':
                search_text = f"{attack.get('target', '')} {attack.get('type', '')} {attack.get('result', '')}"
                if query in search_text.lower():
                    results.append(attack)
        
        return results

    def cleanup_old_logs(self, days=30):
        """Nettoyer les anciens logs (plus de X jours)"""
        cutoff_time = time.time() - (days * 24 * 3600)
        cleaned_count = 0
        
        try:
            for filename in os.listdir(self.ATTACK_LOGS_DIR):
                if filename.endswith('.json'):
                    filepath = os.path.join(self.ATTACK_LOGS_DIR, filename)
                    if os.path.getmtime(filepath) < cutoff_time:
                        os.remove(filepath)
                        cleaned_count += 1
            
            print(f"[LOGGER] Nettoyage terminé: {cleaned_count} fichiers supprimés")
            return cleaned_count
            
        except Exception as e:
            print(f"[LOGGER] Erreur nettoyage: {e}")
            return 0
