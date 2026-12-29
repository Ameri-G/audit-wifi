import os
import json
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER

class SimplePDFGenerator:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.setup_styles()
    
    def setup_styles(self):
        """Styles simples pour le PDF"""
        self.styles.add(ParagraphStyle(
            name='CustomTitle',  # ← CORRIGÉ
            parent=self.styles['Heading1'],
            fontSize=16,
            spaceAfter=20,
            alignment=TA_CENTER,
            textColor=colors.darkblue
        ))
        
        self.styles.add(ParagraphStyle(
            name='LogEntry',
            parent=self.styles['Normal'],
            fontSize=9,
            fontName='Courier',
            spaceBefore=2,
            leftIndent=10
        ))

    def generate_from_existing_data(self, attack_data, output_path):
        """Génère un PDF à partir des données d'attaque existantes"""
        try:
            doc = SimpleDocTemplate(output_path, pagesize=letter, 
                                  rightMargin=72, leftMargin=72, 
                                  topMargin=72, bottomMargin=18)
            
            story = []
            
            # Titre
            title = f"Rapport d'Attaque {attack_data.get('type', 'WiFi')}"
            story.append(Paragraph(title, self.styles['CustomTitle']))  # ← CORRIGÉ
            story.append(Spacer(1, 20))
            
            # Informations générales
            story.append(Paragraph("<b>INFORMATIONS GÉNÉRALES</b>", self.styles['Heading2']))
            info_text = f"""
            <b>Type d'attaque:</b> {attack_data.get('type', 'N/A')}<br/>
            <b>Cible (BSSID):</b> {attack_data.get('target', 'N/A')}<br/>
            <b>Statut:</b> {attack_data.get('result', 'N/A')}<br/>
            <b>Date/Heure:</b> {attack_data.get('timestamp', 'N/A')}<br/>
            <b>ID Attaque:</b> {attack_data.get('id', 'N/A')}<br/>
            """
            story.append(Paragraph(info_text, self.styles['Normal']))
            story.append(Spacer(1, 20))
            
            # Logs détaillés si disponibles
            story.append(Paragraph("<b>LOGS DÉTAILLÉS</b>", self.styles['Heading2']))
            
            # Récupérer les logs depuis le fichier spécifique
            logs = self.get_attack_logs(attack_data)
            
            if logs:
                for log_entry in logs[:100]:  # Limiter à 100 lignes
                    clean_log = self.clean_log_entry(str(log_entry))
                    story.append(Paragraph(clean_log, self.styles['LogEntry']))
            else:
                story.append(Paragraph("Aucun log détaillé disponible.", self.styles['Normal']))
            
            # Générer le PDF
            doc.build(story)
            return True, "PDF généré avec succès"
            
        except Exception as e:
            return False, f"Erreur: {str(e)}"
    
    def get_attack_logs(self, attack_data):
        """Récupère les logs depuis les fichiers de log"""
        logs = []
        
        # Essayer de trouver le fichier de log basé sur l'ID ou timestamp
        try:
            log_dir = "logs/attack_logs"
            if os.path.exists(log_dir):
                # Chercher les fichiers de log récents
                for filename in os.listdir(log_dir):
                    if filename.endswith('.json'):
                        file_path = os.path.join(log_dir, filename)
                        with open(file_path, 'r') as f:
                            log_data = json.load(f)
                            if (log_data.get('target') == attack_data.get('target') and
                                log_data.get('type') == attack_data.get('type')):
                                return log_data.get('logs', [])
        except:
            pass
        
        # Retourner les informations de base si pas de logs détaillés
        return [
            f"Attaque {attack_data.get('type')} sur {attack_data.get('target')}",
            f"Statut: {attack_data.get('result')}",
            f"Timestamp: {attack_data.get('timestamp')}",
            "Logs détaillés non disponibles pour cette attaque."
        ]
    
    def clean_log_entry(self, log_entry):
        """Nettoie les entrées de log pour le PDF"""
        # Supprimer/remplacer les émojis et caractères spéciaux
        cleaned = str(log_entry).strip()
        
        emoji_map = {
            '🔓': '[WEP]', '🔐': '[WPA]', '📡': '[SCAN]', '✅': '[OK]',
            '❌': '[ERROR]', '⚠️': '[WARN]', '🎯': '[TARGET]', '💻': '[CMD]',
            '📊': '[INFO]', '🔍': '[SEARCH]', '⏱️': '[TIME]', '🚀': '[START]',
            '💥': '[ATTACK]', '🔑': '[KEY]', '📈': '[PROGRESS]', '💡': '[TIP]'
        }
        
        for emoji, replacement in emoji_map.items():
            cleaned = cleaned.replace(emoji, replacement)
        
        return cleaned
