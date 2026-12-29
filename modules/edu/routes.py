from flask import Blueprint, render_template, request

edu = Blueprint('edu', __name__, url_prefix='/edu', static_folder='static', template_folder='templates')

# Liste des modules (à réutiliser partout)
modules = [
    {"id": 1, "title": "Sécurité des réseaux WiFi"},
    {"id": 2, "title": "Attaques classiques sur WiFi"},
    {"id": 3, "title": "Sécuriser son point d’accès"},
    {"id": 4, "title": "Outils et commandes de l’auditeur"},
    {"id": 5, "title": "Légal ou illégal ?"},
    {"id": 6, "title": "Attaques Man-in-the-Middle (MITM)"},
    {"id": 7, "title": "Protection contre les attaques"},
    {"id": 8, "title": "Analyse de logs & détection de menaces"},
    {"id": 9, "title": "Sécurité du poste client"},
    {"id": 10, "title": "Cyber Hygiène et bonnes pratiques"},
]

# 20 questions pour le quiz final
QUIZ_QUESTIONS = [
    {"text": "Qu’est-ce qu’un SSID ?", "choices": ["Nom d’un réseau WiFi", "Mot de passe", "Adresse IP"], "answer": 0},
    {"text": "Quel protocole chiffre le WiFi le plus efficacement ?", "choices": ["WEP", "WPA2", "WPA"], "answer": 1},
    {"text": "Que signifie le terme Evil Twin en WiFi ?", "choices": ["Un type de chiffrement", "Un point d’accès frauduleux", "Un outil d’audit"], "answer": 1},
    {"text": "Quel outil permet d’auditer la sécurité d’un réseau WiFi ?", "choices": ["Photoshop", "Aircrack-ng", "Word"], "answer": 1},
    {"text": "Le filtrage MAC suffit-il à sécuriser un WiFi ?", "choices": ["Oui", "Non", "Seulement avec un VPN"], "answer": 1},
    {"text": "Que fait une attaque de désauthentification (Deauth) ?", "choices": ["Détecte le réseau", "Déconnecte les utilisateurs", "Crée un hotspot"], "answer": 1},
    {"text": "Quel est le rôle d’un pare-feu ?", "choices": ["Empêcher l’accès physique", "Contrôler le trafic réseau", "Augmenter la portée WiFi"], "answer": 1},
    {"text": "Que signifie WPA ?", "choices": ["Wireless Protected Access", "WiFi Private Access", "Web Protocol Access"], "answer": 0},
    {"text": "Pourquoi utiliser un VPN sur un WiFi public ?", "choices": ["Pour télécharger plus vite", "Pour chiffrer ses données", "Pour augmenter la puissance du signal"], "answer": 1},
    {"text": "Qu’est-ce qu’un honeypot ?", "choices": ["Un mot de passe", "Un faux système/appât pour attaquants", "Un antivirus"], "answer": 1},
    {"text": "Quel est le risque principal d’un WiFi ouvert ?", "choices": ["La vitesse", "Les interférences", "Le vol de données"], "answer": 2},
    {"text": "Un mot de passe WPA2 doit contenir au moins :", "choices": ["4 caractères", "8 caractères", "12 caractères"], "answer": 1},
    {"text": "Qu’est-ce qu’une attaque Man-in-the-Middle (MITM) ?", "choices": ["Ecoute et interception de communications", "Changement de mot de passe", "Scan de ports"], "answer": 0},
    {"text": "L’adresse MAC est :", "choices": ["Identique pour tous", "Unique à chaque appareil", "Un nom de réseau"], "answer": 1},
    {"text": "Pour cartographier un réseau WiFi on utilise souvent :", "choices": ["GIMP", "NetSpot ou Kismet", "Excel"], "answer": 1},
    {"text": "Un IoT mal sécurisé peut :", "choices": ["Accélérer le WiFi", "Servir de porte d’entrée à un pirate", "Rendre le réseau invisible"], "answer": 1},
    {"text": "Qu’est-ce qu’un WPA handshake ?", "choices": ["Un type de malware", "Un échange de clés d’authentification", "Une attaque"], "answer": 1},
    {"text": "Lequel est un bon réflexe pour sécuriser un WiFi domestique ?", "choices": ["Changer le SSID par défaut", "Partager le mot de passe sur les réseaux sociaux", "Désactiver tout chiffrement"], "answer": 0},
    {"text": "Que fait le protocole WPS (WiFi Protected Setup) ?", "choices": ["Simplifie la connexion, mais présente des failles", "Remplace WPA2", "Est un anti-virus"], "answer": 0},
    {"text": "Quel est le principal risque du phishing sur WiFi ?", "choices": ["Interférences réseau", "Vol d’identifiants", "Perte de signal"], "answer": 1},
]

@edu.route('/')
def edu_home():
    return render_template("edu_home.html", modules=modules)
    
@edu.route('/quiz-final', methods=['GET', 'POST'])
def quiz_final():
    score = None
    if request.method == 'POST':
        user_answers = []
        for i in range(len(QUIZ_QUESTIONS)):
            user_answers.append(request.form.get(f'q{i}'))
        score = 0
        for i, q in enumerate(QUIZ_QUESTIONS):
            if user_answers[i] is not None and int(user_answers[i]) == q['answer']:
                score += 1
    return render_template(
        'quiz_final.html',
        questions=QUIZ_QUESTIONS,
        score=score
    )

@edu.route('/module/<int:modid>')
def edu_module(modid):
    # Sécurité : check id existant, sinon erreur 404
    if modid < 1 or modid > 10:
        return "Module introuvable", 404
    return render_template(f"module_{modid:02}.html", module=modules[modid-1])
