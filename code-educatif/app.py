# Petit serveur Flask pour lancer la plateforme pédagogique seule.
# (Le framework d'audit complet n'est volontairement pas publié ici.)
from flask import Flask, redirect
from edu.routes import edu

app = Flask(__name__)
app.register_blueprint(edu)   # pages sous /edu

@app.route("/")
def home():
    return redirect("/edu/")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
