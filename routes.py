from flask import Blueprint, render_template, jsonify
import os, sys

# Permet d'importer scanner.py même si on lance Flask depuis la racine
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../../core/networkmap')))
from scanner import scan_devices

networkmap = Blueprint(
    'networkmap', __name__,
    url_prefix='/networkmap',
    template_folder='templates',
    static_folder='static'
)

@networkmap.route('/')
def network_map_home():
    return render_template('network_map.html')

@networkmap.route('/api/devices')
def network_map_api():
    devices = scan_devices()
    return jsonify({"success": True, "devices": devices})
