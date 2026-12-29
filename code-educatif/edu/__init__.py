from flask import Blueprint

edu_bp = Blueprint('edu', __name__, 
                   template_folder='.',
                   static_folder='static')

from . import routes
