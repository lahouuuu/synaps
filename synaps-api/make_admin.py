from database import SessionLocal
from models import User

# Ouvre une connexion à la base
db = SessionLocal()

# L'email de ton compte à promouvoir
mon_email = "lahou2001@hotmail.fr" 

# Cherche l'utilisateur
user = db.query(User).filter(User.email == mon_email).first()

if user:
    user.role = "admin"  # Le passage en mode Dieu
    db.commit()          # Sauvegarde la modification
    print(f"✅ SUCCÈS : {user.email} est maintenant Administrateur !")
else:
    print("❌ ERREUR : Utilisateur introuvable. Vérifie l'email.")

db.close()