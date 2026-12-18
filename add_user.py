import sys
import getpass
import bcrypt
import yaml

if len(sys.argv) != 2:
    print("Usage : python add_user.py nom_utilisateur")
    sys.exit(1)

name = sys.argv[1]
password = getpass.getpass("Mot de passe : ")
confirm = getpass.getpass("Confirme le mot de passe : ")
if password != confirm:
    print("Les mots de passe ne correspondent pas.")
    sys.exit(1)

# Transforme le mot de passe en hash irréversible
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

# Lit users.yaml s'il existe, sinon part d'un fichier vide
try:
    with open("users.yaml") as f:
        data = yaml.safe_load(f) or {"users": {}}
except FileNotFoundError:
    data = {"users": {}}

data["users"][name] = {"hash": hashed}

with open("users.yaml", "w") as f:
    yaml.safe_dump(data, f)

print(f"Utilisateur '{name}' créé.")
