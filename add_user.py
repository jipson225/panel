import os
import re
import sys
import getpass
import bcrypt
import yaml

args = sys.argv[1:]
if not args or len(args) > 2 or (len(args) == 2 and args[1] != "admin"):
    print("Usage : python add_user.py nom        (utilisateur normal)")
    print("        python add_user.py nom admin  (administrateur)")
    sys.exit(1)

name = args[0]
role = "admin" if len(args) == 2 else "dev"

if not re.fullmatch(r"[a-z0-9]{1,20}", name):
    print("Nom invalide : lettres minuscules et chiffres seulement (20 max).")
    sys.exit(1)

try:
    with open("users.yaml") as f:
        data = yaml.safe_load(f) or {}
except FileNotFoundError:
    data = {}
users = data.setdefault("users", {})

if name in users:
    print(f"'{name}' existe déjà.")
    sys.exit(1)

password = getpass.getpass("Mot de passe : ")
if password != getpass.getpass("Confirme le mot de passe : "):
    print("Les mots de passe ne correspondent pas.")
    sys.exit(1)
if len(password.encode()) > 72:
    print("Mot de passe trop long (72 caractères maximum).")
    sys.exit(1)

# Premier numéro de sous-réseau libre entre 1 et 254
used = {u["subnet_id"] for u in users.values()}
subnet_id = next(n for n in range(1, 255) if n not in used)

users[name] = {
    "hash": bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
    "subnet_id": subnet_id,
    "role": role,
}

with open("users.yaml", "w") as f:
    yaml.safe_dump(data, f)
os.chmod("users.yaml", 0o600)   # lisible par toi seul

print(f"Utilisateur '{name}' ({role}) créé, réseau 10.10.{subnet_id}.0/24")
