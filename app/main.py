import re
import secrets
import shlex

import bcrypt
import yaml
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel, field_validator

from .ssh import run_remote

app = FastAPI()
security = HTTPBasic()

NAME_PATTERN = r"[a-z0-9_-]{1,30}"


# --- 1. Vérifier qui est connecté ---
def current_user(creds: HTTPBasicCredentials = Depends(security)) -> str:
    with open("users.yaml") as f:
        users = yaml.safe_load(f)["users"]
    user = users.get(creds.username)
    # On compare toujours un hash, même si l'utilisateur n'existe pas
    fake = "$2b$12$C6UzMDM.H6dfI/f/IKcEeO5pRKXk1x9eQb0G8i1g1u0dQe5w5kR7e"
    stored = user["hash"] if user else fake
    ok = bcrypt.checkpw(creds.password.encode(), stored.encode())
    if not user or not ok:
        raise HTTPException(
            401, "Identifiants invalides", headers={"WWW-Authenticate": "Basic"}
        )
    return creds.username


# --- 2. Les données acceptées depuis le navigateur ---
class DbRequest(BaseModel):
    name: str
    engine: str = "postgres"

    @field_validator("name")
    @classmethod
    def valid_name(cls, v):
        if not re.fullmatch(NAME_PATTERN, v):
            raise ValueError("Nom invalide (a-z, 0-9, - et _ uniquement)")
        return v


# --- 3. Modèles de commandes par type de base ---
# {n} = nom du conteneur, {pw} = mot de passe généré
ENGINES = {
    "postgres": (
        "-e POSTGRES_PASSWORD={pw} "
        "-v {n}_data:/var/lib/postgresql/data postgres:16"
    ),
    "mysql": (
        "-e MYSQL_ROOT_PASSWORD={pw} "
        "-v {n}_data:/var/lib/mysql mysql:8"
    ),
    "redis": (
        "-v {n}_data:/data redis:7 "
        "redis-server --requirepass {pw} --appendonly yes"
    ),
}


# --- 4. Les boutons ---
@app.get("/")
def home(user: str = Depends(current_user)):
    return FileResponse("app/index.html")


@app.post("/api/db")
def create_db(req: DbRequest, user: str = Depends(current_user)):
    if req.engine not in ENGINES:
        raise HTTPException(400, "Type de base inconnu")
    pw = secrets.token_urlsafe(16)
    n = shlex.quote(req.name)
    template = ENGINES[req.engine].format(n=n, pw=shlex.quote(pw))
    cmd = (
        "docker network create appnet 2>/dev/null || true; "
        f"docker run -d --name {n} --network appnet {template}"
    )
    try:
        run_remote(cmd)
    except Exception as e:
        raise HTTPException(500, f"Échec : {e}")
    return {
        "message": f"Base {req.engine} '{req.name}' créée.",
        "password": pw,
    }


@app.delete("/api/db/{name}")
def delete_db(name: str, user: str = Depends(current_user)):
    if not re.fullmatch(NAME_PATTERN, name):
        raise HTTPException(400, "Nom invalide")
    try:
        run_remote(f"docker rm -f {shlex.quote(name)}")
    except Exception as e:
        raise HTTPException(500, f"Échec : {e}")
    return {"message": f"Base '{name}' supprimée."}


@app.get("/api/status")
def status(user: str = Depends(current_user)):
    out = run_remote("docker ps --format '{{.Names}}  ({{.Status}})'")
    return {"message": out or "Aucun conteneur en cours."}
