import re
import secrets
import shlex
import time

import bcrypt
import yaml
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, field_validator

from . import audit
from .ssh import run_remote

app = FastAPI()

NAME_PATTERN = r"[a-z0-9_-]{1,30}"
DUMMY_HASH = bcrypt.hashpw(b"dummy", bcrypt.gensalt()).decode()

SESSION_COOKIE = "panel_session"
SESSION_DURATION = 8 * 3600     # une session dure 8 heures
COOKIE_SECURE = False           # METTRE True une fois derrière HTTPS (Phase 6)
MAX_FAILURES = 5                # essais ratés autorisés...
FAILURE_WINDOW = 300            # ...pendant 5 minutes

sessions = {}   # jeton -> {"name": ..., "expires": ...}  (en mémoire)
failures = {}   # adresse IP -> liste des heures d'échec


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def load_users() -> dict:
    with open("users.yaml") as f:
        return (yaml.safe_load(f) or {}).get("users", {})


# --- 1. Qui est connecté ? (lit le cookie de session) ---
def current_user(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    s = sessions.get(token) if token else None
    if not s or s["expires"] < time.time():
        sessions.pop(token, None)
        raise HTTPException(401, "Non connecté")
    user = load_users().get(s["name"])
    if not user:                       # compte supprimé entre-temps
        sessions.pop(token, None)
        raise HTTPException(401, "Non connecté")
    return {"name": s["name"], "subnet": user["subnet_id"], "role": user.get("role", "dev")}


class LoginRequest(BaseModel):
    username: str
    password: str


@app.post("/api/login")
def login(req: LoginRequest, request: Request, response: Response):
    ip = client_ip(request)
    now = time.time()
    recent = [t for t in failures.get(ip, []) if now - t < FAILURE_WINDOW]
    failures[ip] = recent
    if len(recent) >= MAX_FAILURES:
        audit.log(req.username[:30], "login_blocked", result="denied", ip=ip)
        raise HTTPException(429, "Trop d'essais. Réessaie dans 5 minutes.")

    user = load_users().get(req.username)
    stored = user["hash"] if user else DUMMY_HASH
    try:
        ok = bcrypt.checkpw(req.password.encode(), stored.encode())
    except ValueError:
        ok = False
    if not user or not ok:
        failures[ip].append(now)
        audit.log(req.username[:30], "login_failed", result="denied", ip=ip)
        raise HTTPException(401, "Identifiant ou mot de passe incorrect.")

    token = secrets.token_urlsafe(32)
    sessions[token] = {"name": req.username, "expires": now + SESSION_DURATION}
    response.set_cookie(
        SESSION_COOKIE, token, max_age=SESSION_DURATION,
        httponly=True,          # le JavaScript ne peut pas lire ce cookie
        samesite="strict",      # n'est pas envoyé depuis un autre site
        secure=COOKIE_SECURE,
    )
    audit.log(req.username, "login", result="ok", ip=ip)
    return {"message": "Connecté"}


@app.post("/api/logout")
def logout(request: Request, response: Response, user: dict = Depends(current_user)):
    sessions.pop(request.cookies.get(SESSION_COOKIE), None)
    response.delete_cookie(SESSION_COOKIE)
    audit.log(user["name"], "logout", result="ok", ip=client_ip(request))
    return {"message": "Déconnecté"}


@app.get("/")
def home(request: Request):
    # Connecté : le panneau. Sinon : la page de connexion.
    try:
        current_user(request)
        page = "app/index.html"
    except HTTPException:
        page = "app/login.html"
    return FileResponse(page, headers={"Cache-Control": "no-store"})


# --- 2. Données acceptées ---
class DbRequest(BaseModel):
    name: str
    engine: str = "postgres"

    @field_validator("name")
    @classmethod
    def valid_name(cls, v):
        if not re.fullmatch(NAME_PATTERN, v):
            raise ValueError("Nom invalide (a-z, 0-9, - et _ uniquement)")
        return v


# --- 3. Modèles Docker par type de base ---
ENGINES = {
    "postgres": "-e POSTGRES_PASSWORD={pw} -v {n}_data:/var/lib/postgresql/data postgres:16",
    "mysql": "-e MYSQL_ROOT_PASSWORD={pw} -v {n}_data:/var/lib/mysql mysql:8",
    "redis": "-v {n}_data:/data redis:7 redis-server --requirepass {pw} --appendonly yes",
}

INSPECT_FORMAT = (
    "{{.Name}}|{{.State.Status}}|{{.Config.Image}}|"
    "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
)


def ensure_network(u: dict) -> str:
    """Crée le réseau privé de l'utilisateur s'il n'existe pas encore."""
    net = shlex.quote(f"net-{u['name']}")
    owner = shlex.quote(f"owner={u['name']}")
    run_remote(
        f"docker network inspect {net} >/dev/null 2>&1 || "
        f"docker network create --subnet 10.10.{u['subnet']}.0/24 --label {owner} {net}"
    )
    return net


# --- 4. Routes ---


@app.get("/api/me")
def me(user: dict = Depends(current_user)):
    return user


@app.post("/api/db")
def create_db(req: DbRequest, request: Request, user: dict = Depends(current_user)):
    ip = client_ip(request)
    target = f"{req.engine}:{req.name}"
    if req.engine not in ENGINES:
        raise HTTPException(400, "Type de base inconnu")

    full = f"{user['name']}-{req.name}"          # le préfixe évite les collisions entre utilisateurs
    n = shlex.quote(full)
    pw = secrets.token_hex(16)
    template = ENGINES[req.engine].format(n=n, pw=pw)
    try:
        net = ensure_network(user)
        run_remote(
            f"docker run -d --name {n} --network {net} "
            f"--label {shlex.quote('owner=' + user['name'])} "
            f"--label {shlex.quote('engine=' + req.engine)} {template}"
        )
        cont_ip = run_remote(
            f"docker inspect -f '{{{{range .NetworkSettings.Networks}}}}"
            f"{{{{.IPAddress}}}}{{{{end}}}}' {n}"
        ).strip()
    except Exception:
        audit.log(user["name"], "db_create", target, "error", ip)
        raise HTTPException(500, "Échec de la création (le nom existe peut-être déjà).")

    audit.log(user["name"], "db_create", target, "ok", ip)
    return {
        "message": f"Base {req.engine} '{req.name}' créée.\nAdresse IP : {cont_ip}",
        "password": pw,
    }


@app.delete("/api/db/{name}")
def delete_db(name: str, request: Request, user: dict = Depends(current_user)):
    ip = client_ip(request)
    if not re.fullmatch(NAME_PATTERN, name):
        raise HTTPException(400, "Nom invalide")
    full = shlex.quote(f"{user['name']}-{name}")
    try:
        # Sécurité : on vérifie que le conteneur appartient bien à l'utilisateur
        owner = run_remote(
            f"docker inspect -f '{{{{index .Config.Labels \"owner\"}}}}' {full}"
        ).strip()
        if owner != user["name"]:
            raise PermissionError
        run_remote(f"docker rm -f {full}; docker volume rm {shlex.quote(user['name'] + '-' + name + '_data')} || true")
    except Exception:
        audit.log(user["name"], "db_delete", name, "error", ip)
        raise HTTPException(404, "Base introuvable ou non autorisée.")
    audit.log(user["name"], "db_delete", name, "ok", ip)
    return {"message": f"Base '{name}' supprimée."}


@app.get("/api/status")
def status(user: dict = Depends(current_user)):
    flt = shlex.quote(f"label=owner={user['name']}")
    out = run_remote(
        f"docker ps -aq --filter {flt} | xargs -r docker inspect --format {shlex.quote(INSPECT_FORMAT)}"
    )
    prefix = user["name"] + "-"
    items = []
    for line in out.strip().splitlines():
        name, state, image, cont_ip = (line.split("|") + ["", "", "", ""])[:4]
        name = name.lstrip("/")
        items.append({
            "name": name[len(prefix):] if name.startswith(prefix) else name,
            "status": state, "image": image, "ip": cont_ip,
        })
    return {"containers": items}


@app.get("/api/audit")
def get_audit(user: dict = Depends(current_user)):
    # Un admin voit tout, un dev ne voit que ses propres actions
    who = None if user["role"] == "admin" else user["name"]
    return {"entries": audit.read(who)}


# --- Machines virtuelles ---
from .vms import build_router
app.include_router(build_router(current_user, client_ip))

# --- Réseau HA ---
from .ha import build_router as build_ha_router
app.include_router(build_ha_router(current_user, client_ip))

# --- Mots de passe des VM ---
from .passwords import build_router as build_pw_router
app.include_router(build_pw_router(current_user, client_ip))

# --- Applications ---
from .apps import build_router as build_apps_router
app.include_router(build_apps_router(current_user, client_ip))
