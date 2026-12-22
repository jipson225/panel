import json
import logging
import re
import shlex
import threading

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator

from . import audit
import yaml

NAME = r"[a-z0-9][a-z0-9-]{0,19}"
REPO = r"https://(github\.com|gitlab\.com|bitbucket\.org)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"


def server_host() -> str:
    with open("config.yaml") as f:
        h = yaml.safe_load(f)["server"]["host"]
    return yaml.safe_load(open("config.yaml"))["server"].get("public_host", "localhost") if h in ("127.0.0.1", "::1") else h
from .ssh import run_remote

BASE = "$HOME/panel-apps"          # dossier des applications sur le serveur cible
PORTS = range(8200, 8300)          # ports publiés (les sites statiques utilisent 8100-8199)
MAX_APPS = 3                       # par utilisateur
OWN_DOCKERFILE_ROLES = {"admin"}   # qui peut déployer un dépôt contenant son propre Dockerfile
STATE_FMT = '{{.Label "app-name"}}|{{.State}}'
lock = threading.Lock()            # évite que deux déploiements prennent le même port


class DeployError(Exception):
    """Erreur dont le message peut être montré à l'utilisateur."""


class AppRequest(BaseModel):
    name: str
    repo: str
    port: int = 3000
    start: str = ""

    @field_validator("name")
    @classmethod
    def v_name(cls, v):
        if not re.fullmatch(NAME, v):
            raise ValueError("Nom invalide (a-z, 0-9 et - ; 20 caractères max)")
        return v

    @field_validator("repo")
    @classmethod
    def v_repo(cls, v):
        v = v.strip()
        if ".." in v or not re.fullmatch(REPO, v):
            raise ValueError("Dépôt invalide : https://github.com/utilisateur/depot")
        return v

    @field_validator("port")
    @classmethod
    def v_port(cls, v):
        if not 1024 <= v <= 65535:
            raise ValueError("Port invalide (1024 à 65535)")
        return v

    @field_validator("start")
    @classmethod
    def v_start(cls, v):
        v = v.strip()
        if v and not re.fullmatch(r"[A-Za-z0-9_ ./:=@-]{1,100}", v):
            raise ValueError("Commande invalide (lettres, chiffres et _ . / : = @ -)")
        return v


class EnvRequest(BaseModel):
    key: str
    value: str = ""

    @field_validator("key")
    @classmethod
    def v_key(cls, v):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,49}", v) or v == "PORT":
            raise ValueError("Nom de variable invalide (PORT est réservé)")
        return v

    @field_validator("value")
    @classmethod
    def v_value(cls, v):
        if not re.fullmatch(r"[^\r\n]{0,500}", v):
            raise ValueError("Valeur invalide (une seule ligne, 500 caractères max)")
        return v


def paths(u, n):
    d = f"{BASE}/{u}/{n}"
    return d, f"{d}/src"


def ctr(u, n):
    return f"{u}-app-{n}"


def img(u, n):
    return f"app-{u}-{n}"


def put(path, content, private=False):
    pre = "umask 077; " if private else ""
    run_remote(f"{pre}printf %s {shlex.quote(content)} > {path}")


def read_all_meta(u=None):
    pat = f"{BASE}/{u}/*/meta.json" if u else f"{BASE}/*/*/meta.json"
    out = run_remote(f"cat {pat} 2>/dev/null || true")
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def read_env(u, n):
    d, _ = paths(u, n)
    out = run_remote(f"cat {d}/env 2>/dev/null || true")
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)


def prepare(u, n, start, role):
    """Choisit comment construire l'image. Renvoie (type, chemin du Dockerfile)."""
    d, src = paths(u, n)
    files = set(run_remote(
        f"cd {src} && ls -1 Dockerfile package.json requirements.txt app.py main.py 2>/dev/null; true"
    ).split())
    if "Dockerfile" in files:
        if role not in OWN_DOCKERFILE_ROLES:
            raise DeployError("Ce dépôt contient un Dockerfile : réservé aux administrateurs. "
                              "Retire-le pour un déploiement automatique Node.js ou Python.")
        return "dockerfile", f"{src}/Dockerfile"
    if "package.json" in files:
        kind = "node"
        cmd = shlex.split(start) if start else ["npm", "start"]
        text = ("FROM node:20-alpine\nWORKDIR /app\nCOPY package*.json ./\n"
                "RUN npm install --omit=dev\nCOPY . .\n"
                "RUN mkdir -p /data && chown -R node:node /data /app\nUSER node\n")
    elif "requirements.txt" in files:
        kind = "python"
        if start:
            cmd = shlex.split(start)
        elif "app.py" in files:
            cmd = ["python", "app.py"]
        elif "main.py" in files:
            cmd = ["python", "main.py"]
        else:
            raise DeployError("Indique la commande de démarrage (ni app.py ni main.py trouvé).")
        text = ("FROM python:3.12-slim\nENV PYTHONUNBUFFERED=1\nWORKDIR /app\n"
                "COPY requirements.txt ./\nRUN pip install --no-cache-dir -r requirements.txt\n"
                "COPY . .\nRUN useradd -m app && mkdir -p /data && chown -R app:app /data /app\nUSER app\n")
    else:
        raise DeployError("Projet non reconnu : il faut un package.json (Node.js) ou un requirements.txt (Python).")
    put(f"{d}/Dockerfile.sgci", text + "CMD " + json.dumps(cmd) + "\n")
    return kind, f"{d}/Dockerfile.sgci"


def build(u, n, dockerfile):
    _, src = paths(u, n)
    i = img(u, n)
    run_remote(f"docker tag {i}:latest {i}:prev 2>/dev/null; true")   # garde l'ancienne version
    try:
        run_remote(f"timeout 900 docker build -f {dockerfile} -t {i}:latest {src}")
    except Exception as e:
        tail = (getattr(getattr(e, "result", None), "stderr", "") or "")[-400:]
        logging.getLogger("uvicorn.error").exception("docker build")
        raise DeployError("La construction a échoué.\n" + tail)


def launch(user, m):
    """(Re)crée le conteneur à partir de l'image actuelle et de la configuration."""
    from .main import ensure_network     # import tardif : évite une boucle d'imports
    u, n = user["name"], m["name"]
    d, _ = paths(u, n)
    net = ensure_network(user)
    run_remote(
        f"docker rm -f {ctr(u, n)} >/dev/null 2>&1; "
        f"docker run -d --name {ctr(u, n)} --restart unless-stopped --network {net} "
        f"--memory 256m --cpus 0.5 --pids-limit 200 --cap-drop ALL --security-opt no-new-privileges "
        f"--label app-owner={u} --label app-name={n} "
        f"-v {ctr(u, n)}_data:/data -e PORT={int(m['cport'])} --env-file {d}/env "
        f"-p {int(m['port'])}:{int(m['cport'])} {img(u, n)}:latest"
    )


def cleanup(u, n):
    d, _ = paths(u, n)
    i, c = img(u, n), ctr(u, n)
    run_remote(f"docker rm -f {c} >/dev/null 2>&1; docker rmi {i}:latest {i}:prev >/dev/null 2>&1; "
               f"docker volume rm {c}_data >/dev/null 2>&1; rm -rf {d}; true")


def build_router(current_user, client_ip):
    router = APIRouter()
    log = logging.getLogger("uvicorn.error")

    def owned(u, n):
        if not re.fullmatch(NAME, n):
            raise HTTPException(400, "Nom invalide")
        found = [m for m in read_all_meta(u) if m["name"] == n]
        if not found:
            raise HTTPException(404, "Application introuvable.")
        return found[0]

    def git_update(u, n):
        _, src = paths(u, n)
        run_remote(f"cd {src} && GIT_TERMINAL_PROMPT=0 timeout 120 git fetch --depth 1 origin HEAD "
                   f"&& git reset --hard FETCH_HEAD && git clean -fdq")

    def commit_of(u, n):
        _, src = paths(u, n)
        return run_remote(f"git -C {src} rev-parse --short HEAD").strip()

    @router.get("/api/app")
    def list_apps(user: dict = Depends(current_user)):
        u = user["name"]
        metas = read_all_meta(u)
        out = run_remote(f"docker ps -a --filter label=app-owner={u} --format {shlex.quote(STATE_FMT)}")
        states = dict(l.split("|", 1) for l in out.splitlines() if "|" in l)
        for m in metas:
            m["state"] = states.get(m["name"], "absent")
        return {"apps": metas, "host": server_host()}

    @router.post("/api/app")
    def deploy(req: AppRequest, request: Request, user: dict = Depends(current_user)):
        ip, u, n = client_ip(request), user["name"], req.name
        d, src = paths(u, n)
        with lock:
            try:
                mine, used = read_all_meta(u), {m["port"] for m in read_all_meta()}
            except Exception:
                log.exception("app list")
                raise HTTPException(500, "Serveur injoignable.")
            if len(mine) >= MAX_APPS:
                raise HTTPException(400, f"Limite atteinte : {MAX_APPS} applications maximum.")
            if any(m["name"] == n for m in mine):
                raise HTTPException(409, "Ce nom existe déjà.")
            port = next((p for p in PORTS if p not in used), None)
            if port is None:
                raise HTTPException(400, "Plus de port libre.")
            try:
                run_remote(f"mkdir -p {d}")
                try:
                    run_remote(f"GIT_TERMINAL_PROMPT=0 timeout 120 git clone --depth 1 -- "
                               f"{shlex.quote(req.repo)} {src}")
                except Exception:
                    raise DeployError("Impossible de cloner le dépôt (il doit être public et exister).")
                kind, dockerfile = prepare(u, n, req.start, user["role"])
                put(f"{d}/env", "", private=True)
                build(u, n, dockerfile)
                m = {"name": n, "repo": req.repo, "port": port, "cport": req.port,
                     "start": req.start, "kind": kind, "commit": commit_of(u, n)}
                put(f"{d}/meta.json", json.dumps(m) + "\n")
                launch(user, m)
            except DeployError as e:
                try: cleanup(u, n)
                except Exception: pass
                audit.log(u, "app_deploy", f"{n} ({req.repo})", "error", ip)
                raise HTTPException(400, str(e))
            except Exception:
                log.exception("Échec app_deploy")
                try: cleanup(u, n)
                except Exception: pass
                audit.log(u, "app_deploy", n, "error", ip)
                raise HTTPException(500, "Échec du déploiement.")
        audit.log(u, "app_deploy", f"{n} ({kind}, port {port})", "ok", ip)
        return {"message": f"Application '{n}' déployée ({kind}).\n"
                           f"Adresse : http://{server_host()}:{port}"}

    @router.post("/api/app/{name}/redeploy")
    def redeploy(name: str, request: Request, user: dict = Depends(current_user)):
        ip, u = client_ip(request), user["name"]
        m = owned(u, name)
        d, _ = paths(u, name)
        try:
            git_update(u, name)
            kind, dockerfile = prepare(u, name, m.get("start", ""), user["role"])
            build(u, name, dockerfile)          # si ça échoue, l'ancienne version tourne toujours
            m.update(kind=kind, commit=commit_of(u, name))
            put(f"{d}/meta.json", json.dumps(m) + "\n")
            launch(user, m)
        except DeployError as e:
            audit.log(u, "app_redeploy", name, "error", ip)
            raise HTTPException(400, str(e))
        except Exception:
            log.exception("Échec app_redeploy")
            audit.log(u, "app_redeploy", name, "error", ip)
            raise HTTPException(500, "Mise à jour impossible (l'ancienne version reste en place).")
        audit.log(u, "app_redeploy", f"{name} ({m['commit']})", "ok", ip)
        return {"message": f"Application '{name}' mise à jour (version {m['commit']})."}

    @router.post("/api/app/{name}/rollback")
    def rollback(name: str, request: Request, user: dict = Depends(current_user)):
        ip, u = client_ip(request), user["name"]
        m = owned(u, name)
        i, d = img(u, name), paths(u, name)[0]
        try:
            run_remote(f"docker image inspect {i}:prev >/dev/null")
        except Exception:
            raise HTTPException(400, "Aucune version précédente disponible.")
        try:
            run_remote(f"docker tag {i}:latest {i}:swap && docker tag {i}:prev {i}:latest "
                       f"&& docker tag {i}:swap {i}:prev && docker rmi {i}:swap")
            m["commit"] = "version précédente"
            put(f"{d}/meta.json", json.dumps(m) + "\n")
            launch(user, m)
        except Exception:
            log.exception("Échec app_rollback")
            audit.log(u, "app_rollback", name, "error", ip)
            raise HTTPException(500, "Retour arrière impossible.")
        audit.log(u, "app_rollback", name, "ok", ip)
        return {"message": f"Application '{name}' revenue à la version précédente."}

    @router.post("/api/app/{name}/power/{action}")
    def power(name: str, action: str, request: Request, user: dict = Depends(current_user)):
        ip, u = client_ip(request), user["name"]
        if action not in ("start", "stop", "restart"):
            raise HTTPException(400, "Action inconnue")
        owned(u, name)
        try:
            run_remote(f"docker {action} {ctr(u, name)}")
        except Exception:
            audit.log(u, f"app_{action}", name, "error", ip)
            raise HTTPException(500, "Action impossible.")
        audit.log(u, f"app_{action}", name, "ok", ip)
        return {"message": "Fait."}

    @router.get("/api/app/{name}/logs")
    def logs(name: str, user: dict = Depends(current_user)):
        owned(user["name"], name)
        out = run_remote(f"docker logs --tail 150 {ctr(user['name'], name)} 2>&1 || true")
        return {"logs": out or "(aucun message)"}

    @router.get("/api/app/{name}/env")
    def env_keys(name: str, user: dict = Depends(current_user)):
        owned(user["name"], name)
        return {"keys": sorted(read_env(user["name"], name))}     # jamais les valeurs

    @router.post("/api/app/{name}/env")
    def env_set(name: str, req: EnvRequest, request: Request, user: dict = Depends(current_user)):
        ip, u = client_ip(request), user["name"]
        m = owned(u, name)
        d, _ = paths(u, name)
        try:
            env = read_env(u, name)
            if req.value:
                env[req.key] = req.value
            else:
                env.pop(req.key, None)
            text = "".join(f"{k}={v}\n" for k, v in sorted(env.items()))
            put(f"{d}/env", text, private=True)
            launch(user, m)                  # le conteneur est recréé pour lire la nouvelle valeur
        except Exception:
            log.exception("Échec app_env")
            audit.log(u, "app_env", req.key, "error", ip)
            raise HTTPException(500, "Impossible de modifier la variable.")
        audit.log(u, "app_env", req.key + (" (définie)" if req.value else " (supprimée)"), "ok", ip)
        return {"message": f"Variable {req.key} " + ("enregistrée" if req.value else "supprimée")
                           + ". Application relancée."}

    @router.delete("/api/app/{name}")
    def delete_app(name: str, request: Request, user: dict = Depends(current_user)):
        ip, u = client_ip(request), user["name"]
        owned(u, name)
        try:
            cleanup(u, name)
        except Exception:
            audit.log(u, "app_delete", name, "error", ip)
            raise HTTPException(500, "Suppression impossible.")
        audit.log(u, "app_delete", name, "ok", ip)
        return {"message": f"Application '{name}' supprimée avec ses données."}

    return router
