import json
import logging
import re
import secrets
import shlex

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator

from . import audit
from .ha import GROUP
from .pwutil import hash_pw
from .ssh import run_remote
from .vms import NAME, ROOT, V, list_meta

PW_PATTERN = r"[A-Za-z0-9_.@#%+=][A-Za-z0-9_.@#%+=-]{7,63}"


class PwRequest(BaseModel):
    password: str = ""

    @field_validator("password")
    @classmethod
    def valid_pw(cls, v):
        if v and not re.fullmatch(PW_PATTERN, v):
            raise ValueError("8 à 64 caractères : lettres, chiffres et _ . @ # % + = -")
        return v


def apply_pw(u: str, names: list, pw: str):
    """Envoie le HASH aux VM : le texte clair ne quitte jamais le panneau."""
    h = shlex.quote(hash_pw(pw))
    for n in names:
        run_remote(f"{V} set-user-password {u}-{n} ubuntu {h} --encrypted")


def build_router(current_user, client_ip):
    router = APIRouter()
    log = logging.getLogger("uvicorn.error")

    def vm_names(u, name):
        metas = list_meta(u) if re.fullmatch(NAME, name) else []
        found = [m for m in metas if m["name"] == name]
        if not found:
            raise HTTPException(404, "Machine introuvable.")
        if found[0].get("group"):
            raise HTTPException(400, "Machine d'un réseau HA : change le mot de passe depuis l'onglet Réseau HA.")
        return [name]

    def ha_names(u, group):
        if not re.fullmatch(GROUP, group):
            raise HTTPException(400, "Nom invalide")
        try:
            g = json.loads(run_remote(f"cat {ROOT}/{u}/_ha/{group}.json"))
        except Exception:
            raise HTTPException(404, "Réseau HA introuvable.")
        return [n["name"] for n in g["nodes"]]

    def change(u, names, label, req, request):
        pw = req.password or secrets.token_hex(8)
        try:
            apply_pw(u, names, pw)
        except Exception:
            log.exception("Échec pw_change")
            audit.log(u, "pw_change", label, "error", client_ip(request))
            raise HTTPException(500, "Impossible : la machine doit être allumée et avoir fini de démarrer.")
        audit.log(u, "pw_change", label, "ok", client_ip(request))
        return {"message": f"Mot de passe de {label} changé (utilisateur ubuntu).\n"
                           "Il ne sera plus affiché : note-le maintenant.",
                "password": pw}

    @router.post("/api/pw/vm/{name}")
    def change_vm(name: str, req: PwRequest, request: Request, user: dict = Depends(current_user)):
        return change(user["name"], vm_names(user["name"], name), name, req, request)

    @router.post("/api/pw/ha/{group}")
    def change_ha(group: str, req: PwRequest, request: Request, user: dict = Depends(current_user)):
        return change(user["name"], ha_names(user["name"], group), group, req, request)

    return router
