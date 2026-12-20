import json
import logging
import re
import secrets
import shlex

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, field_validator

from . import audit
from .ssh import run_remote
from .pwutil import hash_pw

ROOT = "/var/lib/libvirt/images/panel"
BASE_IMG = f"{ROOT}/base-noble.img"
V = "virsh -c qemu:///system"
NAME = r"[a-z0-9][a-z0-9-]{0,19}"
SIZES = {"small": (1, 1024, 10), "medium": (2, 2048, 20)}   # CPU, Mo de RAM, Go de disque
MAX_VMS = 5


class VmRequest(BaseModel):
    name: str
    size: str = "small"

    @field_validator("name")
    @classmethod
    def valid_name(cls, v):
        if not re.fullmatch(NAME, v):
            raise ValueError("Nom invalide (a-z, 0-9 et - ; 20 caractères max)")
        return v


def put(path: str, content: str):
    """Écrit un fichier texte sur le serveur."""
    run_remote(f"printf %s {shlex.quote(content)} > {shlex.quote(path)}")


def list_meta(u: str) -> list:
    """Lit les fiches (meta.json) des VM de l'utilisateur."""
    out = run_remote(f"cat {ROOT}/{u}/*/meta.json 2>/dev/null || true")
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def ensure_network(u: str, subnet: int):
    """Crée le réseau privé libvirt de l'utilisateur s'il n'existe pas."""
    net = f"vmnet-{u}"
    xml = (
        f"<network><name>{net}</name><forward mode='nat'/>"
        f"<bridge name='vbr{subnet}' stp='on' delay='0'/>"
        f"<ip address='10.20.{subnet}.1' netmask='255.255.255.0'/></network>"
    )
    put(f"/tmp/{net}.xml", xml)
    run_remote(
        f"{V} net-info {net} >/dev/null 2>&1 || "
        f"({V} net-define /tmp/{net}.xml && {V} net-start {net} && {V} net-autostart {net})"
    )
    return net


def build_router(current_user, client_ip):
    router = APIRouter()
    log = logging.getLogger("uvicorn.error")

    @router.post("/api/vm")
    def create_vm(req: VmRequest, request: Request, user: dict = Depends(current_user)):
        src = client_ip(request)
        u, sub, name = user["name"], user["subnet"], req.name
        dom = f"{u}-{name}"
        if req.size not in SIZES:
            raise HTTPException(400, "Taille inconnue")
        cpus, ram, disk = SIZES[req.size]
        try:
            metas = list_meta(u)
        except Exception:
            log.exception("vm list_meta")
            raise HTTPException(500, "Serveur injoignable.")
        if len(metas) >= MAX_VMS:
            raise HTTPException(400, f"Limite atteinte : {MAX_VMS} machines maximum.")
        if any(m["name"] == name for m in metas):
            raise HTTPException(409, "Ce nom existe déjà.")
        used = {m["ip"] for m in metas}
        host = next((n for n in range(10, 100) if f"10.20.{sub}.{n}" not in used), None)
        if host is None:
            raise HTTPException(400, "Plus d'adresse IP libre.")
        ip = f"10.20.{sub}.{host}"
        mac = "52:54:00:" + ":".join(f"{b:02x}" for b in secrets.token_bytes(3))
        pw = secrets.token_hex(8)
        d = f"{ROOT}/{u}/{name}"

        user_data = (
            "#cloud-config\n"
            f"hostname: {name}\n"
            "ssh_pwauth: true\n"
            "chpasswd:\n  expire: false\n  users:\n"
            f"    - {{name: ubuntu, password: '{hash_pw(pw)}', type: hash}}\n"
            "package_update: true\n"
            "packages:\n  - qemu-guest-agent\n"
            "runcmd:\n  - [systemctl, enable, --now, qemu-guest-agent]\n"
        )
        net_cfg = (
            "version: 2\nethernets:\n  nic0:\n"
            f"    match: {{macaddress: \"{mac}\"}}\n"
            "    set-name: eth0\n"
            f"    addresses: [\"{ip}/24\"]\n"
            f"    routes:\n      - to: default\n        via: 10.20.{sub}.1\n"
            f"    nameservers:\n      addresses: [10.20.{sub}.1]\n"
        )
        try:
            ensure_network(u, sub)
            run_remote(f"mkdir -p {d}")
            put(f"{d}/user-data", user_data)
            put(f"{d}/network-config", net_cfg)
            put(f"{d}/meta-data", f"instance-id: {dom}\nlocal-hostname: {name}\n")
            put(f"{d}/meta.json", json.dumps({"name": name, "ip": ip, "mac": mac, "size": req.size}) + "\n")
            run_remote(
                f"cd {d} && cloud-localds --network-config=network-config seed.iso user-data meta-data && "
                f"qemu-img create -f qcow2 -F qcow2 -b {BASE_IMG} disk.qcow2 {disk}G && "
                f"virt-install --connect qemu:///system --name {dom} --memory {ram} --vcpus {cpus} "
                f"--disk path={d}/disk.qcow2,format=qcow2 --disk path={d}/seed.iso,device=cdrom "
                f"--network network=vmnet-{u},mac={mac} --os-variant ubuntu24.04 "
                f"--import --graphics none --noautoconsole"
            )
        except Exception:
            log.exception("Échec vm_create")
            try:   # nettoyage : on ne laisse pas de VM à moitié créée
                run_remote(f"{V} destroy {dom} 2>/dev/null; {V} undefine {dom} 2>/dev/null; rm -rf {d}")
            except Exception:
                pass
            audit.log(u, "vm_create", name, "error", src)
            raise HTTPException(500, "Échec de la création de la machine.")
        audit.log(u, "vm_create", f"{name} ({req.size}, {ip})", "ok", src)
        return {"message": (f"Machine '{name}' créée.\nIP : {ip}\nUtilisateur : ubuntu\n"
                            "Attends environ 1 minute qu'elle démarre."),
                "password": pw}

    @router.get("/api/vm")
    def list_vms(user: dict = Depends(current_user)):
        u = user["name"]
        items = []
        for m in list_meta(u):
            state = run_remote(f"{V} domstate {u}-{m['name']} 2>/dev/null || echo inconnu").strip()
            items.append({**m, "state": state})
        return {"vms": items}

    def owned(u: str, name: str):
        if not re.fullmatch(NAME, name):
            raise HTTPException(400, "Nom invalide")
        if not any(m["name"] == name for m in list_meta(u)):
            raise HTTPException(404, "Machine introuvable.")

    @router.post("/api/vm/{name}/{action}")
    def power(name: str, action: str, request: Request, user: dict = Depends(current_user)):
        u = user["name"]
        if action not in ("start", "stop"):
            raise HTTPException(400, "Action inconnue")
        owned(u, name)
        cmd = "start" if action == "start" else "shutdown"
        try:
            run_remote(f"{V} {cmd} {u}-{name}")
        except Exception:
            audit.log(u, f"vm_{action}", name, "error", client_ip(request))
            raise HTTPException(500, "Action impossible (déjà dans cet état ?).")
        audit.log(u, f"vm_{action}", name, "ok", client_ip(request))
        return {"message": "Démarrage demandé." if action == "start" else "Arrêt demandé."}

    @router.delete("/api/vm/{name}")
    def delete_vm(name: str, request: Request, user: dict = Depends(current_user)):
        u = user["name"]
        if any(m["name"] == name and m.get("group") for m in list_meta(u)):
            raise HTTPException(400, "Cette machine fait partie d'un réseau HA : supprime-la depuis l'onglet Réseau HA.")
        owned(u, name)
        dom, d = f"{u}-{name}", f"{ROOT}/{u}/{name}"
        try:
            run_remote(
                f"{V} destroy {dom} 2>/dev/null; "
                f"{V} undefine {dom} --nvram 2>/dev/null || {V} undefine {dom} 2>/dev/null; "
                f"rm -rf {d}"
            )
        except Exception:
            audit.log(u, "vm_delete", name, "error", client_ip(request))
            raise HTTPException(500, "Suppression impossible.")
        audit.log(u, "vm_delete", name, "ok", client_ip(request))
        return {"message": f"Machine '{name}' supprimée."}

    return router
