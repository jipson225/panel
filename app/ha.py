import base64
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
from .vms import BASE_IMG, MAX_VMS, ROOT, SIZES, V, ensure_network, list_meta, put

GROUP = r"[a-z0-9][a-z0-9-]{0,15}"
VIP_HOST = 100   # l'IP virtuelle sera 10.20.N.100


class HaRequest(BaseModel):
    name: str
    size: str = "small"

    @field_validator("name")
    @classmethod
    def valid_name(cls, v):
        if not re.fullmatch(GROUP, v):
            raise ValueError("Nom invalide (a-z, 0-9 et - ; 16 caractères max)")
        return v


def list_groups(u: str) -> list:
    out = run_remote(f"cat {ROOT}/{u}/_ha/*.json 2>/dev/null || true")
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def node_script(name, ip, peer, vip, vrid, prio, backends) -> str:
    """Script exécuté UNE fois par la VM au premier démarrage : nginx, haproxy, keepalived."""
    servers = "\n".join(f"    server n{i + 1} {b}:8080 check" for i, b in enumerate(backends))
    return f"""#!/bin/bash
set -e
rm -f /etc/nginx/sites-enabled/default
mkdir -p /var/www/ha
echo "Reponse de {name} ({ip})" > /var/www/ha/index.html
cat > /etc/nginx/conf.d/ha.conf <<'EOT'
server {{
    listen 8080 default_server;
    root /var/www/ha;
    default_type text/plain;
    charset utf-8;
}}
EOT
cat > /etc/haproxy/haproxy.cfg <<'EOT'
global
    maxconn 2000
defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s
frontend web
    bind *:80
    default_backend nodes
backend nodes
    balance roundrobin
    option httpchk GET /
{servers}
EOT
cat > /usr/local/bin/chk_haproxy.sh <<'EOT'
#!/bin/sh
systemctl is-active --quiet haproxy
EOT
chown root:root /usr/local/bin/chk_haproxy.sh
chmod 755 /usr/local/bin/chk_haproxy.sh
id keepalived_script >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin keepalived_script
cat > /etc/keepalived/keepalived.conf <<'EOT'
global_defs {{
    enable_script_security
    script_user keepalived_script
}}
vrrp_script chk_haproxy {{
    script "/usr/local/bin/chk_haproxy.sh"
    interval 2
    fall 2
    rise 2
}}
vrrp_instance VI_1 {{
    state BACKUP
    interface eth0
    virtual_router_id {vrid}
    priority {prio}
    advert_int 1
    unicast_src_ip {ip}
    unicast_peer {{
        {peer}
    }}
    virtual_ipaddress {{
        {vip}/24 dev eth0
    }}
    track_script {{
        chk_haproxy
    }}
}}
EOT
haproxy -c -f /etc/haproxy/haproxy.cfg
keepalived -t
systemctl enable nginx haproxy keepalived
systemctl restart nginx
systemctl restart haproxy
systemctl restart keepalived
"""


def user_data(name: str, pw: str, script: str) -> str:
    b64 = base64.b64encode(script.encode()).decode()
    return (
        "#cloud-config\n"
        f"hostname: {name}\n"
        "ssh_pwauth: true\n"
        "chpasswd:\n  expire: false\n  users:\n"
        f"    - {{name: ubuntu, password: '{hash_pw(pw)}', type: hash}}\n"
        "package_update: true\n"
        "packages:\n  - nginx\n  - haproxy\n  - keepalived\n  - qemu-guest-agent\n"
        "write_files:\n"
        "  - path: /usr/local/bin/ha-setup.sh\n"
        "    permissions: '0755'\n"
        "    encoding: b64\n"
        f"    content: {b64}\n"
        "runcmd:\n  - [systemctl, enable, --now, qemu-guest-agent]\n  - [bash, /usr/local/bin/ha-setup.sh]\n"
    )


def net_config(ip: str, mac: str, sub: int) -> str:
    return (
        "version: 2\nethernets:\n  nic0:\n"
        f"    match: {{macaddress: \"{mac}\"}}\n"
        "    set-name: eth0\n"
        f"    addresses: [\"{ip}/24\"]\n"
        f"    routes:\n      - to: default\n        via: 10.20.{sub}.1\n"
        f"    nameservers:\n      addresses: [10.20.{sub}.1]\n"
    )


def make_vm(u, sub, name, size, ip, mac, pw, group, script):
    dom, d = f"{u}-{name}", f"{ROOT}/{u}/{name}"
    cpus, ram, disk = SIZES[size]
    run_remote(f"mkdir -p {d}")
    put(f"{d}/user-data", user_data(name, pw, script))
    put(f"{d}/network-config", net_config(ip, mac, sub))
    put(f"{d}/meta-data", f"instance-id: {dom}\nlocal-hostname: {name}\n")
    put(f"{d}/meta.json", json.dumps(
        {"name": name, "ip": ip, "mac": mac, "size": size, "group": group}) + "\n")
    run_remote(
        f"cd {d} && cloud-localds --network-config=network-config seed.iso user-data meta-data && "
        f"qemu-img create -f qcow2 -F qcow2 -b {BASE_IMG} disk.qcow2 {disk}G && "
        f"virt-install --connect qemu:///system --name {dom} --memory {ram} --vcpus {cpus} "
        f"--disk path={d}/disk.qcow2,format=qcow2 --disk path={d}/seed.iso,device=cdrom "
        f"--network network=vmnet-{u},mac={mac} --os-variant ubuntu24.04 "
        f"--import --graphics none --noautoconsole"
    )


def cleanup(u, group, names):
    parts = []
    for n in names:
        dom, d = f"{u}-{n}", f"{ROOT}/{u}/{n}"
        parts.append(
            f"{V} destroy {dom} 2>/dev/null; "
            f"{V} undefine {dom} --nvram 2>/dev/null || {V} undefine {dom} 2>/dev/null; rm -rf {d}"
        )
    parts.append(f"rm -f {ROOT}/{u}/_ha/{group}.json")
    run_remote("; ".join(parts))


def build_router(current_user, client_ip):
    router = APIRouter()
    log = logging.getLogger("uvicorn.error")

    def get_group(u, group):
        if not re.fullmatch(GROUP, group):
            raise HTTPException(400, "Nom invalide")
        try:
            return json.loads(run_remote(f"cat {ROOT}/{u}/_ha/{group}.json"))
        except Exception:
            raise HTTPException(404, "Réseau HA introuvable.")

    @router.post("/api/ha")
    def create_ha(req: HaRequest, request: Request, user: dict = Depends(current_user)):
        src = client_ip(request)
        u, sub, group = user["name"], user["subnet"], req.name
        if req.size not in SIZES:
            raise HTTPException(400, "Taille inconnue")
        try:
            metas, groups = list_meta(u), list_groups(u)
        except Exception:
            log.exception("ha list")
            raise HTTPException(500, "Serveur injoignable.")
        if groups:
            raise HTTPException(400, "Tu as déjà un réseau HA (un seul par utilisateur).")
        if len(metas) + 2 > MAX_VMS:
            raise HTTPException(400, f"Pas assez de place : {MAX_VMS} machines maximum.")
        n1, n2 = f"{group}-1", f"{group}-2"
        if {n1, n2} & {m["name"] for m in metas}:
            raise HTTPException(409, "Un nom de machine existe déjà.")
        used = {m["ip"] for m in metas}
        free = [f"10.20.{sub}.{n}" for n in range(10, 100) if f"10.20.{sub}.{n}" not in used]
        if len(free) < 2:
            raise HTTPException(400, "Plus d'adresse IP libre.")
        ip1, ip2 = free[:2]
        vip = f"10.20.{sub}.{VIP_HOST}"
        macs = ["52:54:00:" + ":".join(f"{b:02x}" for b in secrets.token_bytes(3)) for _ in range(2)]
        pw = secrets.token_hex(8)
        backends = [ip1, ip2]
        try:
            ensure_network(u, sub)
            run_remote(f"mkdir -p {ROOT}/{u}/_ha")
            make_vm(u, sub, n1, req.size, ip1, macs[0], pw, group,
                    node_script(n1, ip1, ip2, vip, sub, 150, backends))
            make_vm(u, sub, n2, req.size, ip2, macs[1], pw, group,
                    node_script(n2, ip2, ip1, vip, sub, 100, backends))
            put(f"{ROOT}/{u}/_ha/{group}.json", json.dumps({
                "name": group, "vip": vip, "size": req.size,
                "nodes": [{"name": n1, "ip": ip1, "mac": macs[0]},
                          {"name": n2, "ip": ip2, "mac": macs[1]}],
            }) + "\n")
        except Exception:
            log.exception("Échec ha_create")
            try:
                cleanup(u, group, [n1, n2])
            except Exception:
                pass
            audit.log(u, "ha_create", group, "error", src)
            raise HTTPException(500, "Échec de la création du réseau HA.")
        audit.log(u, "ha_create", f"{group} (VIP {vip})", "ok", src)
        return {"message": (f"Réseau HA '{group}' créé.\nIP virtuelle : {vip}\n"
                            f"Machines : {ip1} et {ip2}\nUtilisateur : ubuntu\n"
                            "Attends 3 à 5 minutes : les machines installent leurs logiciels."),
                "password": pw}

    @router.get("/api/ha")
    def list_ha(user: dict = Depends(current_user)):
        u = user["name"]
        groups = []
        for g in list_groups(u):
            nodes = []
            for n in g["nodes"]:
                st = run_remote(f"{V} domstate {u}-{n['name']} 2>/dev/null || echo inconnu").strip()
                nodes.append({"name": n["name"], "ip": n["ip"], "mac": n["mac"], "state": st})
            out = run_remote(
                f"ping -c1 -W1 {g['vip']} >/dev/null 2>&1 && echo up || echo down; "
                f"ip neigh show {g['vip']} | awk '{{print $5}}'"
            ).split()
            vip_up = bool(out) and out[0] == "up"
            holder = out[1].lower() if len(out) > 1 else ""
            for n in nodes:
                n["master"] = vip_up and n["mac"].lower() == holder
            groups.append({"name": g["name"], "vip": g["vip"], "vip_up": vip_up, "nodes": nodes})
        return {"groups": groups}

    @router.post("/api/ha/{group}/test")
    def test_ha(group: str, request: Request, user: dict = Depends(current_user)):
        g = get_group(user["name"], group)
        out = run_remote(
            f"for i in 1 2 3 4 5 6; do curl -s -m 3 http://{g['vip']}/ || echo 'pas de reponse'; done"
        )
        audit.log(user["name"], "ha_test", group, "ok", client_ip(request))
        return {"message": f"Réponses de {g['vip']} :\n" + out.strip()}

    @router.post("/api/ha/{group}/{node}/{action}")
    def node_action(group: str, node: str, action: str, request: Request,
                    user: dict = Depends(current_user)):
        u = user["name"]
        if node not in ("1", "2") or action not in ("fail", "start"):
            raise HTTPException(400, "Action inconnue")
        get_group(u, group)
        dom = f"{u}-{group}-{node}"
        cmd = "destroy" if action == "fail" else "start"
        try:
            run_remote(f"{V} {cmd} {dom}")
        except Exception:
            audit.log(u, f"ha_{action}", f"{group}-{node}", "error", client_ip(request))
            raise HTTPException(500, "Action impossible (déjà dans cet état ?).")
        audit.log(u, f"ha_{action}", f"{group}-{node}", "ok", client_ip(request))
        return {"message": "Panne simulée : la machine est coupée net." if action == "fail"
                else "Machine rallumée."}

    @router.delete("/api/ha/{group}")
    def delete_ha(group: str, request: Request, user: dict = Depends(current_user)):
        u = user["name"]
        g = get_group(u, group)
        try:
            cleanup(u, group, [n["name"] for n in g["nodes"]])
        except Exception:
            audit.log(u, "ha_delete", group, "error", client_ip(request))
            raise HTTPException(500, "Suppression impossible.")
        audit.log(u, "ha_delete", group, "ok", client_ip(request))
        return {"message": f"Réseau HA '{group}' supprimé."}

    return router
