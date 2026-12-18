import os
import yaml
from fabric import Connection


def run_remote(command: str) -> str:
    """Exécute une commande sur le serveur cible via SSH et renvoie le texte résultant."""
    with open("config.yaml") as f:
        cfg = yaml.safe_load(f)["server"]
    with Connection(
        host=cfg["host"],
        user=cfg["user"],
        connect_kwargs={"key_filename": os.path.expanduser(cfg["key"])},
    ) as conn:
        result = conn.run(command, hide=True)
        return result.stdout
