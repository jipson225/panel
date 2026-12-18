import json
import threading
from datetime import datetime, timezone

FILE = "audit.log"
_lock = threading.Lock()   # évite que deux requêtes écrivent en même temps


def log(user, action, target="", result="ok", ip=""):
    """Ajoute une ligne au journal : qui, quoi, sur quoi, résultat, depuis où."""
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "user": user,
        "action": action,
        "target": target,
        "result": result,
        "ip": ip,
    }
    with _lock, open(FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read(user=None, limit=100):
    """Lit les dernières entrées (les plus récentes d'abord). user=None : tout."""
    try:
        with open(FILE, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        return []
    entries = []
    for line in lines:
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if user is None or e["user"] == user:
            entries.append(e)
    return entries[-limit:][::-1]
