import subprocess


def hash_pw(pw: str) -> str:
    """Hash SHA-512 (format $6$...) lu par Linux dans /etc/shadow.
    Le mot de passe passe par l'entrée standard, jamais dans les arguments."""
    r = subprocess.run(
        ["openssl", "passwd", "-6", "-stdin"],
        input=pw, capture_output=True, text=True, check=True,
    )
    return r.stdout.strip()
