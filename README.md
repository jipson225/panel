# SGCI

Panneau web de provisionnement et de déploiement, utilisable sans taper de commande.

## Fonctions
- Bases PostgreSQL, MySQL et Redis (Docker)
- Machines virtuelles Ubuntu (KVM, libvirt, cloud-init)
- Réseau haute disponibilité (HAProxy, Keepalived)
- Applications Node.js et Python depuis Git : mise à jour, retour arrière, logs
- Un réseau privé par utilisateur et un journal d'activité

## Installation (Ubuntu ou WSL2)
Il faut Python, Docker, KVM/libvirt et un accès SSH par clé au serveur cible.

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    cp config.yaml.example config.yaml    # à adapter
    python add_user.py monadmin admin
    uvicorn app.main:app

Accès à distance : `tailscale serve`. Service : adapter `panel.service`.

## Avertissement
Projet d'apprentissage, sans audit de sécurité. L'outil exécute des commandes
sur un serveur : ne l'expose pas publiquement.
