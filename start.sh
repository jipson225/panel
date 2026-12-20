#!/bin/bash
cd ~/panel
source .venv/bin/activate
sudo service ssh start
sudo service docker start
sudo systemctl start libvirtd
uvicorn app.main:app --reload
