from app.ssh import run_remote

print(run_remote("hostname"))
print(run_remote("docker ps"))
