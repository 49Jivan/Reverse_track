import psutil
import time
import os
import signal
import sys
from datetime import datetime

# Processus suspects pouvant être utilisés pour un reverse shell
SUSPICIOUS_BINS = [
    'nc', 'ncat', 'netcat', 'socat',
    'bash', 'sh', 'dash', 'zsh',
    'powershell.exe', 'cmd.exe',
    'python', 'python3', 'perl', 'ruby', 'php'
]

# IPs locales/privées à ignorer (connexions internes légitimes)
WHITELISTED_PREFIXES = ('127.', '10.', '192.168.', '::1')

# Intervalle de surveillance en mode daemon (secondes)
WATCH_INTERVAL = 5

# Historique des PIDs déjà tués pour détecter les relances
killed_pids = set()
killed_ips = {}  # ip -> nombre de fois détectée


def is_local(ip: str) -> bool:
    return ip.startswith(WHITELISTED_PREFIXES)


def get_parent_chain(proc) -> list:
    """Remonte la chaîne de parents pour trouver un éventuel daemon lanceur."""
    chain = []
    try:
        p = proc
        while p is not None:
            info = p.as_dict(attrs=['pid', 'name', 'cmdline'])
            chain.append(info)
            parent = p.parent()
            if parent is None or parent.pid == p.pid:
                break
            p = parent
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        pass
    return chain


def kill_process_tree(proc):
    """Tue le processus ET tous ses enfants pour éviter les zombies relanceurs."""
    try:
        children = proc.children(recursive=True)
        for child in children:
            try:
                child.kill()
                print(f"  ↳ Enfant tué : PID {child.pid} ({child.name()})")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        proc.kill()  # kill() = SIGKILL, plus fort que terminate() (SIGTERM)
        print(f"✅ Processus {proc.pid} tué (SIGKILL).")
        killed_pids.add(proc.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        print(f"⚠️  Impossible de tuer le PID {proc.pid} : {e}")


def check_reverse_shells(auto_kill=False):
    found = False

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if proc.info['name'].lower() not in SUSPICIOUS_BINS:
                continue

            connections = proc.connections(kind='inet')
            for conn in connections:
                if conn.status != 'ESTABLISHED' or not conn.raddr:
                    continue

                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port

                if is_local(remote_ip):
                    continue

                found = True
                ts = datetime.now().strftime('%H:%M:%S')

                # Comptabiliser les reconnexions par IP
                killed_ips[remote_ip] = killed_ips.get(remote_ip, 0) + 1
                reconnect_warn = ""
                if killed_ips[remote_ip] > 1:
                    reconnect_warn = f" ⚠️  RECONNEXION #{killed_ips[remote_ip]} — daemon probable !"

                print(f"\n[{ts}] 🚨 ALERTE REVERSE SHELL{reconnect_warn}")
                print(f"  PID      : {proc.info['pid']}")
                print(f"  Process  : {proc.info['name']}")
                print(f"  IP dist. : {remote_ip}:{remote_port}")

                # Afficher la chaîne de parents
                chain = get_parent_chain(proc)
                if len(chain) > 1:
                    print(f"  Parents  : ", end="")
                    print(" → ".join(
                        f"{p['name']}({p['pid']})" for p in chain
                    ))

                if auto_kill:
                    print("  → Suppression automatique activée.")
                    kill_process_tree(proc)
                else:
                    confirm = input("  Voulez-vous tuer ce processus et ses enfants ? (y/n) : ")
                    if confirm.strip().lower() == 'y':
                        kill_process_tree(proc)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return found


def watch_mode(auto_kill=False):
    """Mode surveillance continue : relance la détection en boucle."""
    print(f"👁️  Mode surveillance actif (intervalle : {WATCH_INTERVAL}s). Ctrl+C pour stopper.\n")
    try:
        while True:
            found = check_reverse_shells(auto_kill=auto_kill)
            if not found:
                print(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ Aucun reverse shell détecté.", end='\r')
            time.sleep(WATCH_INTERVAL)
    except KeyboardInterrupt:
        print("\n\n🛑 Surveillance arrêtée.")


def main():
    print("=" * 60)
    print("  _____  ________      ________ _____   _____ ______              _______ _____            _____ _  __")
    print("|  __ \|  ____\ \    / /  ____|  __ \ / ____|  ____|            |__   __|  __ \     /\   / ____| |/ /")
    print("| |__) | |__   \ \  / /| |__  | |__) | (___ | |__                  | |  | |__) |   /  \ | |    | ' / ")
    print("|  _  /|  __|   \ \/ / |  __| |  _  / \___ \|  __|                 | |  |  _  /   / /\ \| |    |  <  ")
    print("| | \ \| |____   \  /  | |____| | \ \ ____) | |____                | |  | | \ \  / ____ \ |____| . \ ")
    print("|_|  \_\______|   \/   |______|_|  \_\_____/|______|               |_|  |_|  \_\/_/    \_\_____|_|\_\)")
    print("=" * 60)

    if os.geteuid() != 0:
        print("⚠️  Attention : lancez en root pour voir tous les processus.\n")

    print("Choisissez un mode :")
    print("  1) Scan unique (interactif)")
    print("  2) Surveillance continue (interactif)")
    print("  3) Surveillance continue + kill automatique")
    choice = input("\nVotre choix (1/2/3) : ").strip()

    if choice == '1':
        found = check_reverse_shells(auto_kill=False)
        if not found:
            print("✅ Aucun reverse shell détecté.")
    elif choice == '2':
        watch_mode(auto_kill=False)
    elif choice == '3':
        print("⚠️  Mode kill automatique : tout processus suspect sera tué sans confirmation.")
        watch_mode(auto_kill=True)
    else:
        print("Choix invalide.")


if __name__ == "__main__":
    main()
