import psutil
import time
import os
import subprocess
import shutil
import socket
from datetime import datetime

# ─── Couleurs ANSI ────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ─── Config ───────────────────────────────────────────────────────────────────
SUSPICIOUS_BINS = [
    'nc', 'ncat', 'netcat', 'socat',
    'bash', 'sh', 'dash', 'zsh',
    'powershell.exe', 'cmd.exe',
    'python', 'python3', 'perl', 'ruby', 'php'
]
WHITELISTED_PREFIXES = ('127.', '10.', '192.168.', '::1')
WATCH_INTERVAL = 5

# ─── État global ──────────────────────────────────────────────────────────────
killed_pids = set()
killed_ips  = {}   # ip -> nombre de fois détectée


# ─── Utilitaires ──────────────────────────────────────────────────────────────
def is_local(ip: str) -> bool:
    return ip.startswith(WHITELISTED_PREFIXES)


def resolve_hostname(ip: str) -> str:
    """Résolution DNS inverse de l'IP attaquante."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "inconnu"


def run_nmap(ip: str):
    """Scan nmap défensif : ports ouverts, services, OS."""
    if not shutil.which("nmap"):
        print(f"{YELLOW}⚠️  nmap non installé. Installe-le : sudo apt install nmap{RESET}")
        return

    print(f"\n{CYAN}{BOLD}🔍 Scan nmap sur {ip} en cours...{RESET}")
    print(f"{YELLOW}   Ports ouverts / services / OS — patience (~30s){RESET}\n")

    # -sV : version des services
    # -O  : détection OS (root requis)
    # -T4 : timing rapide
    # --open : ports ouverts seulement
    # -Pn : skip ping (hôte peut bloquer ICMP)
    cmd = ["nmap", "-sV", "-O", "-T4", "--open", "-Pn", ip]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        output = result.stdout or result.stderr

        for line in output.splitlines():
            ll = line.lower()
            if "open" in ll:
                print(f"  {GREEN}{line}{RESET}")
            elif "os" in ll or "running" in ll or "cpe" in ll:
                print(f"  {CYAN}{line}{RESET}")
            elif "warning" in ll or "error" in ll:
                print(f"  {YELLOW}{line}{RESET}")
            else:
                print(f"  {line}")

    except subprocess.TimeoutExpired:
        print(f"{YELLOW}⏱️  Scan timeout (>120s), abandonné.{RESET}")
    except Exception as e:
        print(f"{RED}Erreur nmap : {e}{RESET}")


def display_attacker_info(ip: str, port: int):
    """Affiche les infos sur l'IP attaquante et propose un scan nmap."""
    hostname = resolve_hostname(ip)

    print(f"\n{BOLD}{CYAN}{'─' * 55}{RESET}")
    print(f"{BOLD}  🎯 INFORMATIONS ATTAQUANT{RESET}")
    print(f"{CYAN}{'─' * 55}{RESET}")
    print(f"  IP distante  : {RED}{BOLD}{ip}{RESET}")
    print(f"  Port utilisé : {port}")
    print(f"  Hostname DNS : {hostname}")
    print(f"{CYAN}{'─' * 55}{RESET}")

    choice = input(f"\n  Lancer un scan nmap sur {ip} ? (y/n) : ").strip().lower()
    if choice == 'y':
        run_nmap(ip)
    else:
        print(f"  {YELLOW}Scan ignoré.{RESET}")


# ─── Processus ────────────────────────────────────────────────────────────────
def get_parent_chain(proc) -> list:
    """Remonte la chaîne de parents pour identifier un daemon lanceur."""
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
    """Tue le processus ET tous ses enfants (SIGKILL)."""
    try:
        children = proc.children(recursive=True)
        for child in children:
            try:
                child.kill()
                print(f"  {YELLOW}↳ Enfant tué : PID {child.pid} ({child.name()}){RESET}")
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        proc.kill()
        print(f"  {GREEN}✅ Processus {proc.pid} tué (SIGKILL).{RESET}")
        killed_pids.add(proc.pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        print(f"  {RED}⚠️  Impossible de tuer PID {proc.pid} : {e}{RESET}")


# ─── Détection ────────────────────────────────────────────────────────────────
def check_reverse_shells(auto_kill=False):
    found = False

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if proc.info['name'].lower() not in SUSPICIOUS_BINS:
                continue

            connections = [
                c for c in psutil.net_connections(kind='inet')
                if c.pid == proc.info['pid']
            ]

            for conn in connections:
                if conn.status != 'ESTABLISHED' or not conn.raddr:
                    continue

                remote_ip   = conn.raddr.ip
                remote_port = conn.raddr.port

                if is_local(remote_ip):
                    continue

                found = True
                ts = datetime.now().strftime('%H:%M:%S')

                # Comptabiliser les reconnexions
                killed_ips[remote_ip] = killed_ips.get(remote_ip, 0) + 1
                reconnect_warn = ""
                if killed_ips[remote_ip] > 1:
                    reconnect_warn = (
                        f" {YELLOW}⚠️  RECONNEXION #{killed_ips[remote_ip]}"
                        f" — daemon probable !{RESET}"
                    )

                print(f"\n{RED}{BOLD}[{ts}] 🚨 ALERTE REVERSE SHELL{RESET}{reconnect_warn}")
                print(f"  PID      : {proc.info['pid']}")
                print(f"  Process  : {proc.info['name']}")
                print(f"  IP dist. : {RED}{BOLD}{remote_ip}:{remote_port}{RESET}")

                # Chaîne de parents
                chain = get_parent_chain(proc)
                if len(chain) > 1:
                    print("  Parents  : " + " → ".join(
                        f"{p['name']}({p['pid']})" for p in chain
                    ))

                # Infos attaquant + nmap
                display_attacker_info(remote_ip, remote_port)

                # Kill
                if auto_kill:
                    print(f"  {YELLOW}→ Suppression automatique.{RESET}")
                    kill_process_tree(proc)
                else:
                    confirm = input("\n  Tuer ce processus et ses enfants ? (y/n) : ")
                    if confirm.strip().lower() == 'y':
                        kill_process_tree(proc)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return found


# ─── Modes ────────────────────────────────────────────────────────────────────
def watch_mode(auto_kill=False):
    print(f"{CYAN}👁️  Mode surveillance actif (intervalle : {WATCH_INTERVAL}s). Ctrl+C pour stopper.{RESET}\n")
    try:
        while True:
            found = check_reverse_shells(auto_kill=auto_kill)
            if not found:
                print(
                    f"[{datetime.now().strftime('%H:%M:%S')}] "
                    f"{GREEN}✅ Aucun reverse shell détecté.{RESET}",
                    end='\r'
                )
            time.sleep(WATCH_INTERVAL)
    except KeyboardInterrupt:
        print(f"\n\n{RED}🛑 Surveillance arrêtée.{RESET}")


# ─── Main ─────────────────────────────────────────────────────────────────────
def main():
    banner = (
        f"\n{RED}{BOLD}"
        " ██████╗ ███████╗██╗   ██╗███████╗██████╗ ███████╗███████╗    ████████╗██████╗  █████╗  ██████╗██╗  ██╗\n"
        " ██╔══██╗██╔════╝██║   ██║██╔════╝██╔══██╗██╔════╝██╔════╝    ╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██║ ██╔╝\n"
        " ██████╔╝█████╗  ██║   ██║█████╗  ██████╔╝███████╗█████╗         ██║   ██████╔╝███████║██║     █████╔╝ \n"
        " ██╔══██╗██╔══╝  ╚██╗ ██╔╝██╔══╝  ██╔══██╗╚════██║██╔══╝         ██║   ██╔══██╗██╔══██║██║     ██╔═██╗ \n"
        " ██║  ██║███████╗ ╚████╔╝ ███████╗██║  ██║███████║███████╗       ██║   ██║  ██║██║  ██║╚██████╗██║  ██╗\n"
        " ╚═╝  ╚═╝╚══════╝  ╚═══╝  ╚══════╝╚═╝  ╚═╝╚══════╝╚══════╝       ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝\n"
        f"{RESET}{YELLOW}                        Anti-Daemon Edition — v3  |  nmap intégré{RESET}\n"
    )
    print(f"{BOLD}{'=' * 104}{RESET}")
    print(banner)
    print(f"{BOLD}{'=' * 104}{RESET}")

    if os.geteuid() != 0:
        print(f"{YELLOW}⚠️  Lancez en root pour voir tous les processus et activer la détection OS nmap.{RESET}\n")

    print("Choisissez un mode :")
    print(f"  {CYAN}1){RESET} Scan unique (interactif)")
    print(f"  {CYAN}2){RESET} Surveillance continue (interactif)")
    print(f"  {CYAN}3){RESET} Surveillance continue + kill automatique")
    choice = input(f"\n{BOLD}Votre choix (1/2/3) : {RESET}").strip()

    if choice == '1':
        found = check_reverse_shells(auto_kill=False)
        if not found:
            print(f"{GREEN}✅ Aucun reverse shell détecté.{RESET}")
    elif choice == '2':
        watch_mode(auto_kill=False)
    elif choice == '3':
        print(f"{YELLOW}⚠️  Mode kill automatique : tout processus suspect sera tué sans confirmation.{RESET}")
        watch_mode(auto_kill=True)
    else:
        print(f"{RED}Choix invalide.{RESET}")


if __name__ == "__main__":
    main()
