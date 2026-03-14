import psutil
import socket

# Liste des processus souvent utilisés pour les reverse shells
SUSPICIOUS_BINS = ['nc', 'ncat', 'netcat', 'socat', 'bash', 'sh', 'powershell.exe', 'cmd.exe', 'python', 'perl', 'ruby', 'php']

def check_reverse_shells():
    found = False
    print(f"{'PID':<8} {'Nom':<20} {'Distante IP':<20} {'Port':<8} {'Statut'}")
    print("-" * 65)

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            # On vérifie si le nom du processus est dans notre liste suspecte
            if proc.info['name'].lower() in SUSPICIOUS_BINS:
                connections = proc.connections(kind='inet')
                
                for conn in connections:
                    # Un reverse shell est typiquement 'ESTABLISHED' vers l'extérieur
                    if conn.status == 'ESTABLISHED':
                        remote_ip = conn.raddr.ip
                        remote_port = conn.raddr.port
                        
                        print(f"{proc.info['pid']:<8} {proc.info['name']:<20} {remote_ip:<20} {remote_port:<8} {conn.status}")
                        found = True
                        
                        # Option pour tuer le processus
                        confirm = input(f"⚠️ Alerte : Processus suspect détecté (PID {proc.info['pid']}). Voulez-vous le tuer ? (y/n) : ")
                        if confirm.lower() == 'y':
                            proc.terminate()
                            print(f"✅ Processus {proc.info['pid']} arrêté.")
        
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if not found:
        print("✅ Aucun reverse shell évident détecté par ce script.")

if __name__ == "__main__":
    # Note : Nécessite souvent des droits d'administrateur/root pour voir tous les processus
    check_reverse_shells()
