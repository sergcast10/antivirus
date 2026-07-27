import psutil
import socket

class NetMonitor:
    """
    Monitor de Red (NetStat).
    Extrae información de conexiones activas, procesos origen e IPs destino.
    """
    def __init__(self):
        pass

    def get_active_connections(self):
        """Retorna una lista de diccionarios con la información de red actual."""
        active_conns = []
        try:
            # kind='inet' para filtrar solo IPv4/IPv6
            for conn in psutil.net_connections(kind='inet'):
                # Solo queremos conexiones establecidas para reducir ruido en el monitor
                if conn.status == 'ESTABLISHED':
                    pid = conn.pid
                    try:
                        p = psutil.Process(pid)
                        pname = p.name()
                        pexe = p.exe()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pname = "Acceso Denegado"
                        pexe = ""

                    laddr = f"{conn.laddr.ip}:{conn.laddr.port}"
                    raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "Listen"
                    
                    active_conns.append({
                        "pid": pid,
                        "name": pname,
                        "local": laddr,
                        "remote": raddr,
                        "status": conn.status,
                        "exe": pexe
                    })
        except Exception as e:
            print(f"[NetMonitor Error] {e}")
            
        return active_conns

if __name__ == "__main__":
    nm = NetMonitor()
    for c in nm.get_active_connections()[:10]:
        print(f"[{c['name']}] {c['local']} -> {c['remote']}")
