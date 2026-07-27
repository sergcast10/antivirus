import os

class WebShield:
    """
    Escudo de Navegación (Web Shield).
    Implementa protección básica mediante filtrado de hosts y monitorización de red.
    """
    HOSTS_PATH = r"C:\Windows\System32\drivers\etc\hosts"
    
    # Lista de dominios conocidos por malware/phishing (Muestra para el proyecto)
    MALICIOUS_DOMAINS = [
        "virus-download.com",
        "phishing-bank-login.net",
        "malware-installer.ru",
        "get-free-bitcoins.xyz",
        "hack-tool-online.org"
    ]

    def __init__(self, alert_callback):
        self.alert_callback = alert_callback

    def enable_protection(self):
        """Bloquea dominios maliciosos redirigiéndolos a localhost en el archivo HOSTS."""
        try:
            with open(self.HOSTS_PATH, 'r') as f:
                content = f.read()
            
            new_entries = []
            for domain in self.MALICIOUS_DOMAINS:
                entry = f"127.0.0.1 {domain}"
                if entry not in content:
                    new_entries.append(entry)
            
            if new_entries:
                with open(self.HOSTS_PATH, 'a') as f:
                    f.write("\n# AI TOTAL SECURITY - WEB SHIELD PROTECTION\n")
                    for entry in new_entries:
                        f.write(f"{entry}\n")
                self.alert_callback("Protección Web Activada", f"Se han bloqueado {len(new_entries)} dominios maliciosos nuevos.")
                return True
        except PermissionError:
            self.alert_callback("Error de Permisos", "Ejecute como Administrador para activar el Escudo Web.")
        except Exception as e:
            print(f"[WebShield Error] {e}")
        return False

    def disable_protection(self):
        """Limpia las entradas del Escudo Web en el archivo HOSTS."""
        try:
            with open(self.HOSTS_PATH, 'r') as f:
                lines = f.readlines()
            
            with open(self.HOSTS_PATH, 'w') as f:
                for line in lines:
                    if "AI TOTAL SECURITY - WEB SHIELD" not in line and not any(d in line for d in self.MALICIOUS_DOMAINS):
                        f.write(line)
            return True
        except:
            return False

if __name__ == "__main__":
    ws = WebShield(print)
    ws.enable_protection()
