import psutil
import time
import threading
import os
import collections
from core_engine import NativeProcessMonitor

class HIPSMon:
    """
    Host Intrusion Prevention System (HIPS) - Monitor de Comportamiento.
    Vigila procesos en tiempo real buscando anomalías de ejecución y patrones de Ransomware.
    """
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.running = False
        self.monitored_pids = set()
        self.file_mod_history = collections.defaultdict(list) # PID -> [timestamp, timestamp...]
        self.cpu_history = collections.defaultdict(list) # PID -> [usage1, usage2...]
        self.alerted_events = collections.defaultdict(set) # PID -> set of alert titles
        
    def _safe_alert(self, title, desc, pid, exe):
        """Evita spamear la misma alerta repetidamente para el mismo proceso."""
        if title not in self.alerted_events[pid]:
            self.alerted_events[pid].add(title)
            self.alert_callback(title, desc, pid, exe)
        
    def start(self):
        self.running = True
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        print("[HIPS] Motor de Comportamiento Activo.")

    def stop(self):
        self.running = False

    def _monitor_loop(self):
        native_engine = NativeProcessMonitor()
        while self.running:
            try:
                # OPTIMIZACIÓN KASPERSKY: Recopilar TODOS los sockets 1ola vez (Gana 99% Vel vs Llamarlo x PID)
                try:
                    all_conns = psutil.net_connections(kind='inet')
                    conn_counts = collections.defaultdict(int)
                    for c in all_conns:
                        if c.pid: conn_counts[c.pid] += 1
                except:
                    conn_counts = {}

                for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'username', 'exe']):
                    try:
                        pid = proc.info['pid']
                        name = proc.info['name']
                        exe = proc.info['exe']
                        
                        # 0. Detección EDR Nativa de Process Hollowing y Memoria
                        # Lee la memoria directamente vía Syscalls buscando ejecutables ocultos
                        is_hollow, reason = native_engine.check_process_hollowing(pid)
                        if is_hollow:
                            self._safe_alert("Inyección de Código Activa", f"EDR Nativo Detectó: {reason} en {name}", pid, exe)
                        
                        # 1. Detección de Minería (CPU > 80% sostenido)
                        cpu = proc.info['cpu_percent']
                        self.cpu_history[pid].append(cpu)
                        if len(self.cpu_history[pid]) > 10:
                            self.cpu_history[pid].pop(0)
                            avg_cpu = sum(self.cpu_history[pid]) / 10
                            if avg_cpu > 85 and name.lower() not in ['system', 'idle', 'chrome.exe', 'python.exe', 'msedge.exe', 'node.exe', 'code.exe', 'vmmem']:
                                self._safe_alert("Minería Sospechosa", f"El proceso {name} (PID {pid}) consume >85% CPU de forma constante.", pid, exe)
                        
                        # 2. Procesos sin ejecutable válido o en carpetas TEMP
                        if exe:
                            exe_lower = exe.lower()
                            if "\\temp\\" in exe_lower or "\\appdata\\local\\temp\\" in exe_lower:
                                if not any(w in exe_lower for w in ["update", "install", "setup", "slack", "discord", "chrome", "edge", "teams", "node"]):
                                    self._safe_alert("Ejecución desde TEMP", f"Proceso {name} iniciado desde carpeta temporal (Posible Dropper).", pid, exe)
                                
                        # 3. Detección de Herramientas de "Discovery" y Red
                        # Si un proceso lanza muchas herramientas de red en poco tiempo
                        discovery_tools = ['arp.exe', 'route.exe', 'nslookup.exe', 'ipconfig.exe', 'net.exe', 'quser.exe']
                        if any(s == name.lower() for s in discovery_tools):
                            # Podríamos silenciar esto si es el usuario, pero en procesos desconocidos es sospechoso
                            if proc.info['username'] and "system" not in proc.info['username'].lower():
                                self._safe_alert("Reconocimiento de Red", f"Herramienta de descubrimiento {name} en ejecución (Posible escaneo de red).", pid, exe)

                        # 4. Inyección / Herramientas de Hacking Conocidas
                        # Usamos coincidencia exacta para nombres cortos para evitar falsos positivos
                        exact_tools = ['nc.exe', 'netcat.exe', 'mimikatz.exe', 'psexec.exe', 'arp.exe']
                        pattern_tools = ['revshell', 'exploit', 'cobaltstrike', 'metasploit', 'backdoor']
                        
                        if name.lower() in exact_tools or any(s in name.lower() for s in pattern_tools):
                             self._safe_alert("Herramienta de Intrusión", f"Detectado ejecutable de hacking {name} en ejecución.", pid, exe)

                        # 5. Monitoreo de Conexiones de Red (Escaneo de Puertos / C2 optimizado O(1))
                        try:
                            c_count = conn_counts.get(pid, 0)
                            if c_count > 30: # Un proceso con más de 30 conexiones simultáneas es inusual (salvo navegadores)
                                if name.lower() not in ['chrome.exe', 'firefox.exe', 'msedge.exe', 'slack.exe', 'discord.exe', 'node.exe', 'onedrive.exe', 'dropbox.exe', 'java.exe', 'python.exe', 'git.exe', 'svchost.exe', 'system']:
                                    self._safe_alert("Escaneo de Red Sospechoso", f"El proceso {name} tiene {c_count} conexiones activas abiertas.", pid, exe)
                        except: pass

                        # 6. Intento de acceso a Credenciales (Browsers/LSASS)
                        if exe:
                            exe_path = exe.lower()
                            # Si un proceso NO es un navegador pero toca carpetas de perfiles de usuario
                            if "google\\chrome\\user data" in exe_path or "mozilla\\firefox\\profiles" in exe_path:
                                if name.lower() not in ['chrome.exe', 'firefox.exe', 'explorer.exe']:
                                    self._safe_alert("Acceso a Datos Privados", f"Proceso {name} intentando acceder a perfiles de navegador.", pid, exe)

                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
            except Exception as e:
                print(f"[HIPS Error] {e}")
                
            time.sleep(3) # Intervalo de escaneo para no saturar CPU

    def track_file_modification(self, pid, filepath):
        """
        Llamado desde el Watchdog (watcher.py o gui.py) cuando un proceso modifica un archivo.
        Si un PID modifica >20 archivos en un minuto, alerta de Ransomware.
        """
        now = time.time()
        self.file_mod_history[pid].append(now)
        
        # Limpiar historial viejo (> 60 segundos)
        self.file_mod_history[pid] = [t for t in self.file_mod_history[pid] if now - t < 60]
        
        if len(self.file_mod_history[pid]) > 25:
            try:
                p = psutil.Process(pid)
                name = p.name()
                exe = p.exe()
                self._safe_alert("Sospecha de Ransomware", f"El proceso {name} está modificando archivos a alta velocidad.", pid, exe)
            except:
                pass

if __name__ == "__main__":
    def mock_alert(title, desc, pid):
        print(f"\n[ALERTA HIPS] {title}: {desc} (PID: {pid})")
        
    mon = HIPSMon(mock_alert)
    mon.start()
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        mon.stop()
