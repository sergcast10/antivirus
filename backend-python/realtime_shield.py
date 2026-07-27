import os
import time
import threading
import asyncio
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from scanner import scan_file

try:
    from win10toast import ToastNotifier
    toaster = ToastNotifier()
except Exception:
    toaster = None


class RealtimeShieldHandler(FileSystemEventHandler):
    """
    Handler para interceptar eventos de creación y modificación de archivos en tiempo real.
    """
    def __init__(self, alert_callback=None):
        super().__init__()
        self.alert_callback = alert_callback
        self.scanned_hashes = set()

    def on_created(self, event):
        if not event.is_directory:
            self._process_file(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._process_file(event.src_path)

    def _process_file(self, file_path):
        # Ignorar archivos temporales o de log
        if file_path.endswith(('.tmp', '.crdownload', '.part', '.log', '.dat')):
            return

        # Esperar 0.2s para que el archivo termine de escribirse
        time.sleep(0.2)
        if not os.path.exists(file_path):
            return

        try:
            # Limitar tamaño de lectura en tiempo real a 25MB para no ralentizar el sistema
            if os.path.getsize(file_path) > 25 * 1024 * 1024:
                return

            with open(file_path, 'rb') as f:
                content = f.read()

            filename = os.path.basename(file_path)
            
            # Ejecutar escaneo asíncrono en el bucle de eventos
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            result = loop.run_until_complete(scan_file(content, filename))
            loop.close()

            status = result.get('status', 'clean')
            threat_score = result.get('threatScore', 0)

            if status in ['malicious', 'suspicious'] or threat_score >= 40:
                msg = f"⚠️ Amenaza detectada en tiempo real: {filename} (Riesgo: {threat_score}%)"
                print(f"[REALTIME SHIELD] {msg}")

                if toaster:
                    try:
                        toaster.show_toast(
                            "🛡️ AI Security Real-Time Shield",
                            msg,
                            duration=5,
                            threaded=True
                        )
                    except Exception:
                        pass

                if self.alert_callback:
                    self.alert_callback({
                        "file_path": file_path,
                        "filename": filename,
                        "status": status,
                        "threatScore": threat_score,
                        "result": result,
                        "timestamp": time.strftime("%H:%M:%S")
                    })
        except Exception as e:
            # Manejo silencioso para no interferir con las operaciones normales de Windows
            pass


class RealtimeShieldManager:
    """
    Gestor para iniciar y detener la vigilancia en tiempo real de directorios clave.
    """
    def __init__(self, alert_callback=None):
        self.observer = None
        self.is_running = False
        self.alert_callback = alert_callback
        self.monitored_paths = []

    def start(self, custom_paths=None):
        if self.is_running:
            return True

        if custom_paths:
            self.monitored_paths = custom_paths
        else:
            # Rutas por defecto en Windows: Downloads y Desktop
            user_profile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
            downloads = os.path.join(user_profile, "Downloads")
            desktop = os.path.join(user_profile, "Desktop")
            
            self.monitored_paths = []
            if os.path.exists(downloads): self.monitored_paths.append(downloads)
            if os.path.exists(desktop): self.monitored_paths.append(desktop)

        self.observer = Observer()
        handler = RealtimeShieldHandler(alert_callback=self.alert_callback)

        for path in self.monitored_paths:
            self.observer.schedule(handler, path, recursive=False)

        self.observer.start()
        self.is_running = True
        print(f"[REALTIME SHIELD] Escudo activo monitoreando: {self.monitored_paths}")
        return True

    def stop(self):
        if self.observer and self.is_running:
            self.observer.stop()
            self.observer.join()
            self.is_running = False
            print("[REALTIME SHIELD] Escudo en tiempo real detenido.")
            return True
        return False

    def get_status(self):
        return {
            "active": self.is_running,
            "monitored_paths": self.monitored_paths
        }


# Instancia global para ser consumida por main.py y gui.py
realtime_shield = RealtimeShieldManager()
