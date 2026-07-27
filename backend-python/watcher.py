import time
import os
import asyncio
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from win10toast import ToastNotifier
from scanner import scan_file

# Identify the user's Downloads folder dynamically
DOWNLOADS_PATH = os.path.join(os.path.expanduser("~"), "Downloads")

class AntivirusWatcher(FileSystemEventHandler):
    def __init__(self):
        super().__init__()
        self.toaster = ToastNotifier()
        print(f"[AI Antivirus] Real-Time Protection ACTIVE.")
        print(f"[AI Antivirus] Vigilando carpeta: {DOWNLOADS_PATH}")

    def on_created(self, event):
        # We only care about files, not directories
        if event.is_directory:
            return

        filepath = event.src_path
        filename = os.path.basename(filepath)
        
        # Avoid scanning temporary download files like .crdownload (Chrome) or .part (Firefox)
        if filename.endswith(".crdownload") or filename.endswith(".part") or filename.endswith(".tmp"):
            return
            
        print(f"\n[AI Antivirus] Nuevo archivo detectado: {filename}")
        
        # Wait a tiny bit to ensure the file is completely written by the OS before reading
        time.sleep(1)
        
        try:
            with open(filepath, 'rb') as f:
                content = f.read()
            
            # Since scan_file is an async function in our FastAPI logic, we must run it in an event loop
            result = asyncio.run(scan_file(content, filename))
            
            status = result.get("status")
            score = result.get("threatScore")
            
            if status in ["malicious", "suspicious"] and score >= 50:
                print(f"[!] AMENAZA DETECTADA: {filename} (Puntaje: {score}%)")
                
                # Accion: Eliminar el archivo inmediatamente
                os.remove(filepath)
                print(f"[+] ACCION: Archivo '{filename}' ha sido ELIMINADO exitosamente.")
                
                # Notificacion de Windows nativa
                self.toaster.show_toast(
                    "AI Antivirus - Amenaza Neutralizada",
                    f"Se eliminó automáticamente el archivo malicioso:\n{filename}",
                    duration=5,
                    threaded=True
                )
            else:
                print(f"[OK] Archivo Limpio: {filename} (Puntaje: {score}%)")
                
        except PermissionError:
            print(f"[-] Permiso denegado al leer {filename}. Puede estar en uso por otro programa.")
        except FileNotFoundError:
            # File might have been renamed quickly (e.g. from .crdownload to actual file)
            pass
        except Exception as e:
            print(f"[-] Error al escanear {filename}: {e}")

if __name__ == "__main__":
    # Ensure Downloads folder exists
    if not os.path.exists(DOWNLOADS_PATH):
        os.makedirs(DOWNLOADS_PATH)

    event_handler = AntivirusWatcher()
    observer = Observer()
    observer.schedule(event_handler, DOWNLOADS_PATH, recursive=False)
    
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("[AI Antivirus] Protección en Tiempo Real Desactivada.")
    observer.join()
