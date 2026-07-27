import psutil
import time
import threading
import os

class DeviceControl:
    """
    Control de Dispositivos (Device Control).
    Monitoriza la inserción de unidades extraíbles (USB/Discos) y aplica protección contra Autorun.
    """
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.known_drives = set()
        self.running = False

    def start(self):
        self.running = True
        self.known_drives = self._get_removable_drives()
        threading.Thread(target=self._monitor_loop, daemon=True).start()
        print("[DeviceControl] Monitor de Unidades Activo.")

    def stop(self):
        self.running = False

    def _get_removable_drives(self):
        drives = set()
        for part in psutil.disk_partitions(all=False):
            if 'removable' in part.opts or 'cdrom' in part.opts:
                drives.add(part.mountpoint)
        return drives

    def _monitor_loop(self):
        while self.running:
            try:
                current_drives = self._get_removable_drives()
                new_drives = current_drives - self.known_drives
                
                for drive in new_drives:
                    self.alert_callback("Nueva Unidad Detectada", f"Se ha insertado la unidad {drive}. Recomendamos realizar un análisis profundo.", drive)
                
                self.known_drives = current_drives
            except Exception as e:
                print(f"[DeviceControl Error] {e}")
            time.sleep(3)

    def hummunize_drive(self, drive_path):
        """
        'Vacunación' de la unidad: Crea una carpeta protegida autorun.inf para 
        prevenir que virus antiguos se propaguen por el drive.
        """
        autorun_path = os.path.join(drive_path, "autorun.inf")
        try:
            if not os.path.exists(autorun_path):
                os.makedirs(autorun_path)
                # Ocultar la carpeta en Windows
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(autorun_path, 0x02 | 0x04) # Hidden + System
                return True, "Unidad Vacunada con éxito."
            else:
                return False, "La unidad ya tiene protección o el archivo existe."
        except Exception as e:
            return False, f"Error al vacunar: {str(e)}"

if __name__ == "__main__":
    dc = DeviceControl(print)
    dc.start()
    while True: time.sleep(1)
