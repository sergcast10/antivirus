import os
import shutil
import time
import hashlib
import threading

class RansomwareShield:
    """
    Escudo Anti-Ransomware:
    1. Resguardo preventivo de carpetas críticas (Shadow Backup Aislado).
    2. Monitoreo de anomalías de alta frecuencia de modificación en documentos.
    3. Recuperación rápida de archivos originales con 1 solo clic.
    """
    def __init__(self):
        self.enabled = True
        self.backup_dir = os.path.join(os.path.expanduser("~"), ".ai_suite_shadow_vault")
        self.protected_folders = [
            os.path.join(os.path.expanduser("~"), "Documents"),
            os.path.join(os.path.expanduser("~"), "Pictures")
        ]
        self.file_change_history = []
        self.lock = threading.Lock()
        self._ensure_backup_vault()

    def _ensure_backup_vault(self):
        try:
            if not os.path.exists(self.backup_dir):
                os.makedirs(self.backup_dir, exist_ok=True)
                # Ocultar la carpeta en Windows si es posible
                if os.name == 'nt':
                    os.system(f'attrib +h "{self.backup_dir}"')
        except Exception:
            pass

    def backup_critical_files(self):
        """
        Crea un respaldo de sombra ligero de los documentos importantes (.pdf, .docx, .xlsx, .jpg, .png).
        """
        backed_up_count = 0
        total_bytes = 0
        supported_exts = ('.pdf', '.docx', '.xlsx', '.txt', '.jpg', '.png', '.zip', '.csv')

        for folder in self.protected_folders:
            if not os.path.exists(folder):
                continue

            for root, _, files in os.walk(folder):
                # Limitar profundidad
                depth = root.count(os.sep) - folder.count(os.sep)
                if depth > 2:
                    continue

                for f in files:
                    if f.lower().endswith(supported_exts):
                        src_path = os.path.join(root, f)
                        try:
                            fsize = os.path.getsize(src_path)
                            # Limitar respaldo individual a 15MB
                            if fsize < 15 * 1024 * 1024:
                                rel_path = os.path.relpath(src_path, os.path.expanduser("~"))
                                dest_path = os.path.join(self.backup_dir, rel_path)
                                os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                                shutil.copy2(src_path, dest_path)
                                backed_up_count += 1
                                total_bytes += fsize
                        except Exception:
                            pass

        return {
            "success": True,
            "files_protected": backed_up_count,
            "total_size_mb": round(total_bytes / (1024 * 1024), 2),
            "vault_path": self.backup_dir
        }

    def record_file_access(self, file_path):
        """
        Registra modificaciones para detectar ráfagas de cifrado masivo típicas de Ransomware.
        """
        if not self.enabled:
            return False

        now = time.time()
        with self.lock:
            self.file_change_history.append((now, file_path))
            # Mantener solo los últimos 60 segundos
            self.file_change_history = [(t, p) for t, p in self.file_change_history if now - t <= 60]

            # Si se modifican más de 20 archivos críticos en menos de 10 segundos -> ALERTA RANSOMWARE
            recent = [p for t, p in self.file_change_history if now - t <= 10]
            if len(recent) >= 20:
                print("🚨 [ANTI-RANSOMWARE SHIELD] ¡Alerta Crítica! Ráfaga masiva de modificación detectada.")
                return True
        return False

    def restore_shadow_backup(self):
        """
        Restaura todas las copias de seguridad de sombra a sus ubicaciones originales.
        """
        restored_count = 0
        if not os.path.exists(self.backup_dir):
            return {"success": False, "message": "No existe bóveda de sombras."}

        for root, _, files in os.walk(self.backup_dir):
            for f in files:
                src_path = os.path.join(root, f)
                rel_path = os.path.relpath(src_path, self.backup_dir)
                dest_path = os.path.join(os.path.expanduser("~"), rel_path)
                try:
                    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                    shutil.copy2(src_path, dest_path)
                    restored_count += 1
                except Exception:
                    pass

        return {
            "success": True,
            "restored_files": restored_count
        }

    def get_status(self):
        return {
            "enabled": self.enabled,
            "protected_folders": self.protected_folders,
            "vault_size_files": sum(len(files) for _, _, files in os.walk(self.backup_dir)) if os.path.exists(self.backup_dir) else 0
        }

ransomware_shield = RansomwareShield()
