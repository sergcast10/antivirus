import os
import shutil
import platform

class PrivacyCleaner:
    """
    Limpiador de Privacidad y Rastros.
    Elimina archivos temporales, caché de navegadores y basura del sistema.
    """
    def __init__(self):
        self.temp_folders = [
            os.environ.get("TEMP"),
            os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), "Temp"),
            os.path.join(os.environ.get("LocalAppData", ""), "Google\\Chrome\\User Data\\Default\\Cache"),
            os.path.join(os.environ.get("LocalAppData", ""), "Microsoft\\Edge\\User Data\\Default\\Cache"),
            os.path.join(os.environ.get("AppData", ""), "Local\\Mozilla\\Firefox\\Profiles")
        ]

    def clean_garbage(self):
        """Intenta borrar el contenido de las carpetas temporales conocidas."""
        bytes_freed = 0
        deleted_count = 0
        
        for folder in self.temp_folders:
            if not folder or not os.path.exists(folder):
                continue
                
            try:
                files = os.listdir(folder)
            except PermissionError:
                print(f"  [PrivacyCleaner] Acceso denegado a {folder}")
                continue
            except Exception:
                continue
                
            for filename in files:
                file_path = os.path.join(folder, filename)
                try:
                    if os.path.isfile(file_path) or os.path.islink(file_path):
                        size = os.path.getsize(file_path)
                        os.unlink(file_path)
                        bytes_freed += size
                        deleted_count += 1
                    elif os.path.isdir(file_path):
                        # No borramos carpetas raíz, solo su contenido si es posible
                        # shutil.rmtree(file_path) # Demasiado agresivo para una versión v1
                        pass
                except Exception:
                    # Muchos archivos estarán en uso, es normal fallar en algunos
                    pass
        
        return deleted_count, bytes_freed

if __name__ == "__main__":
    pc = PrivacyCleaner()
    count, size = pc.clean_garbage()
    print(f"Limpieza completada: {count} archivos borrados, {size / 1024 / 1024:.2f} MB liberados.")
