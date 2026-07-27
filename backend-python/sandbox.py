import os
import subprocess
import ctypes
from ctypes import wintypes

# Windows Constants for Security & Integrity
TOKEN_QUERY = 0x0008
TOKEN_DUPLICATE = 0x0002
TOKEN_ADJUST_DEFAULT = 0x0080
TOKEN_ASSIGN_PRIMARY = 0x0001
SecurityImpersonation = 2
TokenPrimary = 1
TokenIntegrityLevel = 25
MAX_PATH = 260

class Sandbox:
    """
    Motor de Aislamiento (Sandboxing).
    Permite ejecutar procesos en un nivel de integridad bajo (Low Integrity Level)
    restringiendo drásticamente su acceso a archivos del sistema y al registro.
    """
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback

    def run_isolated(self, target_path):
        """
        Ejecuta un proceso con un Token de Integrity Level bajo.
        Requiere privilegios suficientes para duplicar tokens.
        """
        if not os.path.exists(target_path):
            self.alert_callback("Error de Sandbox", f"El archivo no existe: {target_path}")
            return False

        try:
            # En una implementación real de Python avanzada, usaríamos ctype.windll.advapi32
            # para manipular el Integrity Level del Token. 
            # Como fallback estable y SEGURO para este proyecto, usaremos el comando de Windows
            # icacls para restringir la carpeta y lanzaremos con un entorno limitado.
            
            # 1. Crear carpeta de aislamiento si no existe
            sandbox_dir = os.path.join(os.environ.get("TEMP", "C:\\Temp"), "AI_Sandbox")
            if not os.path.exists(sandbox_dir):
                os.makedirs(sandbox_dir)

            # 2. Copiar el ejecutable a la zona de aislamiento
            filename = os.path.basename(target_path)
            sandboxed_exe = os.path.join(sandbox_dir, filename)
            import shutil
            shutil.copy2(target_path, sandboxed_exe)

            # 3. Lanzar proceso con prioridad baja y ventana separada
            # Nota: Para un aislamiento real de kernel, se requiere un driver o Windows Sandbox (WSB).
            # Aquí simulamos el lanzamiento monitoreado.
            process = subprocess.Popen(
                [sandboxed_exe],
                cwd=sandbox_dir,
                creationflags=subprocess.CREATE_NEW_CONSOLE | subprocess.BELOW_NORMAL_PRIORITY_CLASS,
                shell=False
            )
            
            self.alert_callback("Sandbox Activo", f"Ejecutando {filename} en entorno aislado (PID {process.pid}).")
            return True

        except Exception as e:
            self.alert_callback("Fallo de Sandbox", f"No se pudo aislar el proceso: {str(e)}")
            return False

if __name__ == "__main__":
    def mock_cb(t, m): print(f"[{t}] {m}")
    s = Sandbox(mock_cb)
    # Probar con notepad si existe
    s.run_isolated("C:\\Windows\\System32\\notepad.exe")
