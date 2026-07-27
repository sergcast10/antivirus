import os
import sys
import shutil
import platform
import subprocess

def build():
    print(f"--- Iniciando construcción para {platform.system()} ---")
    
    # 1. Asegurar dependencias de construcción
    try:
        import PyInstaller
    except ImportError:
        print("Instalando PyInstaller...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pyinstaller"])

    # 2. Localizar customtkinter para incluir sus assets
    import customtkinter
    ctk_path = os.path.dirname(customtkinter.__file__)
    print(f"CustomTkinter encontrado en: {ctk_path}")

    # 4. Configurar comando de PyInstaller usando el archivo .spec
    cmd = [
        "pyinstaller",
        "--noconfirm",
        "ai_suite.spec"
    ]

    print(f"Ejecutando: {' '.join(cmd)}")
    subprocess.check_call(cmd)
    
    print("\n--- ¡Construcción Finalizada! ---")
    print(f"El ejecutable se encuentra en: {os.path.abspath('dist/AI_Total_Security')}")

if __name__ == "__main__":
    build()
