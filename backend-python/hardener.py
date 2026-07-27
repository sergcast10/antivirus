import os
import winreg
import ctypes
import subprocess

def set_reg_value(key, subkey, name, value, value_type=winreg.REG_DWORD):
    try:
        k = winreg.CreateKeyEx(key, subkey, 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, name, 0, value_type, value)
        winreg.CloseKey(k)
        return True
    except Exception as e:
        print(f"Error setting registry {subkey}\\{name}: {e}")
        return False

class SystemHardener:
    @staticmethod
    def disable_wsh():
        """Deshabilita Windows Script Host para bloquear archivos .vbs, .js, .jse."""
        # HKLM y HKCU para mayor cobertura
        s1 = set_reg_value(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", 0)
        s2 = set_reg_value(winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", 0)
        return s1 or s2

    @staticmethod
    def disable_autorun():
        """Deshabilita la ejecución automática en todas las unidades."""
        return set_reg_value(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun", 255)

    @staticmethod
    def show_extensions():
        """Asegura que las extensiones de archivos SIEMPRE se vean (evita archivos tipo virus.txt.exe)."""
        return set_reg_value(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", 0)

    @staticmethod
    def restrict_powershell():
        """Establece la política de ejecución de PowerShell a RemoteSigned."""
        try:
            subprocess.run(["powershell", "-Command", "Set-ExecutionPolicy RemoteSigned -Force"], capture_output=True)
            return True
        except:
            return False

    @staticmethod
    def disable_office_macros():
        """Deshabilita macros de Office (Excel/Word) para evitar malware por documentos."""
        # Aplicamos para varias versiones comunes
        success = False
        versions = ["14.0", "15.0", "16.0"] # 2010, 2013, 2016/2019/365
        apps = ["Excel", "Word", "PowerPoint"]
        for v in versions:
            for app in apps:
                if set_reg_value(winreg.HKEY_CURRENT_USER, f"Software\\Microsoft\\Office\\{v}\\{app}\\Security", "VBAWarnings", 4):
                    success = True
        return success

    @staticmethod
    def get_status():
        """Verifica el estado actual de algunas configuraciones."""
        status = {}
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced")
            val, _ = winreg.QueryValueEx(k, "HideFileExt")
            status["show_ext"] = (val == 0)
            winreg.CloseKey(k)
        except: status["show_ext"] = False
        return status
