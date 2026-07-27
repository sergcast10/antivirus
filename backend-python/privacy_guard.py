import ctypes
import time
import re
import threading

# Configuración de patrones sensibles (RegEx)
PATTERNS = {
    "Tarjeta de Crédito": r"\b(?:\d[ -]*?){13,16}\b",
    "Correo Electrónico": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
    "Llave Maestra/Password": r"password|contraseña|key|token|secret",
    "DNI/Identificación": r"\b\d{7,8}[A-Z]?\b"
}

class ClipboardGuard:
    def __init__(self, alert_callback):
        self.alert_callback = alert_callback
        self.running = False
        self.last_clipboard = ""
        
    def get_clipboard_text(self):
        try:
            # Obtener acceso al portapapeles de Windows vía User32
            if not ctypes.windll.user32.OpenClipboard(0):
                return ""
                
            handle = ctypes.windll.user32.GetClipboardData(1) # 1 = CF_TEXT
            if not handle:
                ctypes.windll.user32.CloseClipboard()
                return ""
            
            ptr = ctypes.windll.kernel32.GlobalLock(handle)
            if not ptr:
                ctypes.windll.user32.CloseClipboard()
                return ""
                
            text = ctypes.c_char_p(ptr).value.decode('utf-8', errors='ignore')
            ctypes.windll.kernel32.GlobalUnlock(handle)
            ctypes.windll.user32.CloseClipboard()
            return text
        except:
            return ""

    def start(self):
        self.running = True
        threading.Thread(target=self._monitor_loop, daemon=True).start()

    def stop(self):
        self.running = False

    def _monitor_loop(self):
        while self.running:
            current = self.get_clipboard_text()
            if current and current != self.last_clipboard:
                self.last_clipboard = current
                self._check_text(current)
            time.sleep(2) # Escaneo cada 2 segundos para bajo impacto en CPU

    def _check_text(self, text):
        for name, pattern in PATTERNS.items():
            if re.search(pattern, text, re.IGNORECASE):
                # Si encontramos un patrón, disparamos la alerta
                self.alert_callback(name, text[:20] + "...")
                break
