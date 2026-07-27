import customtkinter as ctk # Usar CustomTkinter para interfaces más bonitas de Python
import os # Administrar rutas y achivos de Windows (Abrir, Borrar)
import psutil # Matar procesos de red, administrar CPU/RAM sin permisos elevados directos
import shutil # Copiar y mover grupos de archivos eficientemente (Ej, mover a Bóveda)
import winreg # Acceso directo al Registro de Windows Regedit (Sirve para Startup Management)
import time

# =========================================================
# CONFIGURACIÓN TEMA VISUAL GLOBAL (THEME PARAMETERS)
# =========================================================
ctk.set_appearance_mode("dark") # Tema oscuro moderno predeterminado
ctk.set_default_color_theme("blue") # Tonos azules metálicos seleccionados globalmente

# Patete de Colores Premium (Inspirado en interfaces corporativas Slate / Nord)
# Paleta de Colores de Nueva Generación (Inspirado en Horizon / Cyber-Core)
BG_COLOR = "#020617"       # Negro-Azul profundo
CARD_BG = "#0f172a"        # Gris-Azul Slate profundo
ACCENT_COLOR = "#00d669"   # Kaspersky Emerald Green (Brillante)
SECONDARY_ACCENT = "#06b6d4" # Cian Tecnológico
DANGER_COLOR = "#e11d48"   # Rojo Rosa (Premium)
SUCCESS_COLOR = "#10b981"  # Esmeralda (Corporativo)
WARNING_COLOR = "#f59e0b"  # Ambar
BORDER_COLOR = "#1e293b"   # Borde Slate suave

# Archivos críticos: Donde enviaremos virus atrapados y datos privados. Localizado en la ruta de usuario C:/User...
QUARANTINE_DIR = os.path.join(os.path.expanduser("~"), "AI_Quarantine")
VAULT_DIR = os.path.join(os.path.expanduser("~"), "AI_Vault")
for d in [QUARANTINE_DIR, VAULT_DIR]: # Asegurar que esas carpetas siempre existan al encender el PC
    if not os.path.exists(d): os.makedirs(d)

# =========================================================
# FUNCIONES AUXILIARES GLOBALES
# =========================================================
def get_fw_risk(name, port):
    """
    Motor sencillo para evaluar un proceso en tiempo real identificando el nivel de peligro.
    Si el archivo se denomina cmd o nc (netcat), evalúa riesgo alto en la comunicación IP.
    Si es un proceso navegador regular de Windows, asegura que sea amigable.
    """
    name = name.lower()
    if any(x in name for x in ["cmd.exe", "powershell", "python", "nc.exe", "netcat", "hack", "miner"]):
        return "ALTO", DANGER_COLOR, "Terminar (Inseguro)"
    if any(x in name for x in ["chrome", "svchost", "system", "lsass", "explorer", "msedge", "spotify", "discord", "google"]):
        return "BAJO", SUCCESS_COLOR, "Seguro (Mantener)"
    if port > 49152: return "MEDIO", WARNING_COLOR, "Vigilar (Puerto Alto de Windows Random)"
    return "BAJO", SUCCESS_COLOR, "Normal"

# =========================================================
# WIDGETS Y COMPONENTES REUTILIZABLES DE INTERFAZ (UI COMPONENTS OR BLOCKS)
# =========================================================

class StatCard(ctk.CTkFrame):
    """
    Las 'Cartas Cuadradas' informativas y estadísticas que se ven arriba en el Escáner.
    Te deja crear rápidamente una caja con un Título Superior Pequeño, y un Número Gigante llamativo.
    """
    def __init__(self, master, title, value, color, icon="📊", **kwargs):
        super().__init__(master, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=15, **kwargs)
        self.grid_columnconfigure(0, weight=1)
        
        # Header con Icono
        self.header = ctk.CTkFrame(self, fg_color="transparent")
        self.header.pack(pady=(12, 0), padx=15, fill="x")
        ctk.CTkLabel(self.header, text=icon, font=ctk.CTkFont(size=14)).pack(side="left")
        ctk.CTkLabel(self.header, text=title.upper(), font=ctk.CTkFont(size=10, weight="bold"), text_color="gray60").pack(side="left", padx=5)
        
        # Valor Central Gigante
        self.val_lbl = ctk.CTkLabel(self, text=value, font=ctk.CTkFont(size=26, weight="bold"), text_color=color)
        self.val_lbl.pack(pady=(5, 12))
        
        # Línea de detalle inferior (Glow)
        self.glow = ctk.CTkFrame(self, height=2, fg_color=color, corner_radius=0)
        self.glow.pack(fill="x", side="bottom")

    def update_val(self, n):
        self.val_lbl.configure(text=str(n))

class FirewallRow(ctk.CTkFrame):
    def __init__(self, master, proto, laddr, status, name, pid, remove_callback, **kwargs):
        super().__init__(master, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=10, height=55, **kwargs)
        self.pack_propagate(False) # OPTIMIZACIÓN CLAVE: Fija la altura y evita que UI se trabe al scrollear 100 objetos
        self.pid = pid; self.remove_callback = remove_callback
        try: port = int(laddr.split(":")[-1])
        except: port = 0
        
        # Obtenemos color dictado de la IA pre-entrenada
        self.risk_lvl, risk_color, reco = get_fw_risk(name, port)
        self.search_txt = f"{name} {laddr}".lower()
        
        # Uso estricto de .place(x, y) en vez de sub-frames evita calcular dimensiones a cada frame = 0 input lag.
        ctk.CTkLabel(self, text="🌐" if proto=="TCP" else "📡", font=ctk.CTkFont(size=24)).place(x=15, rely=0.5, anchor="w")
        
        ctk.CTkLabel(self, text=name[:25], font=ctk.CTkFont(size=14, weight="bold"), text_color=ACCENT_COLOR).place(x=65, y=7)
        ctk.CTkLabel(self, text=f"{proto} • {laddr}", font=ctk.CTkFont(size=11), text_color="#94a3b8").place(x=65, y=28)
        
        ctk.CTkLabel(self, text=f"IA Inteligencia: {self.risk_lvl} - {reco}", font=ctk.CTkFont(size=12, weight="bold"), text_color=risk_color).place(x=250, rely=0.5, anchor="w")

        st_c = SUCCESS_COLOR if status=="ESTABLISHED" else WARNING_COLOR
        ctk.CTkLabel(self, text=f"[{status}]", font=ctk.CTkFont(size=11, weight="bold"), text_color=st_c).place(relx=0.88, rely=0.5, anchor="e")

        # Botón Asesino de Procesos - Dispara 'kill(self)'
        ctk.CTkButton(self, text="Kill", fg_color=DANGER_COLOR, width=60, height=28, font=ctk.CTkFont(weight="bold"), command=self.kill).place(relx=0.98, rely=0.5, anchor="e")

    def kill(self):
        """Intenta matar y fulminar al proceso vía psutil invocando su número de identificación (PID)"""
        try:
            if self.pid > 0: psutil.Process(self.pid).terminate()
            self.destroy(); self.remove_callback(self.pid)
        except: pass # Si requiere sudo/Admin, ignorará la excepción

class StartupRow(ctk.CTkFrame):
    def __init__(self, master, name, path, remove_callback, **kwargs):
        super().__init__(master, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=15, **kwargs)
        self.app_name = name; self.remove_callback = remove_callback
        ctk.CTkLabel(self, text="🚀").pack(side="left", padx=15)
        info = ctk.CTkFrame(self, fg_color="transparent"); info.pack(side="left", fill="both", expand=True, padx=5)
        ctk.CTkLabel(info, text=name, font=ctk.CTkFont(size=13, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctk.CTkLabel(info, text=path[:60], font=ctk.CTkFont(size=10), text_color="gray").pack(anchor="w")
        ctk.CTkButton(self, text="Desactivar", fg_color=WARNING_COLOR, width=80, height=24, command=self.disable).pack(side="right", padx=15)
    
    def disable(self):
        """Interactua directamente con Windows Explorer/RunKey para borrar el auto-arranque e impedir troyanos persistentes."""
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(k, self.app_name); winreg.CloseKey(k)
            self.destroy(); self.remove_callback()
        except: pass

class ThreatRow(ctk.CTkFrame):
    def __init__(self, master, filename, filepath, score, details, action_callback, **kwargs):
        super().__init__(master, fg_color="#0f172a", border_width=1, border_color=BORDER_COLOR, corner_radius=12, **kwargs)
        self.filepath = filepath; self.details = details; self.action_callback = action_callback
        info = ctk.CTkFrame(self, fg_color="transparent"); info.pack(side="left", padx=10, fill="x", expand=True)
        ctk.CTkLabel(info, text=filename, font=ctk.CTkFont(size=12, weight="bold"), text_color=DANGER_COLOR).pack(anchor="w")
        ctk.CTkLabel(info, text=filepath[:50], font=ctk.CTkFont(size=9), text_color="gray").pack(anchor="w")
        ctk.CTkLabel(self, text=f"{score}%", font=ctk.CTkFont(size=12, weight="bold"), text_color=WARNING_COLOR).pack(side="left", padx=10)
        
        btns = ctk.CTkFrame(self, fg_color="transparent"); btns.pack(side="right", padx=5)
        # Batería de Acciones Granulares
        ctk.CTkButton(btns, text="Detalles AI", fg_color="#4f46e5", width=70, height=24, font=ctk.CTkFont(size=11, weight="bold"), command=self.show_details).pack(side="left", padx=2)
        ctk.CTkButton(btns, text="Eliminar", fg_color=DANGER_COLOR, width=60, height=24, command=self.borrar).pack(side="left", padx=2)
        ctk.CTkButton(btns, text="Cuarentena", fg_color=WARNING_COLOR, width=80, height=24, command=self.quarantine).pack(side="left", padx=2)
        ctk.CTkButton(btns, text="Permitir", fg_color="transparent", border_width=1, border_color="gray", text_color="white", width=60, height=24, command=self.ignore).pack(side="left", padx=2)
        ctk.CTkButton(btns, text="Excluir", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), width=60, height=24, command=self.exclude).pack(side="left", padx=2)
    
    def show_details(self):
        """Muestra un desglose de por qué la IA marcó este archivo como sospechoso."""
        pop = ctk.CTkToplevel(self)
        pop.title("Explicación de la Inteligencia Artificial")
        pop.geometry("550x450")
        pop.attributes("-topmost", True)
        pop.configure(fg_color=BG_COLOR)
        
        ctk.CTkLabel(pop, text="🔍 Análisis Detallado de IA", font=ctk.CTkFont(size=20, weight="bold"), text_color=ACCENT_COLOR).pack(pady=15)
        
        scroll = ctk.CTkScrollableFrame(pop, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=20, pady=10)
        
        # Mostrar categorías
        for cat, items in self.details.items():
            if not items: continue
            color = DANGER_COLOR if "Crítico" in cat else (WARNING_COLOR if "Sospechoso" in cat else SUCCESS_COLOR)
            ctk.CTkLabel(scroll, text=f"• {cat.upper()} •", font=ctk.CTkFont(size=14, weight="bold"), text_color=color).pack(anchor="w", pady=(10, 2))
            for item in items:
                ctk.CTkLabel(scroll, text=f"  → {item}", font=ctk.CTkFont(size=12), text_color="white", wraplength=480, justify="left").pack(anchor="w", pady=1)

    def borrar(self):
        """Eliminación directa vía librería 'os' de sistema """
        try: os.remove(self.filepath); self.destroy(); self.action_callback()
        except: pass
        
    def quarantine(self):
        """Envía el archivo dudoso a un directorio vigilado y lo remueve del path inseguro"""
        try: shutil.move(self.filepath, os.path.join(QUARANTINE_DIR, os.path.basename(self.filepath))); self.destroy(); self.action_callback()
        except: pass

    def ignore(self):
        """No hace nada al archivo, solo quita la alerta visual."""
        try: self.destroy(); self.action_callback()
        except: pass

    def exclude(self):
        """Añade la ruta exacta a la lista blanca (whitelist) global del Scanner de Tiempo Real y Background."""
        try:
            app = self.winfo_toplevel()
            if not hasattr(app, 'exclusions'): app.exclusions = []
            
            # Anclando la Exclusión
            if self.filepath not in app.exclusions: app.exclusions.append(self.filepath)
            
            # Intentar notificar a la vista Hardening si existe para sincronizar el UI
            try:
                if 'hard' in app.views:
                    hv = app.views['hard']
                    ctk.CTkLabel(hv.sc_ex, text=f"• {self.filepath} (Añadido Automáticamente)", text_color="gray", anchor="w").pack(anchor="w", padx=5)
            except: pass
            
            try: app.show_toast("✅ Exclusión Agregada", f"El archivo '{os.path.basename(self.filepath)}' ahora es inmune a la Inteligencia Artificial.")
            except: pass
            
            self.destroy()
            self.action_callback()
        except: pass

class HIPSRow(ctk.CTkFrame):
    def __init__(self, master, title, desc, pid, exe_path=None, **kwargs):
        super().__init__(master, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=12, **kwargs)
        self.pid = pid
        self.exe_path = exe_path
        
        info = ctk.CTkFrame(self, fg_color="transparent")
        info.pack(side="left", padx=15, pady=10, fill="x", expand=True)
        
        ctk.CTkLabel(info, text=f"🎯 {title}", font=ctk.CTkFont(size=14, weight="bold"), text_color=DANGER_COLOR).pack(anchor="w")
        ctk.CTkLabel(info, text=desc, font=ctk.CTkFont(size=11), text_color="gray", justify="left", wraplength=450).pack(anchor="w")
        if self.exe_path:
            ctk.CTkLabel(info, text=f"Ruta: {self.exe_path}", font=ctk.CTkFont(size=9), text_color="gray50").pack(anchor="w")
        
        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.pack(side="right", padx=15)
        
        # Botones de Acción Rápida
        ctk.CTkButton(btns, text="Permitir", fg_color=SUCCESS_COLOR, width=80, height=28, command=self.destroy).pack(side="left", padx=2)
        
        # Menú de Opciones Avanzadas
        self.opt_menu = ctk.CTkOptionMenu(btns, values=["Acciones...", "Bloquear & Excluir", "Añadir a Exclusiones", "Terminar & Cuarentena", "Abrir Ubicación"], 
                                         command=self.handle_option, width=140, height=28, fg_color=CARD_BG, button_color=ACCENT_COLOR)
        self.opt_menu.pack(side="left", padx=2)
        self.opt_menu.set("Acciones...")

    def handle_option(self, opt):
        app = self.winfo_toplevel()
        if opt == "Bloquear & Excluir":
            self.block_permanent(app)
        elif opt == "Añadir a Exclusiones":
            self.add_to_exclusions(app)
        elif opt == "Terminar & Cuarentena":
            self.quarantine(app)
        elif opt == "Abrir Ubicación":
            self.open_location()
        self.opt_menu.set("Acciones...")

    def kill_proc(self):
        try:
            psutil.Process(self.pid).terminate()
            self.destroy()
        except: pass

    def block_permanent(self, app):
        """Termina el proceso y lo añade a la lista de bloqueos persistentes."""
        if not self.exe_path: return
        self.kill_proc()
        if not hasattr(app, 'blocked_paths'): app.blocked_paths = set()
        app.blocked_paths.add(self.exe_path)
        app.show_toast("🚫 BLOQUEO PERSISTENTE", f"Se ha bloqueado permanentemente: {os.path.basename(self.exe_path)}")
        self.destroy()

    def add_to_exclusions(self, app):
        """Añade el ejecutable a la lista blanca."""
        if not self.exe_path: return
        if self.exe_path not in app.exclusions:
            app.exclusions.append(self.exe_path)
            app.show_toast("✅ EXCLUSIÓN AÑADIDA", f"Se ha excluido: {os.path.basename(self.exe_path)}")
        self.destroy()

    def quarantine(self, app):
        """Termina el proceso y lo mueve a cuarentena."""
        if not self.exe_path: 
            self.kill_proc()
            return
        
        try:
            filename = os.path.basename(self.exe_path)
            dest = os.path.join(QUARANTINE_DIR, filename)
            self.kill_proc()
            time.sleep(0.5)
            import shutil
            shutil.move(self.exe_path, dest)
            app.show_toast("☢️ CUARENTENA", f"{filename} ha sido neutralizado.")
        except Exception as e:
            app.show_toast("❌ ERROR", f"No se pudo mover a cuarentena: {str(e)}", is_danger=True)
        self.destroy()

    def open_location(self):
        if self.exe_path:
            folder = os.path.dirname(self.exe_path)
            os.startfile(folder)
