# -*- coding: utf-8 -*-
import customtkinter as ctk # Librería principal para la Interfaz Gráfica de Usuario (Modern UI)
import sys, os, time, datetime, threading, asyncio # Herramientas del sistema, útil para poder detener y cerrar el programa de forma nativa
import pystray # Librería para minimizar la ventana y esconder la aplicación al lado del reloj

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    try:
        # PyInstaller creates a temp folder and stores path in _MEIPASS
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")

    return os.path.join(base_path, relative_path)

from PIL import Image # Manejo de imágenes (recrear un logo invisible o base para pystray)

# 🌍 Importamos la paleta de colores globales y widgets que guardamos en componentes
from gui_components import BG_COLOR, ACCENT_COLOR, DANGER_COLOR, SUCCESS_COLOR, WARNING_COLOR, BORDER_COLOR, CARD_BG

from gui_views import ScannerView, FirewallView, StartupView, ShredderView, VaultView, GameModeView, SmartHomeView, PasswordVaultView, GhostModeView, SystemCleanerView, HardeningView, VMGuardView, WindowsRepairView, IdentityView, EmailShieldView, PrivacyShieldView, AntiRansomView, HIPSView, WebDeviceView, VulnerabilityView, SandboxView, NetStatView, PrivacyCleanerView, PerformanceView, UpdaterView, DriverUpdaterView, SecureContainerView, RealtimeShieldView, WiFiAuditorView
from gui_dashboards import SecurityDashboardView, PrivacyDashboardView, PerformanceDashboardView

class SplashScreen(ctk.CTkToplevel):
    """
    Ventana de carga inicial (Splash Screen) que muestra el progreso de inicialización de la IA.
    """
    def __init__(self, on_complete):
        super().__init__()
        self.title("Iniciando AI Suite...")
        self.geometry("600x480")
        self.overrideredirect(True) # Quitar bordes de ventana y barra de título
        self.configure(fg_color=BG_COLOR)
        
        # Centrar en pantalla
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        x = (screen_width // 2) - (600 // 2)
        y = (screen_height // 2) - (480 // 2)
        self.geometry(f"+{x}+{y}")

        # Intentar cargar el Logo dinámico generado
        try:
            logo_path = resource_path(os.path.join("resources", "logo.png"))
            if os.path.exists(logo_path):
                logo_img = ctk.CTkImage(light_image=Image.open(logo_path), 
                                      dark_image=Image.open(logo_path), 
                                      size=(220, 220))
                self.logo_lbl = ctk.CTkLabel(self, image=logo_img, text="")
                self.logo_lbl.pack(pady=(50, 10))
            else: raise Exception("No logo")
        except:
            self.logo_lbl = ctk.CTkLabel(self, text="🛡️", font=ctk.CTkFont(size=100))
            self.logo_lbl.pack(pady=(50, 10))

        ctk.CTkLabel(self, text="AI TOTAL SECURITY", font=ctk.CTkFont(size=26, weight="bold"), text_color=ACCENT_COLOR).pack()
        ctk.CTkLabel(self, text="NEXT GEN PROTECTION • 2026", font=ctk.CTkFont(size=10, weight="bold"), text_color="gray").pack(pady=(2, 20))

        # Barra de Progreso Estilizada
        self.progress = ctk.CTkProgressBar(self, width=420, height=14, corner_radius=10, progress_color=ACCENT_COLOR, fg_color=CARD_BG)
        self.progress.set(0)
        self.progress.pack(pady=10)

        self.status_lbl = ctk.CTkLabel(self, text="Iniciando motores...", font=ctk.CTkFont(size=13), text_color="white")
        self.status_lbl.pack()

        # Iniciar hilo de carga para no congelar la animación del Splash
        self.after(500, lambda: threading.Thread(target=self._load_sequence, args=(on_complete,), daemon=True).start())

    def _load_sequence(self, on_complete):
        from scanner import init_ai_models
        
        def update_ui(p, t):
            # Usar .after para actualizar UI desde hilo secundario de forma segura
            self.after(0, lambda: (self.progress.set(p/100), self.status_lbl.configure(text=t.upper())))
            time.sleep(0.15) # Retardo mínimo para fluidez visual sin afectar el arranque
            
        init_ai_models(update_ui)
        
        update_ui(100, "¡SISTEMA LISTO!")
        time.sleep(0.2)
        
        self.after(0, on_complete)

class AntivirusApp(ctk.CTk):
    """
    Clase Principal y Ventana Padre de la Aplicación. 
    Hereda de ctk.CTk, por lo tanto actúa como un marco gigante donde pintamos todo.
    """
    def __init__(self):
        super().__init__() # Construir sobre los cimientos de customtkinter
        self.withdraw() # Escondemos la ventana principal mientras carga el Splash screen
        
        # 1. Variables Globales de Estado
        self.realtime_enabled = True
        self.exclusions = []
        self.blocked_paths = set()

        # 2. Lanzar Splash Screen
        self.splash = SplashScreen(self._on_ready)

    def _on_ready(self):
        """Callback cuando el Splash termina de cargar la IA."""
        self.splash.destroy()
        self._init_main_ui()
        self.deiconify() # Mostrar ventana principal por fin
        self.focus_force()

    def _init_main_ui(self):
        """Inicializa toda la pesada carga de la UI y motores de fondo."""
        # Ajustes Básicos de la Ventana
        self.title("AI TOTAL SECURITY - NEXT GEN")
        self.geometry("1200x880")
        self.configure(fg_color=BG_COLOR)
        
        # Centrar ventana principal
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        self.geometry(f"+{(sw-1200)//2}+{(sh-880)//2}")

        # Interceptar cuando el usuario cierre (X). Mandamos la App al "System Tray" como antivirus real.
        self.protocol('WM_DELETE_WINDOW', self.hide_app)

        # ----------------------------------------------------
        # MENU LATERAL IZQUIERDO
        # ----------------------------------------------------
        self.sidebar = ctk.CTkFrame(self, width=280, corner_radius=0, fg_color=BG_COLOR, border_color=BORDER_COLOR, border_width=1)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        
        hdr = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        hdr.pack(pady=(45, 30))
        ctk.CTkLabel(hdr, text="🛡️ AI SUITE", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack()
        ctk.CTkLabel(hdr, text="ULTIMATE PROTECTION", font=ctk.CTkFont(size=10, weight="bold"), text_color="gray").pack(pady=(2,0))

        self.nav_frame = ctk.CTkScrollableFrame(self.sidebar, fg_color="transparent", corner_radius=0)
        self.nav_frame.pack(fill="both", expand=True, pady=(0, 10))

        nav = [
            ("scan", "Inicio", "🏠"),
            ("sec_dash", "Seguridad", "🛡️"), 
            ("priv_dash", "Privacidad", "👁️"), 
            ("perf_dash", "Rendimiento", "🚀"),
            ("container", "Contenedores", "📦")
        ]
        
        self.nav_btns = {}
        for item in nav:
            if item[0] == "HEADER":
                ctk.CTkLabel(self.nav_frame, text=item[1], font=ctk.CTkFont(size=11, weight="bold"), text_color="gray").pack(anchor="w", padx=15, pady=(20, 5))
            else:
                k, v, icon = item
                btn = ctk.CTkButton(self.nav_frame, text=f"{icon}  {v}", fg_color="transparent", anchor="w", height=48, corner_radius=10, font=ctk.CTkFont(size=14, weight="bold"), hover_color=CARD_BG, command=lambda x=k: self.show_view(x))
                btn.pack(padx=15, pady=3, fill="x")
                self.nav_btns[k] = btn

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(1, weight=1)
        
        self.cont = ctk.CTkFrame(self, fg_color=BG_COLOR, corner_radius=20, border_width=0)
        self.cont.grid(row=0, column=1, sticky="nsew", padx=30, pady=30) 
        self.cont.grid_columnconfigure(0, weight=1)
        self.cont.grid_rowconfigure(0, weight=1)

        self.view_classes = {
            "scan": ScannerView, "fw": FirewallView, "ident": IdentityView,
            "mail": EmailShieldView, "vault": VaultView, "pass": PasswordVaultView,
            "home": SmartHomeView, "hard": HardeningView, "vm": VMGuardView,
            "ghost": GhostModeView, "start": StartupView, "shred": ShredderView,
            "game": GameModeView, "privacy": PrivacyShieldView, "ransom": AntiRansomView,
            "chips": HIPSView, "web": WebDeviceView, "vuln": VulnerabilityView, "container": SecureContainerView,
            "repair": WindowsRepairView, "clean": PrivacyCleanerView, "sandbox": SandboxView,
            "netstat": NetStatView, "perf": PerformanceView, "update": UpdaterView, "driver": DriverUpdaterView,
            "realtime": RealtimeShieldView, "wifi": WiFiAuditorView,
            "sec_dash": SecurityDashboardView, "priv_dash": PrivacyDashboardView, "perf_dash": PerformanceDashboardView
        }
        
        # Diccionario de vistas vacías (Lazy Loading)
        self.views = {}
        
        self.current_view = None
        self.show_view("scan")
        self.protocol("WM_DELETE_WINDOW", self.hide_app)
        
        # Lanzamiento Escalonado de Motores Secundarios para evitar congelar el inicio
        self.after(500, self.start_realtime_guard)
        self.after(1500, self.start_hips_monitor)
        self.after(2500, self.start_web_device_shields)
        self.after(3500, self._init_sandbox)
        self.after(4500, self.start_net_monitor)
        self.after(5000, self._init_privacy_cleaner)
        self.after(6000, self.start_api_server)

    def start_api_server(self):
        """Inicia el servidor FastAPI en un hilo paralelo para no congelar la UI."""
        def run_api():
            try:
                import uvicorn
                # Importamos dinámicamente para que PyInstaller lo detecte
                from main import app as fastapi_app
                config = uvicorn.Config(fastapi_app, host="0.0.0.0", port=8000, log_level="error")
                server = uvicorn.Server(config)
                server.run()
            except Exception as e:
                print(f"Error iniciando API: {e}")

        threading.Thread(target=run_api, daemon=True).start()

    def _init_sandbox(self):
        try:
            from sandbox import Sandbox
            self.sandbox = Sandbox(self._on_sandbox_alert)
        except Exception as e: print(f"Sandbox Error: {e}")

    def _init_privacy_cleaner(self):
        try:
            from privacy_cleaner import PrivacyCleaner
            self.privacy_cleaner = PrivacyCleaner()
        except: pass

    def _on_sandbox_alert(self, title, desc):
        self.show_toast(f"📦 SANDBOX: {title}", desc)

    def start_net_monitor(self):
        """Inicia el motor de NetStat en segundo plano."""
        # Se actualizará cada vez que se abra la vista para ahorrar CPU
        pass

    def start_web_device_shields(self):
        """Inicia los motores de protección web y periféricos."""
        from web_shield import WebShield
        from device_control import DeviceControl
        self.web_shield = WebShield(self._on_web_alert)
        self.device_control = DeviceControl(self._on_device_alert)
        self.device_control.start()

    def _on_web_alert(self, title, desc):
        self.show_toast(f"🌐 WEB: {title}", desc)

    def _on_device_alert(self, title, desc, drive):
        self.show_toast(f"🔌 USB: {title}", desc, is_danger=True)

    def start_hips_monitor(self):
        """Inicia el motor de detección de comportamiento intrusivo."""
        try:
            print("DEBUG: Inside start_hips_monitor")
            from hips import HIPSMon
            self.hips = HIPSMon(self._on_hips_alert)
            self.hips.start()
            print("DEBUG: HIPS Monitor started successfully")
        except Exception as e:
            print(f"DEBUG: HIPS Startup Failed: {e}")
            import traceback
            traceback.print_exc()

    def _on_hips_alert(self, title, desc, pid, exe_path=None):
        """Callback para alertas de HIPS."""
        # Verificar si el path está en exclusiones o bloqueados
        if exe_path:
            if exe_path in self.exclusions:
                return # Permitido permanentemente
            if hasattr(self, 'blocked_paths') and exe_path in self.blocked_paths:
                # Bloqueo automático si ya estaba marcado como bloqueado
                try:
                    import psutil
                    psutil.Process(pid).kill()
                except: pass
                return

        self.show_toast(f"🎯 HIPS: {title}", desc, is_danger=True)
        # Lazy initialization for HIPS alert logging
        if 'hips' not in self.views:
            from gui_views import HIPSView
            self.views['hips'] = HIPSView(self.cont)
            
        self.views['hips'].add_alert(title, desc, pid, exe_path)

    def start_clipboard_guard(self):
        """Inicia el motor de prevención de fuga de datos (DLP) para el portapapeles."""
        from privacy_guard import ClipboardGuard
        self.cg = ClipboardGuard(self._on_clipboard_alert)
        self.cg.start()

    def _on_clipboard_alert(self, type_found, snippet):
        """Callback que se dispara cuando se detecta información sensible."""
        self.show_toast("🛡️ PROTECCIÓN DE PRIVACIDAD", f"Información sensible ({type_found}) detectada en el portapapeles: {snippet}", is_danger=True)

    def toggle_realtime(self):
        """Conmutador global para el escudo residente."""
        self.realtime_enabled = not self.realtime_enabled
        status = "ACTIVADA" if self.realtime_enabled else "DESACTIVADA"
        self.show_toast("🛡️ PROTECCIÓN EN TIEMPO REAL", f"La vigilancia IA ha sido {status}.", is_danger=not self.realtime_enabled)

    def start_realtime_guard(self):
        """Demonio que reside en RAM observando carpetas críticas (Descargas, Escritorio, Documentos)."""
        self.watch_paths = [
            os.path.join(os.path.expanduser("~"), "Downloads"),
            os.path.join(os.path.expanduser("~"), "Desktop"),
            os.path.join(os.path.expanduser("~"), "Documents")
        ]
        self.known_files = {} # Dict: path -> set of filenames
        for p in self.watch_paths:
            if os.path.exists(p):
                try: self.known_files[p] = set(os.listdir(p))
                except: self.known_files[p] = set()
                
        import threading
        threading.Thread(target=self._guard_daemon, daemon=True).start()

    def _guard_daemon(self):
        import asyncio, time, os, shutil
        from scanner import scan_file, check_vt_cloud
        from gui_components import QUARANTINE_DIR
        
        try:
            from watchdog.observers import Observer
            from watchdog.events import FileSystemEventHandler
        except ImportError:
            # Fallback for systems strictly lacking watchdog library
            while True: time.sleep(100)
            
        class RealTimeShieldHandler(FileSystemEventHandler):
            def __init__(self, app_instance):
                self.app = app_instance
                self.loop = asyncio.new_event_loop()
                
            def check_file(self, full_path):
                if not getattr(self.app, 'realtime_enabled', False): return
                nf = os.path.basename(full_path)
                
                # Exclusiones
                skip = False
                if hasattr(self.app, 'exclusions'):
                    for ex in self.app.exclusions:
                        if ex and ex in full_path: skip = True
                if skip: return
                
                try:
                    time.sleep(1.0) # Esperar a que el archivo termine de copiar (I/O Flush)
                    if not os.path.isfile(full_path): return
                    
                    with open(full_path, 'rb') as f:
                        content = f.read()
                    
                    # Ejecutar en hilo asíncrono aislado y volátil para evitar el Error Event Loop
                    res = asyncio.run(scan_file(content, nf))
                    score = res['threatScore']
                    
                    is_malicious = score >= 50
                    if score >= 30:
                        vt = asyncio.run(check_vt_cloud(res['hash']))
                        if vt.get('found') and vt.get('malicious', 0) > 0:
                            score = max(score, 80)
                            is_malicious = True
                    
                    if is_malicious:
                        if not os.path.exists(QUARANTINE_DIR): os.makedirs(QUARANTINE_DIR)
                        dest = os.path.join(QUARANTINE_DIR, nf)
                        try:
                            shutil.move(full_path, dest)
                            self.app.show_toast("☢️ AMENAZA DESTRUIDA", f"'{nf[:15]}...' fue arrojado a la Cuarentena por la IA.", is_danger=True)
                        except:
                            self.app.show_toast("⚠️ ERROR AL AISLAR", f"El virus '{nf[:15]}' se está ejecutando, intente cerrar el programa.", is_danger=True)
                    elif score >= 30:
                        self.app.show_toast("🟠 Archivo Sospechoso", f"'{nf[:15]}...' detectado con riesgo evaluado ({score}%).", is_danger=False)
                except: pass

            def on_created(self, event):
                if not event.is_directory: self.check_file(event.src_path)
                
            def on_modified(self, event):
                if not event.is_directory: self.check_file(event.src_path)

        # Usar el OS Event Hooker Nativo (0% CPU impact idle)
        observer = Observer()
        handler = RealTimeShieldHandler(self)
        
        for p in self.watch_paths:
            if os.path.exists(p):
                observer.schedule(handler, path=p, recursive=False)
                
        observer.start()
        
        # Mantener el Daemon Thread vivo con 0% CPU
        while getattr(self, 'realtime_enabled', True):
            time.sleep(2)
            
        observer.stop()
        observer.join()
            
    def show_toast(self, title, message, is_danger=False):
        """Notificación Toast Estilo Windows 11 asintótica."""
        self.after(0, lambda: self._draw_toast(title, message, is_danger))
        
    def _draw_toast(self, title, message, is_danger):
        toast = ctk.CTkToplevel(self)
        toast.overrideredirect(True) # Quitar barra superior fea de Windows
        toast.attributes("-topmost", True)
        
        # Calcular borde inferior derecho de la pantalla
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        toast.geometry(f"360x100+{sw-380}+{sh-155}")
        
        c = DANGER_COLOR if is_danger else SUCCESS_COLOR
        f = ctk.CTkFrame(toast, fg_color="#1e293b", corner_radius=10, border_color=c, border_width=2)
        f.pack(fill="both", expand=True)
        ctk.CTkLabel(f, text=title, font=ctk.CTkFont(weight="bold", size=14), text_color=c).pack(pady=(12,0), anchor="w", padx=15)
        ctk.CTkLabel(f, text=message, font=ctk.CTkFont(size=12), text_color="white", wraplength=310, justify="left").pack(anchor="w", padx=15, pady=2)
        
        # Desaparecer animado a los 5 segundos
        self.after(5000, toast.destroy)

    def show_view(self, view_id):
        """
        Alterna y carga de forma diferida (Lazy Loading) el contenedor central.
        Maneja tanto las vistas principales (nav_btns) como las vistas hijas (grid tiles).
        """
        # Ocultamos la vista actual sin destruirla
        if hasattr(self, 'current_view') and self.current_view and self.current_view in self.views:
            # CustomTkinter usa grid o pack, si falló en mostrar porque venía de antes lo forceamos
            try:
                self.views[self.current_view].pack_forget()
                self.views[self.current_view].grid_forget()
            except: pass
            
        # Refrescamos botones de navegacion visualmente
        for v_id, btn in self.nav_btns.items():
            btn.configure(fg_color="#10b981" if v_id == view_id else "transparent", 
                         text_color="black" if v_id == view_id else "white")
            
        # Carga Diferida (Lazy Loading): Solo inicializar módulo pesado si el usuario realmente le da click.
        if view_id not in self.views and view_id in self.view_classes:
            try:
                # El GameModeView requería un botón que ya no existe en el sidebar, le pasamos None
                if view_id == "game": self.views[view_id] = self.view_classes[view_id](self.cont, None)
                else: self.views[view_id] = self.view_classes[view_id](self.cont)
            except Exception as e:
                print(f"Error cargando vista {view_id}: {e}")
            
        if view_id in self.views:
            self.views[view_id].grid(row=0, column=0, sticky="nsew")
            self.current_view = view_id

    def hide_app(self):
        """
        Encargado de Ocultar GUI sin salir, y montar el ícono en la barra de tareas (Taskbar Tray Icon).
        """
        self.withdraw() # Minimizar a fondo la pantalla
        img = Image.new('RGB', (64, 64), (15, 23, 42)) # Crea algo parecido a tu fondo
        
        if not hasattr(self, 'dnd_enabled'): self.dnd_enabled = False
        if not hasattr(self, 'game_mode_enabled'): self.game_mode_enabled = False

        # Pystray requiere callbacks que acepten DOS argumentos (icon, item)
        def on_open(icon, item):
            icon.stop()
            self.after(0, self.deiconify)
            
        def on_suspend(icon, item):
            self.after(0, self.toggle_realtime)
            
        def on_config(icon, item):
            icon.stop()
            self.after(0, self.deiconify)
            self.after(100, lambda: self.show_view('sec_dash'))
            
        def on_dnd(icon, item):
            self.dnd_enabled = not self.dnd_enabled
            estado = "Activado" if self.dnd_enabled else "Desactivado"
            self.after(0, lambda: self.show_toast("🌙 Modo No Molestar", f"El modo sin notificaciones ha sido {estado}.", is_danger=False))
            
        def on_game(icon, item):
            self.game_mode_enabled = not self.game_mode_enabled
            estado = "Activado" if self.game_mode_enabled else "Desactivado"
            self.after(0, lambda: self.show_toast("🎮 Modo Juego", f"El modo de máximo rendimiento ha sido {estado}.", is_danger=False))
            
        def on_support(icon, item):
            import webbrowser
            webbrowser.open("https://github.com/")
            
        def on_about(icon, item):
            self.after(0, lambda: self.show_toast("ℹ️ Acerca de", "AI Total Security Premium\nVersión 2026.1.0\nMotor Activo", is_danger=False))

        def on_exit(icon, item):
            import os
            icon.stop()
            os._exit(0) # Forzar matar todos los hilos daemon de protección sin pasar por Tkinter loop
            
        # Corre en pystray el menú al clickear derecho en la bandeja inferior de windows
        self.tray_icon = pystray.Icon("AISuite", img, "AI Suite", pystray.Menu(
            pystray.MenuItem('AI Total Security Premium', lambda i, j: None, enabled=False),
            pystray.MenuItem('Abrir Interface Principal', on_open),
            pystray.MenuItem(lambda text: 'Reanudar protección' if not getattr(self, 'realtime_enabled', True) else 'Suspender protección', on_suspend),
            pystray.MenuItem('Configuración', on_config),
            pystray.MenuItem(lambda text: 'Deshabilitar el Modo No Molestar' if getattr(self, 'dnd_enabled', False) else 'Habilitar el Modo No Molestar', on_dnd),
            pystray.MenuItem(lambda text: 'Deshabilitar el Modo Juego' if getattr(self, 'game_mode_enabled', False) else 'Habilitar el Modo Juego', on_game),
            pystray.MenuItem('Atención al cliente', on_support),
            pystray.MenuItem('Acerca de', on_about),
            pystray.MenuItem('Salir', on_exit)
        ))
        self.tray_icon.run_detached()

if __name__ == "__main__": 
    # Lanzador inicial
    app = AntivirusApp() 
    app.mainloop() # Entrar de lleno al Ciclo de vida y Renderizado UI de Aplicación de Escritorio
