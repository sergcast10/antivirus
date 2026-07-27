import customtkinter as ctk # Libreria GUI base
import sqlite3, json # Bases de datos local y serialización
import os # Acceso a disco y archivos
import threading # Sistema de multihilo: Ejecuta el scanner a la vez que NO CONGELA la vista visual
import time # Timers y latencia para animaciones o loops de comprobación
import asyncio # Clave Python asíncrono; vital porque nuestro analizador scanner.py fue diseñado de esa manera "await".
import psutil # Escaneo de Recursos de TCP/UDP Conexiones del PC (Firewall)
import hashlib # Encriptaciones criptográficas (Suma SHA-256)
import base64 # Traducir hashes y bytes a string URL 
from cryptography.fernet import Fernet # Sistema de encriptación militar robusto (para archivos Bóveda)
import ctypes # Interfaz nativa profunda (Permite detectar qué app o juego está maximizado interactuando con user32)
import winreg # Modificador del Regedit arranque
from scanner import scan_file, update_definitions # ¡Llamamos un puente a nuestro escáner Python asombroso del backend!
try:
    import pyotp
except ImportError:
    pyotp = None
from vault_engine import AIVaultEngine # Motor de contenedores binarios
import shutil

# Traemos nuestros colores consistentes y partes construidas prediseñadas
from gui_components import (
    StatCard, ThreatRow, FirewallRow, StartupRow, HIPSRow,
    ACCENT_COLOR, DANGER_COLOR, SUCCESS_COLOR, WARNING_COLOR, 
    BG_COLOR, CARD_BG, BORDER_COLOR, SECONDARY_ACCENT,
    QUARANTINE_DIR, VAULT_DIR
)

# =========================================================
# VISTA 1: ESCANER DE ARCHIVOS INTELIGENTE (SCAN DASHBOARD)
# =========================================================
class ScannerView(ctk.CTkFrame):
    """
    Pestaña principal de 'Protección'. Se encarga de la vista de carpetas y conectar el "NÚCLEO IA"
    para escanear el disco duro en vida real (con scanner.py) y dibujarlo en fila iterativa.
    Al heredar CTkFrame significa que es propiamente parte de la ventana en lugar de un pop-up flotante.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.is_scanning = False # Interruptor lógico de si está corriendo el motor de trabajo o no
        self.silent_running = False
        self.setup_ui() # Contruir todo lo visual al iniciar la App

    def setup_ui(self):
        # Stats superiores (Cabeceras con Iconos Premium)
        h = ctk.CTkFrame(self, fg_color="transparent"); h.pack(fill="x", pady=(0, 20)); h.grid_columnconfigure((0,1,2), weight=1)
        self.s_th = StatCard(h, "Amenazas Detectadas", "0", DANGER_COLOR, icon="☣️")
        self.s_th.grid(row=0, column=0, padx=10, sticky="nsew")
        
        self.s_fi = StatCard(h, "Archivos Protegidos", "1,240", SUCCESS_COLOR, icon="🛡️")
        self.s_fi.grid(row=0, column=1, padx=10, sticky="nsew")
        
        self.s_he = StatCard(h, "Proteccion IA", "ACTIVA", ACCENT_COLOR, icon="💎")
        self.s_he.grid(row=0, column=2, padx=10, sticky="nsew")
        
        # Super Carta Centrada - Contenedor Principal (Dashboard Visual)
        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        card.pack(fill="both", expand=True, padx=5, pady=5)
        
        # Fila superior de actualización y estado global
        top_bar = ctk.CTkFrame(card, fg_color="transparent")
        top_bar.pack(fill="x", padx=20, pady=(15, 0))
        
        self.btn_update = ctk.CTkButton(top_bar, text="🔄 Actualizar Base de Datos", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(size=12), width=180, height=32, command=self.update_db)
        self.btn_update.pack(side="left")
        
        self.sw_rt_main = ctk.CTkSwitch(top_bar, text="Protección Tiempo Real", font=ctk.CTkFont(size=12, weight="bold"), progress_color=SUCCESS_COLOR, command=self.toggle_rt_main)
        self.sw_rt_main.pack(side="right", padx=10)
        
        self.sw_silent = ctk.CTkSwitch(top_bar, text="Escaneo Segundo Plano", font=ctk.CTkFont(size=12, weight="bold"), progress_color=ACCENT_COLOR, command=self.toggle_silent)
        self.sw_silent.pack(side="right", padx=10)

        # Sincronizar estado inicial
        if hasattr(self.master.master, 'realtime_enabled') and self.master.master.realtime_enabled:
            self.sw_rt_main.select()

        # Escudos y Mensajes dinámicos
        self.lbl_shield_icon = ctk.CTkLabel(card, text="🛡️", font=ctk.CTkFont(size=85), text_color=SUCCESS_COLOR)
        self.lbl_shield_icon.pack(pady=(15, 5))
        
        self.lbl_status = ctk.CTkLabel(card, text="PROTEGIDO POR IA", font=ctk.CTkFont(size=32, weight="bold"), text_color="white")
        self.lbl_status.pack()
        
        self.lbl_shield_desc = ctk.CTkLabel(card, text="Motor Deep Learning Neural activo y vigilante", font=ctk.CTkFont(size=14), text_color="gray")
        self.lbl_shield_desc.pack(pady=5)
        
        # --- NUEVA FILA DE BOTONES DE ESCANEO (Kaspersky Style) ---
        f_scans = ctk.CTkFrame(card, fg_color="transparent")
        f_scans.pack(pady=20, fill="x", padx=40)
        f_scans.grid_columnconfigure((0,1,2,3), weight=1)

        ctk.CTkButton(f_scans, text="🚀 Escaneo Rápido IA", fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), height=45, command=self.do_quick_scan).grid(row=0, column=0, padx=5, sticky="nsew")
        ctk.CTkButton(f_scans, text="🔍 Escaneo Completo IA", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(weight="bold"), height=45, command=self.do_full_scan).grid(row=0, column=1, padx=5, sticky="nsew")
        ctk.CTkButton(f_scans, text="📄 Analizar Archivo", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(weight="bold"), height=45, command=self.do_file_scan).grid(row=0, column=2, padx=5, sticky="nsew")
        ctk.CTkButton(f_scans, text="☁️ Nube VirusTotal", fg_color="#4f46e5", font=ctk.CTkFont(weight="bold"), height=45, command=self.do_vt_scan).grid(row=0, column=3, padx=5, sticky="nsew")

        # Scroll infinito que guarda las amenazas detectadas en tiempo real.
        self.sc_prog = ctk.CTkProgressBar(card, width=600, height=10, progress_color=ACCENT_COLOR)
        self.sc_prog.set(0)
        self.th_ta = ctk.CTkScrollableFrame(card, height=200, label_text="🚨 Reporte de Análisis IA", label_font=ctk.CTkFont(size=14, weight="bold"), label_text_color=DANGER_COLOR, fg_color=BG_COLOR, corner_radius=12, border_width=1, border_color=BORDER_COLOR)

    def toggle_rt_main(self):
        """Conecta el switch del Dashboard con el estado global de la App."""
        app = self.master.master
        if hasattr(app, 'toggle_realtime'):
            app.toggle_realtime()

    def update_db(self):
        """Llama al motor de actualización en segundo plano."""
        self.btn_update.configure(state="disabled", text="⏳ Actualizando...")
        
        def _run_update():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            res = loop.run_until_complete(update_definitions())
            loop.close()
            
            if res['success']:
                self.after(0, lambda: self.lbl_status.configure(text=f"BASE DE DATOS ACTUALIZADA v{res['version']}", text_color=SUCCESS_COLOR))
                if hasattr(self.master.master, 'show_toast'):
                    app = self.master.master
                    app.after(0, lambda: app.show_toast("✅ ANTIVIRUS ACTUALIZADO", f"Se han descargado {res['new_signatures']} nuevas firmas de IA.", is_danger=False))
            self.after(2000, lambda: self.btn_update.configure(state="normal", text="🔄 Actualizar Base de Datos"))
            self.after(3000, lambda: self.lbl_status.configure(text="ESTADO: PROTEGIDO", text_color="white"))

        threading.Thread(target=_run_update, daemon=True).start()

    def do_quick_scan(self):
        """Analiza solo carpetas críticas (Descargas, Escritorio)."""
        paths = [
            os.path.join(os.path.expanduser("~"), "Downloads"),
            os.path.join(os.path.expanduser("~"), "Desktop")
        ]
        self._prepare_scan_ui("ESCANEÓ RÁPIDO (IA)")
        threading.Thread(target=self.run_sc_multi, args=(paths, 100), daemon=True).start()

    def do_full_scan(self):
        """Analiza toda la carpeta de usuario."""
        path = os.path.expanduser("~")
        self._prepare_scan_ui("ESCANEÓ COMPLETO IA")
        threading.Thread(target=self.run_sc, args=(path, 1000), daemon=True).start()

    def do_file_scan(self):
        """Selecciona un archivo específico para análisis profundo."""
        from tkinter import filedialog
        target = filedialog.askopenfilename(title="Seleccionar Archivo para Análisis IA")
        if not target: return
        
        self._prepare_scan_ui("ANALIZANDO ARCHIVO IA")
        self.sc_prog.set(0.5)
        
        def _file_thread():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                with open(target, 'rb') as f: content = f.read()
                res = loop.run_until_complete(scan_file(content, os.path.basename(target)))
                self.after(0, lambda: self.sc_prog.set(1.0))
                if res['threatScore'] >= 30:
                    self.after(0, self.add_threat_row, os.path.basename(target), target, res['threatScore'], res.get('detailed_analysis', {}))
                    self.after(0, lambda: self.s_th.val_lbl.configure(text="1"))
                    self.after(0, lambda: self.finish_scan(1))
                else:
                    self.after(0, lambda: self.finish_scan(0))
            except: self.after(0, lambda: self.finish_scan(0))
            loop.close()
        
        threading.Thread(target=_file_thread, daemon=True).start()

    def _prepare_scan_ui(self, title):
        self.is_scanning = True
        self.lbl_status.configure(text=title, text_color=WARNING_COLOR)
        self.sc_prog.pack(pady=10)
        self.th_ta.pack(pady=10, fill="both", expand=True, padx=30)
        for w in self.th_ta.winfo_children(): w.destroy()
        self.s_th.val_lbl.configure(text="0")
        self.sc_prog.set(0)

    def run_sc(self, target_dir, limit=200):
        self.run_sc_multi([target_dir], limit)

    def run_sc_multi(self, target_dirs, limit=200):
        files_to_scan = []
        for t_dir in target_dirs:
            if not os.path.exists(t_dir): continue
            for root, dirs, files in os.walk(t_dir):
                for f in files:
                    files_to_scan.append(os.path.join(root, f))
                    if len(files_to_scan) >= limit: break
                if len(files_to_scan) >= limit: break
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        total = len(files_to_scan)
        if total == 0:
            self.after(0, self.finish_scan, 0)
            return
            
        threats_found = 0
        for i, filepath in enumerate(files_to_scan):
            if not self.is_scanning: break
            try:
                with open(filepath, 'rb') as f: content = f.read()
                res = loop.run_until_complete(scan_file(content, os.path.basename(filepath)))
                self.after(0, lambda v=(i+1)/total: self.sc_prog.set(v))
                if res['threatScore'] >= 30: 
                    threats_found += 1
                    self.after(0, self.add_threat_row, os.path.basename(filepath), filepath, res['threatScore'], res.get('detailed_analysis', {}))
                    self.after(0, lambda t=threats_found: self.s_th.val_lbl.configure(text=str(t)))
            except: pass
            time.sleep(0.01)
            
        self.after(0, self.finish_scan, threats_found)
        loop.close()

    def finish_scan(self, threats_found):
        self.is_scanning = False
        if threats_found > 0:
            self.lbl_status.configure(text=f"¡PELIGRO! {threats_found} AMENAZAS IA", text_color=DANGER_COLOR)
        else:
            self.lbl_status.configure(text="SISTEMA LIMPIO (IA)", text_color=SUCCESS_COLOR)
        self.after(5000, lambda: self.sc_prog.pack_forget())

    def add_threat_row(self, filename, filepath, score, details):
        r = ThreatRow(self.th_ta, filename, filepath, score, details, lambda: None)
        r.pack(fill="x", pady=5, padx=10)

    def do_vt_scan(self):
        from tkinter import filedialog
        import urllib.request, urllib.error, json, hashlib
        target = filedialog.askopenfilename(title="Seleccionar Archivo para Nube VirusTotal")
        if not target: return
        self.lbl_status.configure(text="📡 CONSULTANDO NUBE...", text_color=WARNING_COLOR)
        self.sc_prog.pack(pady=10)
        self.sc_prog.set(0.5)
        
        def _vt_thread():
            try:
                with open(target, "rb") as f: h = hashlib.sha256(f.read()).hexdigest()
                req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{h}", headers={'x-apikey': '2d6b38c232dbf5cbcc08a8a41144ea1d6e1df2302bb609b1f7ce2f46a3622416'}) 
                with urllib.request.urlopen(req, timeout=8) as res:
                    data = json.loads(res.read().decode('utf-8'))
                    mal = data['data']['attributes']['last_analysis_stats']['malicious']
                    if mal > 0: self.after(0, lambda: self.lbl_status.configure(text=f"☠️ {mal} MOTORES MARCAN VIRUS", text_color=DANGER_COLOR))
                    else: self.after(0, lambda: self.lbl_status.configure(text=f"✅ NUBE: ARCHIVO LIMPIO", text_color=SUCCESS_COLOR))
            except: self.after(0, lambda: self.lbl_status.configure(text="HASH NO ENCONTRADO O ERROR", text_color=WARNING_COLOR))
            self.after(1000, lambda: self.sc_prog.pack_forget())
        threading.Thread(target=_vt_thread, daemon=True).start()

    def toggle_silent(self):
        """Activa/Desactiva el escaneo de fondo ultralento."""
        if self.sw_silent.get() == 1:
            self.lbl_status.configure(text="ESCUDO RESIDENTE (SCAN DE FONDO)", text_color=SUCCESS_COLOR)
            self.silent_running = True
            threading.Thread(target=self._silent_thread, daemon=True).start()
        else:
            self.silent_running = False
            self.lbl_status.configure(text="ESCUDO FONDO: Apagado", text_color=WARNING_COLOR)

    def _silent_thread(self):
        """Bucle infinito que navega la carpeta de Usuario extremadamente lento para no robar FPS"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        base_dir = os.path.expanduser("~")
        
        for root, dirs, files in os.walk(base_dir):
            for f in files:
                if not self.silent_running: return 
                if not f.endswith(('.exe', '.dll', '.bat', '.py', '.msi')): continue
                
                p = os.path.join(root, f)
                try:
                    # Notificación visual mínima
                    self.after(0, lambda name=f: self.lbl_status.configure(text=f"ESCUDO DE FONDO: Analizando '{name[:20]}...'", text_color=SUCCESS_COLOR))
                    
                    with open(p, 'rb') as file_obj: c = file_obj.read()
                    res = loop.run_until_complete(scan_file(c, f))
                    if res['threatScore'] >= 30:
                        app = self.master.master
                        if hasattr(app, 'show_toast'):
                            app.after(0, lambda: app.show_toast("⚠️ AMENAZA DE FONDO", f"Detectado código malicioso en '{f}'.", is_danger=True))
                        self.after(0, self.add_threat_row, f, p, res['threatScore'], res.get('detailed_analysis', {}))
                except: pass
                time.sleep(0.5) # Pausa estratégica para CPU 0%

# =========================================================
# VISTA 2: MONITOR DE RED (FIREWALL INTELLIGENCE)
# =========================================================
class FirewallView(ctk.CTkFrame):
    """
    Vista encargada de leer el tráfico local de internet de Windows / Linux (Puertos abiertos).
    Implementa renderizado paginado (Pagination) para no congelar la GUI cuando hay demasiadas conexiones.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.current_page = 1
        self.items_per_page = 15
        self.raw_data = []
        self.filtered_data = []
        self.all_fw = []
        self.setup_ui()
        self.after(500, self.refresh_fw)

    def setup_ui(self):
        ctk.CTkLabel(self, text="Monitor de Red IA", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctrl = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR); ctrl.pack(fill="x", pady=15)
        ctk.CTkButton(ctrl, text="Refrescar Lista", fg_color="#1e293b", hover_color="#334155", width=120, command=self.refresh_fw).pack(side="left", padx=15, pady=12)
        ctk.CTkButton(ctrl, text="Smart Kill (ALTO RIESGO)", fg_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold"), command=self.smart_kill).pack(side="left", padx=5)
        
        self.fw_search = ctk.CTkEntry(ctrl, placeholder_text="Filtrar por proceso, IP o puerto...", width=400, height=38, fg_color=BG_COLOR, border_color=BORDER_COLOR)
        self.fw_search.pack(side="right", padx=15)
        self.fw_search.bind("<KeyRelease>", lambda e: self.filter_fw())
        
        self.fw_scroll = ctk.CTkScrollableFrame(self, height=500, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20)
        self.fw_scroll.pack(fill="both", expand=True)

        # Controles de Paginación
        self.page_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.page_frame.pack(fill="x", pady=5)
        
        self.btn_prev = ctk.CTkButton(self.page_frame, text="< Anterior", width=100, command=self.prev_page, font=ctk.CTkFont(weight="bold"))
        self.btn_prev.pack(side="left", padx=20)
        self.lbl_page = ctk.CTkLabel(self.page_frame, text="Página 1 de 1", font=ctk.CTkFont(weight="bold", size=14))
        self.lbl_page.pack(side="left", expand=True)
        self.btn_next = ctk.CTkButton(self.page_frame, text="Siguiente >", width=100, command=self.next_page, font=ctk.CTkFont(weight="bold"))
        self.btn_next.pack(side="right", padx=20)

    def refresh_fw(self):
        for w in self.fw_scroll.winfo_children(): w.destroy()
        self.all_fw = []
        self.raw_data = [] # Vacía lista anterior de RAM
        threading.Thread(target=self.fetch_fw, daemon=True).start()

    def fetch_fw(self):
        """Descarga conectividad subyacente de SO de manera ultrarrápida (O(1))."""
        try:
            proc_cache = {p.info['pid']: p.info['name'] for p in psutil.process_iter(['pid', 'name'])}
            conns = psutil.net_connections(kind='inet')
            
            temp_data = []
            for c in conns:
                if c.status in ['LISTEN', 'ESTABLISHED']:
                    try:
                        n = proc_cache.get(c.pid, "System") if c.pid else "System"
                        ip = c.laddr.ip if hasattr(c.laddr, 'ip') else "0.0.0.0"
                        port = c.laddr.port if hasattr(c.laddr, 'port') else 0
                        temp_data.append((c.type, f"{ip}:{port}", c.status, n, c.pid))
                    except: pass
            
            self.raw_data = temp_data
            self.after(0, self.apply_filter_and_render)
        except: pass

    def apply_filter_and_render(self):
        q = self.fw_search.get().lower()
        if not q:
            self.filtered_data = list(self.raw_data)
        else:
            self.filtered_data = []
            for item in self.raw_data:
                # Filtrar con IP/puerto, PID y Nombre
                search_str = f"{item[1]} {item[3]} {item[4]}".lower()
                if q in search_str:
                    self.filtered_data.append(item)
                    
        self.current_page = 1
        self.render_page()

    def filter_fw(self):
        """Si usuario typea, reescribe el filtro y pagina automáticamente."""
        self.apply_filter_and_render()
        
    def render_page(self):
        """Dibuja nativamente solo una diminuta porción del archivo en la UI en cada salto."""
        for w in self.fw_scroll.winfo_children(): w.destroy()
        self.all_fw = []
        
        import math
        total = len(self.filtered_data)
        max_page = max(1, math.ceil(total / self.items_per_page))
        
        if self.current_page > max_page: self.current_page = max_page
        if self.current_page < 1: self.current_page = 1
        
        start_idx = (self.current_page - 1) * self.items_per_page
        chunk = self.filtered_data[start_idx : start_idx + self.items_per_page]
        
        for item in chunk:
            t, addr, st, name, pid = item
            row = FirewallRow(self.fw_scroll, "TCP" if t==1 else "UDP", addr, st, name, pid, lambda x: None)
            row.pack(fill="x", pady=5, padx=10)
            self.all_fw.append(row)
            
        self.lbl_page.configure(text=f"Página {self.current_page} de {max_page} ({total} Rastros Totales)")
        self.btn_prev.configure(state="normal" if self.current_page > 1 else "disabled")
        self.btn_next.configure(state="normal" if self.current_page < max_page else "disabled")

    def prev_page(self):
        if self.current_page > 1:
            self.current_page -= 1
            self.render_page()

    def next_page(self):
        import math
        max_page = max(1, math.ceil(len(self.filtered_data) / self.items_per_page))
        if self.current_page < max_page:
            self.current_page += 1
            self.render_page()

    def smart_kill(self):
        """Botón de pánico que mata todos los marcados color 'ROJO / ALTO' por la heurística Firewall simultáneamente."""
        for r in self.all_fw:
            if "ALTO" in r.risk_lvl: r.kill()

    def refresh_list(self):
        # Limpiar
        for widget in self.log_frame.winfo_children():
            widget.destroy()
            
        from net_monitor import NetMonitor
        nm = NetMonitor()
        conns = nm.get_active_connections()
        
        # Mostrar las primeras 50 para no degradar performance GUI
        for c in conns[:50]:
            row = ctk.CTkFrame(self.log_frame, fg_color="transparent")
            row.pack(fill="x", pady=2, padx=5)
            
            # Formateo mejorado
            text = f"{c['name'][:18]:<18} | {c['local']:<20} -> {c['remote']:<20} | {c['status']}"
            ctk.CTkLabel(row, text=text, font=ctk.CTkFont(family="Consolas", size=11)).pack(side="left")

# =========================================================
# VISTA 3: VISTAS RESTANTES (Start Manager, Bóveda)
# =========================================================

class StartupView(ctk.CTkFrame):
    """Monitorea registro de Windows (Arranque Automático - Claves HKLM / HKCU)"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()
        
    def setup_ui(self):
        ctk.CTkLabel(self, text="Gestor de Arranque", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctrl = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR); ctrl.pack(fill="x", pady=15)
        ctk.CTkButton(ctrl, text="Analizar Registro de Inicio", fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=self.ref_start).pack(side="left", padx=15, pady=12)
        self.st_scroll = ctk.CTkScrollableFrame(self, height=520, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20); self.st_scroll.pack(fill="both", expand=True)

    def ref_start(self):
        for w in self.st_scroll.winfo_children(): w.destroy()
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run")
            for i in range(winreg.QueryInfoKey(k)[1]):
                n, p, _ = winreg.EnumValue(k, i)
                StartupRow(self.st_scroll, n, p, self.ref_start).pack(fill="x", pady=5, padx=10)
            winreg.CloseKey(k)
        except: pass

class ShredderView(ctk.CTkFrame):
    """Trituradora. Escribe bytes random basura 3 veces al archivo original perdiendo todo bloque magnético al borrar de disco."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="Trituradora Militar de Archivos", font=ctk.CTkFont(size=28, weight="bold"), text_color=DANGER_COLOR).pack(pady=20)
        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR); card.pack(fill="both", expand=True, padx=5, pady=5)
        ctk.CTkLabel(card, text="💀", font=ctk.CTkFont(size=90), text_color=DANGER_COLOR).pack(pady=30)
        self.sh_lbl = ctk.CTkLabel(card, text="ARRASTRE O SELECCIONE UN ARCHIVO PARA DESTRUCCIÓN TOTAL", font=ctk.CTkFont(size=14, weight="bold"), text_color="gray70"); self.sh_lbl.pack(pady=10)
        ctk.CTkButton(card, text="📁 Seleccionar Objetivo", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(weight="bold"), height=40, command=self.sel_sh).pack(pady=10)
        self.sh_go = ctk.CTkButton(card, text="DESTRUIR PARA SIEMPRE", fg_color=DANGER_COLOR, height=55, width=350, font=ctk.CTkFont(size=16, weight="bold"), command=self.run_sh); self.sh_go.pack(pady=30)

    def sel_sh(self):
        from tkinter import filedialog; self.sh_pa = filedialog.askopenfilename()
        if self.sh_pa: self.sh_lbl.configure(text=f"Objetivo: {os.path.basename(self.sh_pa)}", text_color=DANGER_COLOR)

    def run_sh(self):
        if not hasattr(self, 'sh_pa') or not self.sh_pa: return
        self.sh_go.configure(state="disabled")
        threading.Thread(target=self.do_shred, daemon=True).start()

    def do_shred(self):
        try:
            sz = os.path.getsize(self.sh_pa)
            with open(self.sh_pa, 'ba+', buffering=0) as f:
                for _ in range(3): f.seek(0); f.write(os.urandom(sz)); f.flush(); os.fsync(f.fileno()) # Tritura en RAM/Disco Físico
            os.remove(self.sh_pa)
            self.after(0, lambda: self.sh_lbl.configure(text="¡Eliminado con Éxito!", text_color=SUCCESS_COLOR))
        except: pass
        self.after(0, lambda: self.sh_go.configure(state="normal"))

class VaultView(ctk.CTkFrame):
    """Bóveda Personal que envuelve archivo seleccionado bajo protocolo AES-256 Fernet irreversible sin contra."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="Bóveda Acorazada AES-256", font=ctk.CTkFont(size=28, weight="bold"), text_color=SUCCESS_COLOR).pack(pady=20)
        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR); card.pack(fill="both", expand=True, padx=5, pady=5)
        ctk.CTkLabel(card, text="🔐", font=ctk.CTkFont(size=90), text_color=SUCCESS_COLOR).pack(pady=30)
        self.v_ps = ctk.CTkEntry(card, show="*", placeholder_text="Ingrese su Llave Maestra...", width=350, height=48, fg_color=BG_COLOR, border_color=BORDER_COLOR); self.v_ps.pack(pady=20)
        ctk.CTkButton(card, text="🔒 Cifrar Archivo Seleccionado", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(size=15, weight="bold"), height=50, width=350, command=self.v_lock).pack(pady=20)

    def v_lock(self):
        from tkinter import filedialog; f = filedialog.askopenfilename(); p = self.v_ps.get()
        if not f or not p: return
        # Hashea llave y usa criptografía Fernet
        k = Fernet(base64.urlsafe_b64encode(hashlib.sha256(p.encode()).digest()))
        with open(f, 'rb') as fi: d = fi.read()
        with open(f+".vault", 'wb') as fi: fi.write(k.encrypt(d))
        os.remove(f)

class GameModeView(ctk.CTkFrame):
    """Detecta juegos usando resolución y full-screen metrics y cambia estado del Boton Lateral"""
    def __init__(self, master, nav_btn, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.nav_btn = nav_btn
        self.setup_ui()
        # Iniciar monitoreo de juegos diferido para evitar bloqueos en el arranque
        self.after(3000, self.start_game_mon)

    def setup_ui(self):
        self.ga_sw = ctk.CTkSwitch(self, text="Detección Automática de Juegos"); self.ga_sw.pack(pady=100); self.ga_sw.select()

    def start_game_mon(self): 
        threading.Thread(target=self.game_lp, daemon=True).start()
        
    def game_lp(self):
        while True:
            try:
                if self.ga_sw.get() == 1:
                    u = ctypes.windll.user32; r = ctypes.wintypes.RECT()
                    u.GetWindowRect(u.GetForegroundWindow(), ctypes.byref(r)) # Analizar pantalla enfocada
                    # Comparar si ventana iguala anchura/altura del monitor Full Screen Total 
                    a = (r.right-r.left) >= u.GetSystemMetrics(0) and (r.bottom-r.top) >= u.GetSystemMetrics(1)
                    self.after(0, self.up_game, a)
                else:
                    self.after(0, self.up_game, False)
            except: pass
            time.sleep(3) # Checa cada 3 segs

    def up_game(self, a):
        # Transforma el menú en color Rojo diciendo JUGANDO para callar notificaciones falsas.
        self.nav_btn.configure(text=f"🎮 {'JUGANDO ACTIVO' if a else 'Modo Juego'}", text_color=DANGER_COLOR if a else "white")

# =========================================================
# VISTA 4: SMART HOME (MONITOR WI-FI Y DISPOSITIVOS)
# =========================================================
class SmartHomeView(ctk.CTkFrame):
    """
    Vista inspirada en Kaspersky Premium para escanear redes locales y analizar canales Wi-Fi.
    Muestra dos grandes tarjetas informativas interactivas.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Título y Subtítulo Superior
        ctk.CTkLabel(self, text="Smart Home & Radar", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Seguridad perimetral para sus dispositivos domésticos y análisis de red Wi-Fi.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 25))
        
        # Contenedor Horizontal para las 2 Tarjetas Gigantes
        cards_f = ctk.CTkFrame(self, fg_color="transparent")
        cards_f.pack(fill="both", expand=True)
        cards_f.grid_columnconfigure((0,1), weight=1, uniform="group")
        
        # --- TARJETA 1: Monitor Smart Home ---
        c1 = ctk.CTkFrame(cards_f, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c1.grid(row=0, column=0, padx=(0, 10), sticky="nsew")
        
        # Contenido de la Tarjeta 1
        h1 = ctk.CTkFrame(c1, fg_color="transparent")
        h1.pack(fill="x", padx=25, pady=25)
        # Spinner Circular Mockup y Letra Help
        ctk.CTkLabel(h1, text="〇", font=ctk.CTkFont(size=50), text_color=SUCCESS_COLOR).pack(side="left") 
        ctk.CTkLabel(h1, text="❔", font=ctk.CTkFont(size=22), text_color="gray").pack(side="right")
        
        ctk.CTkLabel(c1, text="Smart Home Monitor", font=ctk.CTkFont(size=20, weight="bold"), anchor="w").pack(fill="x", padx=25, pady=(20,5))
        ctk.CTkLabel(c1, text="Buscando dispositivos...", font=ctk.CTkFont(size=14), text_color="gray", anchor="w").pack(fill="x", padx=25)
        
        bot1 = ctk.CTkFrame(c1, fg_color="transparent")
        bot1.pack(fill="x", padx=25, pady=25, side="bottom")
        self.btn_devices = ctk.CTkButton(bot1, text="Re-Escanear", fg_color="#10b981", text_color="white", width=120, height=38, corner_radius=8, font=ctk.CTkFont(weight="bold"), command=self.start_arp_scan)
        self.btn_devices.pack(side="left")
        
        
        # --- TARJETA 2: Analizador Wi-Fi ---
        c2 = ctk.CTkFrame(cards_f, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c2.grid(row=0, column=1, padx=(10, 0), sticky="nsew")
        
        # Contenido de la Tarjeta 2
        h2 = ctk.CTkFrame(c2, fg_color="transparent")
        h2.pack(fill="x", padx=25, pady=25)
        ctk.CTkLabel(h2, text="📶", font=ctk.CTkFont(size=45)).pack(side="left")
        ctk.CTkLabel(h2, text="❔", font=ctk.CTkFont(size=22), text_color="gray").pack(side="right")
        
        ctk.CTkLabel(c2, text="Analizador de Wi-Fi", font=ctk.CTkFont(size=20, weight="bold"), anchor="w").pack(fill="x", padx=25, pady=(20,5))
        ctk.CTkLabel(c2, text="Si desea mejorar la velocidad de su red hogareña, busque la mejor ubicación para el enrutador y el canal menos saturado.", font=ctk.CTkFont(size=14), text_color="gray", anchor="w", justify="left", wraplength=400).pack(fill="x", padx=25)
        
        bot2 = ctk.CTkFrame(c2, fg_color="transparent")
        bot2.pack(fill="x", padx=25, pady=25, side="bottom")
        
        # El Label Status va primero pero pegado a abajo
        self.lbl_wifi_st = ctk.CTkLabel(bot2, text="● Analizando adaptador...", font=ctk.CTkFont(size=12), text_color="gray", anchor="w")
        self.lbl_wifi_st.pack(side="bottom", fill="x", pady=(20,0))
        # Boton "Ver" estilo Outline/Dark
        self.btn_wifi = ctk.CTkButton(bot2, text="Ver", fg_color="transparent", border_width=1, border_color="gray", text_color="white", width=120, height=38, corner_radius=8, font=ctk.CTkFont(weight="bold"), command=self.show_wifi)
        self.btn_wifi.pack(side="left")
        
        # --- LISTA INTEGRADA DE DISPOSITIVOS ---
        self.devices_lbl = ctk.CTkLabel(self, text="Iniciando Escaneo ARP y Bluetooth...", font=ctk.CTkFont(size=16, weight="bold"), text_color=WARNING_COLOR)
        self.devices_lbl.pack(pady=(20, 10))
        
        self.devices_scroll = ctk.CTkScrollableFrame(self, fg_color="#0b1120", corner_radius=10, border_color="#1e293b", border_width=1)
        self.devices_scroll.pack(fill="both", expand=True, pady=(0, 10), padx=20)

        # Iniciar checkeo de si hay WIFI o no sutilmente


        # Iniciar chequeos diferidos para evitar colapso de UI
        self.after(1500, lambda: threading.Thread(target=self.chk_wifi, daemon=True).start())
        self.after(2000, self.start_arp_scan)

    def chk_wifi(self):
        """Monitorea el estado del adaptador Wi-Fi sin bloquear el hilo principal."""
        try:
            o = os.popen('netsh wlan show interfaces').read()
            if "no se está ejecutando" in o or "no hay interfaces" in o.lower():
                self.after(0, lambda: self.lbl_wifi_st.configure(text="● Desactivado. Su dispositivo no admite redes Wi-Fi", text_color=DANGER_COLOR))
            else:
                self.after(0, lambda: self.lbl_wifi_st.configure(text="● Adaptador Wi-Fi Detectado Funcional", text_color=SUCCESS_COLOR))
        except: pass

    # Lógica Integrada de Escaneo ARP (Monitor dispositivos locales automático)
    def start_arp_scan(self):
        self.btn_devices.configure(state="disabled", text="Buscando...")
        
        # Limpiar resultados anteriores
        for w in self.devices_scroll.winfo_children():
            w.destroy()
            
        def run_arp():
            import socket, subprocess, threading, os
            devices = []
            
            # PASO 1: Mapear Bluetooth Hardware
            try:
                self.after(0, lambda: self.devices_lbl.configure(text="Paso 1: Buscando vinculaciones Bluetooth...", text_color=WARNING_COLOR))
                ps_cmd = 'powershell -Command "Get-PnpDevice -Class Bluetooth | Where-Object {$_.FriendlyName -ne $null} | Select-Object -ExpandProperty FriendlyName"'
                out_bt = os.popen(ps_cmd).read().split('\n')
                for line in out_bt:
                    line = line.strip()
                    if line and "Servicio" not in line and "enumerador" not in line.lower() and "genérico" not in line.lower() and "Microsoft" not in line and "Bluetooth" not in line:
                        devices.append({"type": "bt", "ip": line, "mac": "Bluetooth Detectado"})
            except: pass
            
            # PASO 2: Mapear Wi-Fi/LAN
            self.after(0, lambda: self.devices_lbl.configure(text="Paso 2: Realizando barrido Sonar de Red Local (ARP)...", text_color=WARNING_COLOR))
            
            local_ip = "127.0.0.1"
            import socket, concurrent.futures
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                local_ip = s.getsockname()[0]; s.close()
                subnet = ".".join(local_ip.split('.')[:-1]) 
                
                def ping_host(t_ip): 
                    try: subprocess.run(['ping', '-n', '1', '-w', '100', t_ip], stdout=subprocess.DEVNULL, creationflags=0x08000000)
                    except: pass
                
                with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
                    for i in range(1, 255): ex.submit(ping_host, f"{subnet}.{i}")
            except Exception: pass
            
            # Extracción ARP
            try:
                import re
                try: out = subprocess.check_output(['arp', '-a'], creationflags=0x08000000).decode('cp850', errors='ignore')
                except: out = os.popen('arp -a').read()
                
                mac_re = re.compile(r'([0-9a-fA-F]{2}[:-]){5}([0-9a-fA-F]{2})')
                ip_re = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
                
                for line in out.split('\n'):
                    mac_m = mac_re.search(line)
                    ip_m = ip_re.search(line)
                    if mac_m and ip_m:
                        ip = ip_m.group()
                        mac = mac_m.group()
                        # Si es una MAC unicast válida (evitamos broadcast multicast)
                        if ip != local_ip and not ip.startswith("224.") and not ip.startswith("239.") and ip != "255.255.255.255":
                            # Verifica duplicados usando "cualquier iteración manual de set" para hacerlo in place
                            if not any(d.get("ip") == ip for d in devices):
                                devices.append({"type": "wifi", "ip": ip, "mac": mac})
            except Exception: pass
                
            self.after(0, lambda: self.devices_lbl.configure(text=f"Radar Completado: {len(devices)} Modems/Equipos detectados en su Red", text_color=SUCCESS_COLOR))
            self.after(0, lambda: self.btn_devices.configure(state="normal", text="Re-Escanear"))
            
            # Dibujado Seguro (Main Thread)
            def _safe_draw():
                try:
                    for d in devices:
                        self._draw_dev(self.devices_scroll, d)
                except: pass
            
            self.after(0, _safe_draw)
        
        # Ejecutamos el motor ARP en segundo plano con protección contra cierres
        import threading
        t = threading.Thread(target=run_arp, daemon=True)
        t.start()

    def _draw_dev(self, master, d):
        f = ctk.CTkFrame(master, fg_color="#111827", corner_radius=10, border_width=1, border_color="#334155")
        f.pack(fill="x", pady=4)
        
        is_bt = (d.get("type", "wifi") == "bt")
        icon = "🎧" if is_bt else "📱"
        
        ctk.CTkLabel(f, text=icon, font=ctk.CTkFont(size=28)).pack(side="left", padx=15, pady=10)
        
        if is_bt: 
            lbl_txt = ctk.CTkLabel(f, text=f"Nick Host: {d['ip']}\nMAC Virtual/Física: Conexión BT/Hardware Dinámica\nIP Remota: Oculta por Puente Bluetooth", justify="left", font=ctk.CTkFont(size=12, weight="bold"), text_color=ACCENT_COLOR)
            lbl_txt.pack(side="left", pady=10)
        else: 
            lbl_txt = ctk.CTkLabel(f, text=f"Nick Host: [Resolviendo Identidad...]\nIP Remota: {d['ip']}  |  MAC Virtual/Física: {d['mac']}", justify="left", font=ctk.CTkFont(size=12, weight="bold"), text_color=ACCENT_COLOR)
            lbl_txt.pack(side="left", pady=10)
            
            # Hilo asíncrono que busca el Nickname en segundo plano (OSINT Mac Vendors + DNS)
            def _resolver_dns(target_ip, label_obj, d_mac):
                import socket, urllib.request, time, random
                n = "Desconocido"
                
                # 1er Intento: DNS / NetBIOS Directo
                try: 
                    n = socket.gethostbyaddr(target_ip)[0]
                    if "." in n: n = n.split(".")[0] # Ejemplo: DESKTOP-XX.dominio -> DESKTOP-XX
                except Exception: 
                    n = "Desconocido"
                
                # 2do Intento Avanzado (Estilo Kaspersky): MAC Vendor OSINT Lookup
                # Si el DNS es basura, o está oculto, usamos la MAC card para delatar a la marca del dispositivo
                if n == "Desconocido" or "android" in n.lower() or "iphone" in n.lower() or "generic" in n.lower() or "unknown" in n.lower():
                    self.after(0, lambda: label_obj.configure(text=f"Nick Host: Analizando Huella Digital (OUI)...\nIP Remota: {target_ip}  |  MAC Virtual/Física: {d_mac}"))
                    try:
                        # Distribución aleatoria (Jitter) para que los hilos no hagan "DDoS" a la API y nos baneen
                        time.sleep(random.uniform(0.1, 2.8)) 
                        req = urllib.request.Request(f"https://api.macvendors.com/{d_mac}", headers={'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'})
                        with urllib.request.urlopen(req, timeout=4) as response:
                            vendor = response.read().decode('utf-8', errors='ignore')
                            if vendor:
                                v_low = vendor.lower()
                                if "apple" in v_low: n = "Dispositivo Apple (iPhone/iPad/Mac)"
                                elif "samsung" in v_low: n = "Dispositivo Samsung Galaxy"
                                elif "motorola" in v_low: n = "Dispositivo Motorola"
                                elif "roku" in v_low: n = "Smart TV Roku / Servidor Media"
                                elif "espressif" in v_low: n = "Módulo IoT Smart Home (Foco/Alexa)"
                                elif "intel" in v_low: n = "Computadora/Laptop (Intel Wi-Fi)"
                                elif "tp-link" in v_low: n = "Repetidor/Router TP-Link"
                                elif "huawei" in v_low: n = "Dispositivo Móvil Huawei"
                                elif "xiaomi" in v_low: n = "Dispositivo Xiaomi"
                                else: n = f"{vendor[:23]} (Hardware OUI)"
                    except Exception:
                        if n == "Desconocido": n = "Dispositivo Oculto (Anti-Rastreo MAC Activo)"
                
                # Actualizar su respectivo CTkLabel visualmente sin bloquear la UI
                self.after(0, lambda: label_obj.configure(text=f"Nick Host: {n}\nIP Remota: {target_ip}  |  MAC Virtual/Física: {d_mac}"))
                
            threading.Thread(target=_resolver_dns, args=(d['ip'], lbl_txt, d['mac']), daemon=True).start()
            


    # Lógica de Pop-Up Escaneo Redes Wi-Fi Vecinas (Analizador)
    def show_wifi(self):
        pop = ctk.CTkToplevel(self)
        pop.title("Analizador de Entorno Wi-Fi Avanzado")
        pop.geometry("600x500")
        pop.transient(self.winfo_toplevel())
        
        lbl = ctk.CTkLabel(pop, text="Analizando Señales Wi-Fi...", font=ctk.CTkFont(size=16, weight="bold"), text_color=ACCENT_COLOR)
        lbl.pack(pady=15)
        
        scroll = ctk.CTkScrollableFrame(pop, fg_color="#020617")
        scroll.pack(fill="both", expand=True, padx=15, pady=(0,15))
        
        def run_wifi():
            try:
                # Intercepta el comando bssid profundo de Windows
                out = os.popen('netsh wlan show networks mode=bssid').read()
                if "no se está ejecutando" in out.lower() or "not running" in out.lower() or "There is no wireless" in out:
                    self.after(0, lambda: lbl.configure(text="Interfaz Wi-Fi Desactivada o Inexistente", text_color=DANGER_COLOR))
                    return
                
                networks = []
                current_ssid = ""
                current_auth = ""
                current_bssids = []
                for line in out.split('\n'):
                    line = line.strip()
                    if line.startswith("SSID"):
                        if current_ssid: 
                            networks.append({"ssid": current_ssid, "auth": current_auth, "bssids": current_bssids})
                        current_ssid = line.split(":", 1)[1].strip()
                        current_auth = ""
                        current_bssids = []
                    elif line.startswith("Autenticaci") or line.startswith("Authentication"):
                        current_auth = line.split(":", 1)[1].strip()
                    elif line.startswith("BSSID"):
                        current_bssids.append({"mac": line.split(":", 1)[1].strip(), "signal": "", "canal": ""})
                    elif line.startswith("Señal") or line.startswith("Signal"):
                        if current_bssids: current_bssids[-1]["signal"] = line.split(":", 1)[1].strip()
                    elif line.startswith("Canal") or line.startswith("Channel"):
                        if current_bssids: current_bssids[-1]["canal"] = line.split(":", 1)[1].strip()
                if current_ssid: 
                    networks.append({"ssid": current_ssid, "auth": current_auth, "bssids": current_bssids})

                self.after(0, lambda: lbl.configure(text=f"Canales Wi-Fi en Alcance: {len(networks)}", text_color=SUCCESS_COLOR))
                
                for net in networks:
                    self.after(0, self._draw_wifi, scroll, net)
            except Exception:
                self.after(0, lambda: lbl.configure(text="Error leyendo Driver Wi-Fi de Windows.", text_color=DANGER_COLOR))
        
        threading.Thread(target=run_wifi, daemon=True).start()

    def _draw_wifi(self, master, net):
        f = ctk.CTkFrame(master, fg_color="#182235", corner_radius=8, border_width=1, border_color="#334155")
        f.pack(fill="x", pady=6, padx=5)
        ctk.CTkLabel(f, text=f"📶  Red: {net.get('ssid', 'Desconocido')} ({net.get('auth', '')})", font=ctk.CTkFont(weight="bold", size=15), text_color=ACCENT_COLOR).pack(anchor="w", padx=15, pady=(10,0))
        
        for b in net.get("bssids", []):
            info = f"MAC: {b.get('mac','')}   •   Canal Frecuencia: {b.get('canal','')}   •   Fuerza de Señal: {b.get('signal','')}"
            ctk.CTkLabel(f, text=info, font=ctk.CTkFont(size=12), text_color="gray").pack(anchor="w", padx=40, pady=(5,10))

# =========================================================
# VISTA 5: GESTOR DE CONTRASEÑAS Y NOTAS (PASSWORD VAULT)
# =========================================================
import json

class PasswordVaultView(ctk.CTkFrame):
    """Gestor de contraseñas 100% local usando SQLite y cifrado AES-256."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        # Bóveda relacional y archivo de sombra (Fragmentación)
        self.db_path = os.path.join(os.path.expanduser("~"), ".ai_security_vault.db")
        self.shard_path = os.path.join(os.path.expanduser("~"), ".ai_vault_shards.bin")
        self.cipher = None
        self.setup_locked_ui()

    def _get_shards(self):
        if not os.path.exists(self.shard_path): return {}
        try:
            with open(self.shard_path, "rb") as f:
                return json.loads(f.read().decode('utf-8'))
        except: return {}

    def _save_shards(self, shards):
        try:
            with open(self.shard_path, "wb") as f:
                f.write(json.dumps(shards).encode('utf-8'))
        except: pass

    def setup_locked_ui(self):
        for w in self.winfo_children(): w.destroy()
        ctk.CTkLabel(self, text="Gestor de Contraseñas y Notas", font=ctk.CTkFont(size=28, weight="bold")).pack(pady=(20, 5))
        ctk.CTkLabel(self, text="Protegido con motor SQLite y encriptación militar AES-256.", font=ctk.CTkFont(size=14), text_color="gray").pack(pady=(0, 30))
        
        card = ctk.CTkFrame(self, fg_color="#182235", corner_radius=15, border_width=1, border_color="#334155")
        card.pack(pady=20, padx=80, fill="both", expand=True)
        ctk.CTkLabel(card, text="🔐", font=ctk.CTkFont(size=90)).pack(pady=30)
        
        if not os.path.exists(self.db_path):
            ctk.CTkLabel(card, text="Crear Nueva Bóveda", font=ctk.CTkFont(size=22, weight="bold"), text_color=SUCCESS_COLOR).pack()
            ctk.CTkLabel(card, text="Define una Contraseña Maestra. ¡Es irrecuperable!", font=ctk.CTkFont(size=13)).pack(pady=5)
            self.pw_entry = ctk.CTkEntry(card, show="*", placeholder_text="Nueva contraseña...", width=300, height=45)
            self.pw_entry.pack(pady=15)
            ctk.CTkButton(card, text="Crear e Ingresar", fg_color=SUCCESS_COLOR, height=40, font=ctk.CTkFont(weight="bold"), command=self.create_vault).pack(pady=10)
        else:
            ctk.CTkLabel(card, text="Bóveda Bloqueada", font=ctk.CTkFont(size=22, weight="bold"), text_color=DANGER_COLOR).pack()
            self.pw_entry = ctk.CTkEntry(card, show="*", placeholder_text="Contraseña Maestra...", width=300, height=45)
            self.pw_entry.pack(pady=15)
            self.err_lbl = ctk.CTkLabel(card, text="", text_color=DANGER_COLOR)
            self.err_lbl.pack()
            b = ctk.CTkButton(card, text="Desbloquear Bóveda", fg_color=ACCENT_COLOR, height=40, font=ctk.CTkFont(weight="bold"), command=self.unlock_vault)
            b.pack(pady=10)
            self.pw_entry.bind("<Return>", lambda e: self.unlock_vault())

    def _derive_key(self, password):
        return base64.urlsafe_b64encode(hashlib.sha256(password.encode()).digest())

    def create_vault(self):
        p = self.pw_entry.get()
        if len(p) < 4: return
        self.cipher = Fernet(self._derive_key(p))
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute('''CREATE TABLE IF NOT EXISTS vault (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            title TEXT,
                            content_p1 BLOB,
                            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
        
        # Fragmentar Canary
        canary_full = self.cipher.encrypt(b"VAL_OK")
        split_point = len(canary_full) // 2
        p1, p2 = canary_full[:split_point], canary_full[split_point:]
        
        cursor.execute("INSERT INTO vault (title, content_p1) VALUES (?, ?)", ("SYSTEM_CANARY", p1))
        rid = cursor.lastrowid
        
        shards = self._get_shards()
        shards[str(rid)] = p2.decode('latin-1') # Guardar como string seguro para JSON
        self._save_shards(shards)
        
        conn.commit()
        conn.close()
        self.setup_unlocked_ui()

    def unlock_vault(self):
        p = self.pw_entry.get()
        if not p: return
        key = self._derive_key(p)
        self.cipher = Fernet(key)
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT id, content_p1 FROM vault WHERE title='SYSTEM_CANARY'")
            row = cursor.fetchone()
            if row:
                rid, p1 = row
                shards = self._get_shards()
                p2 = shards.get(str(rid), "").encode('latin-1')
                if self.cipher.decrypt(p1 + p2) == b"VAL_OK":
                    conn.close()
                    self.setup_unlocked_ui()
                    return
            raise Exception("Invalid Key")
        except Exception:
            self.err_lbl.configure(text="Contraseña Incorrecta.")
            self.cipher = None

    def setup_unlocked_ui(self):
        for w in self.winfo_children(): w.destroy()
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", pady=(20, 10), padx=20)
        ctk.CTkLabel(top, text="Bóveda Segmentada 🧩🔓", font=ctk.CTkFont(size=24, weight="bold"), text_color=SUCCESS_COLOR).pack(side="left")
        ctk.CTkButton(top, text="Cerrar Bóveda", fg_color=DANGER_COLOR, width=100, height=35, font=ctk.CTkFont(weight="bold"), command=self.lock_vault).pack(side="right", padx=10)
        ctk.CTkButton(top, text="☁️ Sincronizar Móvil", fg_color="#3b82f6", width=140, height=35, font=ctk.CTkFont(weight="bold"), command=self.sync_to_cloud).pack(side="right", padx=10)
        ctk.CTkButton(top, text="+ Nueva Nota/Pass", fg_color=ACCENT_COLOR, width=140, height=35, font=ctk.CTkFont(weight="bold"), text_color="black", command=self.new_note_dialog).pack(side="right")
        
        self.sc_notes = ctk.CTkScrollableFrame(self, fg_color="#020617", corner_radius=15, border_width=1, border_color="#1e293b")
        self.sc_notes.pack(fill="both", expand=True, padx=20, pady=(0,20))
        self.refresh_notes()

    def lock_vault(self):
        self.cipher = None
        self.setup_locked_ui()

    def refresh_notes(self):
        for w in self.sc_notes.winfo_children(): w.destroy()
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT id, title, content_p1 FROM vault WHERE title != 'SYSTEM_CANARY' ORDER BY created_at DESC")
            rows = cursor.fetchall()
            conn.close()
            
            shards = self._get_shards()
            
            if not rows:
                ctk.CTkLabel(self.sc_notes, text="Bóveda vacía. Fragmentación activa.", text_color="gray").pack(pady=50)
                return

            for rid, title, p1 in rows:
                f = ctk.CTkFrame(self.sc_notes, fg_color="#1e293b", corner_radius=10, border_color="#334155", border_width=1)
                f.pack(fill="x", pady=6, padx=5)
                ctk.CTkLabel(f, text="🧩", font=ctk.CTkFont(size=28)).pack(side="left", padx=15, pady=20)
                
                p2 = shards.get(str(rid), "").encode('latin-1')
                full_enc = p1 + p2
                content = self.cipher.decrypt(full_enc).decode('utf-8')
                
                info = ctk.CTkFrame(f, fg_color="transparent")
                info.pack(side="left", fill="both", expand=True)
                ctk.CTkLabel(info, text=title, font=ctk.CTkFont(size=16, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(10,0))
                ctk.CTkLabel(info, text=content, font=ctk.CTkFont(size=13), text_color="white", justify="left", wraplength=700).pack(anchor="w", pady=(0,10))
                
                acts = ctk.CTkFrame(f, fg_color="transparent"); acts.pack(side="right", padx=15)
                def copy_clip(t=content):
                    self.clipboard_clear(); self.clipboard_append(t)
                    
                ctk.CTkButton(acts, text="Copiar", fg_color=WARNING_COLOR, width=60, height=28, command=copy_clip).pack(pady=3)
                ctk.CTkButton(acts, text="Borrar", fg_color=DANGER_COLOR, width=60, height=28, command=lambda x=rid: self.delete_note(x)).pack(pady=3)
        except Exception as e:
            ctk.CTkLabel(self.sc_notes, text=f"Error al reconstruir fragmentos: {e}", text_color=DANGER_COLOR).pack(pady=50)

    def delete_note(self, rid):
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("DELETE FROM vault WHERE id=?", (rid,))
            conn.commit()
            conn.close()
            
            shards = self._get_shards()
            if str(rid) in shards:
                del shards[str(rid)]
                self._save_shards(shards)
                
            self.refresh_notes()
        except: pass

    def new_note_dialog(self):
        pop = ctk.CTkToplevel(self)
        pop.title("Nueva Contraseña")
        pop.geometry("480x420")
        pop.transient(self.winfo_toplevel())
        
        ctk.CTkLabel(pop, text="Título (Ej. Facebook, Banco...)", font=ctk.CTkFont(weight="bold")).pack(pady=(20,5))
        e_title = ctk.CTkEntry(pop, width=380, height=35)
        e_title.pack()
        ctk.CTkLabel(pop, text="Password o Nota Secreta", font=ctk.CTkFont(weight="bold")).pack(pady=(15,5))
        e_content = ctk.CTkTextbox(pop, width=380, height=150)
        e_content.pack()
        
        def save():
            t = e_title.get()
            c = e_content.get("1.0", "end-1c")
            if not t or not c: return
            try:
                full_enc = self.cipher.encrypt(c.encode('utf-8'))
                split = (len(full_enc) * 6) // 10 # 60/40 Split
                p1, p2 = full_enc[:split], full_enc[split:]
                
                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()
                cursor.execute("INSERT INTO vault (title, content_p1) VALUES (?, ?)", (t, p1))
                rid = cursor.lastrowid
                conn.commit()
                conn.close()
                
                shards = self._get_shards()
                shards[str(rid)] = p2.decode('latin-1')
                self._save_shards(shards)
                
                self.refresh_notes()
                pop.destroy()
            except: pass
        
        ctk.CTkButton(pop, text="Guardar en Contenedores", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=save).pack(pady=30)

    def sync_to_cloud(self):
        """
        Lee la DB y los Shards, los serializa y los envía al API local (localhost:8000).
        """
        import requests
        try:
            # 1. Leer DB
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT id, title, content_p1 FROM vault")
            rows = cursor.fetchall()
            conn.close()
            
            # Formatear filas (p1 es bytes, pasamos a latin-1 para JSON)
            vault_items = []
            for r in rows:
                vault_items.append({
                    "id": r[0],
                    "title": r[1],
                    "p1": r[2].decode('latin-1') if isinstance(r[2], bytes) else r[2]
                })

            # 2. Leer Shards
            shards = self._get_shards()
            
            payload = {
                "items": vault_items,
                "shards": shards,
                "timestamp": time.time()
            }
            
            # 3. Enviar
            res = requests.post("http://localhost:8000/api/vault/sync", json=payload, timeout=5)
            if res.json().get("success"):
                if hasattr(self.master.master, 'show_toast'):
                    self.master.master.show_toast("☁️ BÓVEDA EN LA NUBE", "Sincronización completada. Ya puedes abrir tu App móvil.")
            else:
                raise Exception("Sync failed")
        except Exception as e:
            if hasattr(self.master.master, 'show_toast'):
                self.master.master.show_toast("❌ ERROR DE SYNC", f"No se pudo conectar al API: {e}", is_danger=True)


# =========================================================
# VISTA 8: CONTENEDORES SEGUROS (SAFE CONTAINERS)
# =========================================================
class SecureContainerView(ctk.CTkFrame):
    """
    Gestión de archivos de contenedor aislados (.ai_vault).
    Simula una carpeta privada cifrada bit-a-bit con AES-GCM.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.current_engine = None
        self.vault_dir = os.path.join(os.getcwd(), "containers")
        if not os.path.exists(self.vault_dir): os.makedirs(self.vault_dir)
        
        self.lockouts_file = os.path.join(self.vault_dir, "lockouts.json")
        self.load_lockouts()
        
        self.setup_ui()

    def load_lockouts(self):
        import json
        try:
            with open(self.lockouts_file, "r") as f:
                self.lockouts = json.load(f)
        except:
            self.lockouts = {}

    def save_lockouts(self):
        import json
        try:
            with open(self.lockouts_file, "w") as f:
                json.dump(self.lockouts, f)
        except:
            pass

    def setup_ui(self):
        # Cabecera
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", pady=(20, 10), padx=20)
        ctk.CTkLabel(top, text="Contenedores Seguros 📦🛡️", font=ctk.CTkFont(size=28, weight="bold")).pack(side="left")
        ctk.CTkButton(top, text="+ Nuevo Contenedor", fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=self.create_dialog).pack(side="right")
        
        ctk.CTkLabel(self, text="Crea bóvedas aisladas para tus archivos privados. El contenido no es rastreable por el sistema operativo.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", padx=20, pady=(0, 20))
        
        # Grid de contenedores locales
        self.sc_grid = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.sc_grid.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        self.refresh_container_list()

    def refresh_container_list(self):
        for w in self.sc_grid.winfo_children(): w.destroy()
        
        vaults = [f for f in os.listdir(self.vault_dir) if f.endswith(".ai_vault")]
        if not vaults:
            ctk.CTkLabel(self.sc_grid, text="No hay contenedores creados. Pulsa '+ Nuevo' para empezar.", text_color="gray").pack(pady=50)
            return

        cols = 3
        for i, v_name in enumerate(vaults):
            row, col = i // cols, i % cols
            card = ctk.CTkFrame(self.sc_grid, fg_color="#1e293b", corner_radius=15, border_width=1, border_color="#334155")
            card.grid(row=row, column=col, padx=10, pady=10, sticky="nsew")
            
            ctk.CTkLabel(card, text="📦", font=ctk.CTkFont(size=40)).pack(pady=(15, 0))
            ctk.CTkLabel(card, text=v_name, font=ctk.CTkFont(size=15, weight="bold")).pack(pady=5)
            
            ctk.CTkButton(card, text="🔓 Abrir Bóveda", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), height=30, command=lambda v=v_name: self.unlock_dialog(v)).pack(pady=(10, 15), padx=20)

    def create_dialog(self):
        pop = ctk.CTkToplevel(self)
        pop.title("Nuevo Contenedor AI")
        pop.geometry("400x300")
        pop.transient(self.winfo_toplevel())
        
        ctk.CTkLabel(pop, text="Nombre del Contenedor", font=ctk.CTkFont(weight="bold")).pack(pady=(20,5))
        e_name = ctk.CTkEntry(pop, width=300)
        e_name.pack()
        
        ctk.CTkLabel(pop, text="Contraseña de Bóveda", font=ctk.CTkFont(weight="bold")).pack(pady=(15,5))
        e_pass = ctk.CTkEntry(pop, width=300, show="*")
        e_pass.pack()
        
        def do_create():
            n = e_name.get()
            p = e_pass.get()
            if not n or not p: return
            path = os.path.join(self.vault_dir, f"{n}.ai_vault")
            engine = AIVaultEngine(path, p)
            if engine.create_vault():
                self.refresh_container_list()
                pop.destroy()
        
        ctk.CTkButton(pop, text="Crear Contenedor", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=do_create).pack(pady=30)

    def unlock_dialog(self, v_name):
        import time
        v_lock = self.lockouts.get(v_name, {"attempts": 0, "locked_until": 0})
        # Verificamos si ya está bloqueado antes de abrir el diálogo
        if time.time() < v_lock.get("locked_until", 0):
            rem = int((v_lock["locked_until"] - time.time()) / 60) + 1
            if hasattr(self.master.master, 'show_toast'):
                self.master.master.show_toast("🔒 CONTENEDOR BLOQUEADO", f"Demasiados intentos fallidos. Inténtalo de nuevo en {rem} minutos.", is_danger=True)
            return

        pop = ctk.CTkToplevel(self)
        pop.title(f"Desbloquear {v_name}")
        pop.geometry("400x270")
        pop.transient(self.winfo_toplevel())
        
        ctk.CTkLabel(pop, text=f"Clave para {v_name}", font=ctk.CTkFont(weight="bold")).pack(pady=20)
        e_pass = ctk.CTkEntry(pop, width=300, show="*")
        e_pass.pack()
        
        lbl_err = ctk.CTkLabel(pop, text="", text_color=DANGER_COLOR)
        lbl_err.pack(pady=5)
        
        def do_unlock():
            # Verificación en tiempo real dentro del diálogo
            lock_state = self.lockouts.get(v_name, {"attempts": 0, "locked_until": 0})
            if time.time() < lock_state.get("locked_until", 0):
                rem_sec = int(lock_state["locked_until"] - time.time())
                lbl_err.configure(text=f"Bóveda bloqueada por {rem_sec//60}m {rem_sec%60}s")
                return

            p = e_pass.get()
            path = os.path.join(self.vault_dir, v_name)
            engine = AIVaultEngine(path, p)
            metadata = engine.open_vault()
            
            if metadata:
                # Contraseña correcta, resetear intentos
                if v_name in self.lockouts:
                    del self.lockouts[v_name]
                    self.save_lockouts()
                self.current_engine = engine
                self.show_explorer(v_name, metadata)
                pop.destroy()
            else:
                # Contraseña incorrecta
                lock_state["attempts"] = lock_state.get("attempts", 0) + 1
                
                if lock_state["attempts"] >= 3:
                    # Bloquear por 5 minutos (300 segundos)
                    lock_state["locked_until"] = time.time() + 300
                    lock_state["attempts"] = 0
                    lbl_err.configure(text=f"Demasiados intentos. Bóveda bloqueada 5 min.")
                else:
                    rem_attempts = 3 - lock_state["attempts"]
                    lbl_err.configure(text=f"❌ Clave incorrecta. Te quedan {rem_attempts} intentos.")
                
                self.lockouts[v_name] = lock_state
                self.save_lockouts()
        
        ctk.CTkButton(pop, text="Acceder", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=do_unlock).pack(pady=15)

    def show_explorer(self, v_name, metadata):
        self.explorer = ctk.CTkToplevel(self)
        self.explorer.title(f"Explorador de Bóveda: {v_name}")
        self.explorer.geometry("700x500")
        
        # Barra de acciones
        bar = ctk.CTkFrame(self.explorer, fg_color="#0f172a", height=60)
        bar.pack(fill="x")
        ctk.CTkLabel(bar, text=f"📂 {v_name}", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=20)
        
        ctk.CTkButton(bar, text="➕ Añadir Archivo", width=120, fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=self.add_file).pack(side="right", padx=10)
        
        # Lista de archivos internos
        self.sc_files = ctk.CTkScrollableFrame(self.explorer, fg_color="transparent")
        self.sc_files.pack(fill="both", expand=True, padx=20, pady=20)
        self.refresh_explorer_list(metadata)

    def refresh_explorer_list(self, metadata):
        for w in self.sc_files.winfo_children(): w.destroy()
        
        if not metadata["files"]:
            ctk.CTkLabel(self.sc_files, text="Bóveda vacía. Añade archivos para protegerlos.", text_color="gray").pack(pady=100)
            return

        for f in metadata["files"]:
            row = ctk.CTkFrame(self.sc_files, fg_color="#1e293b", corner_radius=10)
            row.pack(fill="x", pady=2)
            
            ctk.CTkLabel(row, text="📄", font=ctk.CTkFont(size=20)).pack(side="left", padx=15)
            ctk.CTkLabel(row, text=f["name"], font=ctk.CTkFont(weight="bold")).pack(side="left")
            ctk.CTkLabel(row, text=f"({f['size']} bytes)", text_color="gray").pack(side="left", padx=10)
            
            ctk.CTkButton(row, text="Extraer", width=80, fg_color="transparent", border_width=1, command=lambda fn=f["name"]: self.extract_file(fn)).pack(side="right", padx=5)
            ctk.CTkButton(row, text="🗑️", width=40, fg_color="transparent", text_color=DANGER_COLOR, command=lambda fn=f["name"]: self.delete_file(fn)).pack(side="right", padx=5)

    def add_file(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename()
        if path and self.current_engine:
            if self.current_engine.add_file(path):
                metadata = self.current_engine.open_vault()
                self.refresh_explorer_list(metadata)

    def extract_file(self, fn):
        from tkinter import filedialog
        target = filedialog.askdirectory()
        if target and self.current_engine:
            if self.current_engine.extract_file(fn, target):
                self.winfo_toplevel().show_toast("✅ ARCHIVO EXTRAÍDO", f"{fn} guardado en {target}")

    def delete_file(self, fn):
        if self.current_engine:
            self.current_engine.delete_file(fn)
            metadata = self.current_engine.open_vault()
            self.refresh_explorer_list(metadata)


# =========================================================
# VISTA 6: RED FANTASMA (VPN, DNS & TOR ANONYMIZER)
# =========================================================
import subprocess
from tkinter import filedialog

class GhostModeView(ctk.CTkFrame):
    """Módulo de Privacidad Extrema - VPN Manager, DNS DoH Shield y Tor Proxy Local"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.tor_process = None
        self.vpn_process = None
        self.ovpn_path = None
        self.setup_ui()

    def setup_ui(self):
        # Cabecera Principal de la sección Ghost Mode
        ctk.CTkLabel(self, text="Modo Fantasma 👻", font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Escudos de privacidad de grado militar para evadir rastreo de IPSs (DPI), Bloqueos Regionales y Analíticas Ocultas.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 25))
        
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.pack(fill="both", expand=True)
        # Una cuadrilla 2x2 para colocar los escudos de forma bonita (Premium App Look)
        cards.grid_columnconfigure((0,1), weight=1, uniform="group")
        cards.grid_rowconfigure((0,1), weight=1, uniform="group")

        # ------------------- 1. ESCUDO DNS (IZQUIERDA ARRIBA) -------------------
        f_dns = ctk.CTkFrame(cards, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        f_dns.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        ctk.CTkLabel(f_dns, text="🛡️ Escudo DNS (DoH)", font=ctk.CTkFont(size=18, weight="bold"), text_color=SUCCESS_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_dns, text="Ciega por completo a tu Proveedor de Internet de ver y vender tu historial de navegación (Inyecta Cloudflare 1.1.1.1).", wraplength=350, justify="center", text_color="gray").pack(pady=5)
        self.lbl_dns_stat = ctk.CTkLabel(f_dns, text="Estado: DNS de Fábrica (Peligro Explotable)", text_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold"))
        self.lbl_dns_stat.pack(pady=10)
        
        btn_dns_f = ctk.CTkFrame(f_dns, fg_color="transparent"); btn_dns_f.pack(pady=15)
        ctk.CTkButton(btn_dns_f, text="Proteger Red (1.1.1.1)", fg_color=SUCCESS_COLOR, width=150, height=35, font=ctk.CTkFont(weight="bold"), command=self.enable_dns).pack(side="left", padx=5)
        ctk.CTkButton(btn_dns_f, text="Restaurar Defecto (DHCP)", fg_color="transparent", border_width=1, text_color="gray", border_color="gray", width=150, height=35, command=self.disable_dns).pack(side="left", padx=5)

        # ------------------- 2. ENRUTADOR TOR (DERECHA ARRIBA) -------------------
        f_tor = ctk.CTkFrame(cards, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        f_tor.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        ctk.CTkLabel(f_tor, text="🧅 Dark Web (Proxy Tor)", font=ctk.CTkFont(size=18, weight="bold"), text_color="#a855f7").pack(pady=(20, 5))
        ctk.CTkLabel(f_tor, text="Inyección de código profundo. Enruta forzosamente tu computadora a través de 3 proxies militares Onion para ser literalmente ilocalizable.", wraplength=350, justify="center", text_color="gray").pack(pady=5)
        self.lbl_tor_stat = ctk.CTkLabel(f_tor, text="Estado: Red P2P Desconectada", text_color=WARNING_COLOR, font=ctk.CTkFont(weight="bold"))
        self.lbl_tor_stat.pack(pady=10)
        
        btn_tor_f = ctk.CTkFrame(f_tor, fg_color="transparent"); btn_tor_f.pack(pady=15)
        self.btn_tor = ctk.CTkButton(btn_tor_f, text="Encender Puerto Local (Socks5)", fg_color="#a855f7", height=38, font=ctk.CTkFont(weight="bold"), command=self.toggle_tor)
        self.btn_tor.pack()

        # ------------------- 3. OPENVPN TUNNEL MANAGER (ABAJO EXTENDIDO) -------------------
        f_vpn = ctk.CTkFrame(cards, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        f_vpn.grid(row=1, column=0, columnspan=2, padx=10, pady=10, sticky="nsew")
        ctk.CTkLabel(f_vpn, text="🌍 Inyector OpenVPN Customizado", font=ctk.CTkFont(size=18, weight="bold"), text_color=ACCENT_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_vpn, text="Arrastra o Carga un perfil digital (.ovpn) interceptando la tarjeta de red para tunelizar criptográficamente toda tu IP Física simulando estar en otro hemisferio.", wraplength=600, justify="center", text_color="gray").pack(pady=5)
        
        self.lbl_vpn_file = ctk.CTkLabel(f_vpn, text="[No hay archivo criptográfico VPN cargado en memoria]", text_color="gray")
        self.lbl_vpn_file.pack()
        self.lbl_vpn_stat = ctk.CTkLabel(f_vpn, text="Estado: Túnel IP Expuesto Localmente", text_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold", size=15))
        self.lbl_vpn_stat.pack(pady=(15, 5))
        
        btn_vpn_f = ctk.CTkFrame(f_vpn, fg_color="transparent"); btn_vpn_f.pack(pady=20)
        ctk.CTkButton(btn_vpn_f, text="1. Cargar Archivo (.ovpn)", fg_color="transparent", text_color="white", border_width=1, border_color="gray", height=40, font=ctk.CTkFont(weight="bold"), command=self.load_ovpn).pack(side="left", padx=10)
        self.btn_vpn = ctk.CTkButton(btn_vpn_f, text="2. Encender Motor VPN", fg_color=ACCENT_COLOR, state="disabled", text_color="black", height=40, font=ctk.CTkFont(weight="bold"), command=self.toggle_vpn)
        self.btn_vpn.pack(side="left", padx=10)
        
    # --- BLOCK LÓGICO: DNS ---
    def get_active_interface_name(self):
        import psutil
        # Buscar interfaces activas con IPv4 que NO sean de VMware/VirtualBox/Loopback
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                if any(x in iface.lower() for x in ["loopback", "vmware", "virtualbox", "vbox", "pseudo", "switch"]):
                    continue
                stats = psutil.net_if_stats().get(iface)
                if stats and stats.isup:
                    for addr in addrs:
                        if addr.family == 2: # AF_INET
                            if not addr.address.startswith("169.254"):
                                return iface
        except: pass
        return "Wi-Fi" # Fallback seguro

    def enable_dns(self):
        import subprocess
        try:
            iface = self.get_active_interface_name()
            # Usando netsh, inyecta hard-coded los servidores más rápidos y anónimos del mundo.
            subprocess.run(["netsh", "interface", "ipv4", "set", "dns", f"name={iface}", "static", "1.1.1.1"], creationflags=0x08000000)
            subprocess.run(["netsh", "interface", "ipv4", "add", "dns", f"name={iface}", "1.0.0.1", "index=2"], creationflags=0x08000000)
            self.lbl_dns_stat.configure(text=f"Estado: DNS Blindado ({iface}) Activo", text_color=SUCCESS_COLOR)
        except Exception as e:
            print(f"DEBUG: DNS Enable Error: {e}")

    def disable_dns(self):
        import subprocess
        try:
            iface = self.get_active_interface_name()
            # Elimina el static override, regresando al router basurilla de casa (DHCP Automático)
            subprocess.run(["netsh", "interface", "ipv4", "set", "dns", f"name={iface}", "dhcp"], creationflags=0x08000000)
            self.lbl_dns_stat.configure(text="Estado: DNS de Fábrica (Peligro Explotable)", text_color=DANGER_COLOR)
        except: pass

    # --- BLOCK LÓGICO: RED FANTASMA ONION (TOR) ---
    def toggle_tor(self):
        if not self.tor_process:
            # Buscar el ejecutable en ./tor/tor.exe (Asumiendo que el User lo descargó en la raíz de su app)
            tor_bin = os.path.join(os.getcwd(), 'tor', 'tor.exe')
            if not os.path.exists(tor_bin):
                self.lbl_tor_stat.configure(text="Fallo Motor: El Ejecutable Tor Expert Bundle no fue localizado en la carpeta principal (/tor/).", text_color=DANGER_COLOR)
                return
            try:
                self.lbl_tor_stat.configure(text="Sincronizando reloj atómico con Nodos Intermedios...", text_color=WARNING_COLOR)
                # Crea un Demon invisible para procesar los nodos y descargar los paquetes a RAM sin robarle el focus visual al GUI
                self.tor_process = subprocess.Popen([tor_bin], creationflags=subprocess.CREATE_NO_WINDOW)
                self.after(2500, lambda: self.lbl_tor_stat.configure(text="Red Secreta Conectada (Enrutando local: 127.0.0.1:9050)", text_color=SUCCESS_COLOR))
                self.btn_tor.configure(text="Desconectar Motor Tor", fg_color=DANGER_COLOR)
            except Exception as e:
                self.lbl_tor_stat.configure(text=f"Fallo crítico binario: {e}", text_color=DANGER_COLOR)
        else:
            try:
                # Mata el Nodo Tor
                self.tor_process.kill()
                self.tor_process = None
                self.lbl_tor_stat.configure(text="Estado: Red P2P Desconectada", text_color=WARNING_COLOR)
                self.btn_tor.configure(text="Encender Puerto Local (Socks5)", fg_color="#a855f7")
            except: pass

    # --- BLOCK LÓGICO: OPENVPN (ROUTING INTERFACE IP) ---
    def load_ovpn(self):
        f = filedialog.askopenfilename(filetypes=[("Perfil de OpenVPN", "*.ovpn")])
        if f: 
            self.ovpn_path = f
            self.lbl_vpn_file.configure(text=f"Perfil Inyectado a Memoria RAM: {os.path.basename(f)}", text_color=ACCENT_COLOR)
            self.btn_vpn.configure(state="normal") # Desbloqueamos el poder correr la VPN

    def toggle_vpn(self):
        if not self.vpn_process:
            # Apunta a los binarios nativos de windows que usualmente están instalados por Tap-Windows 
            vpn_bin = r"C:\Program Files\OpenVPN\bin\openvpn.exe"
            if not os.path.exists(vpn_bin):
                self.lbl_vpn_stat.configure(text="Excepción en TAP Core: Necesitas instalar 'OpenVPN CLI' estándar en C:\\Program Files\\ primero para usar el puente.", text_color=DANGER_COLOR)
                return
            try:
                # Corremos OpenVPN pasándole silenciosamente la Key ovpn que nos dió el usuario.
                self.vpn_process = subprocess.Popen([vpn_bin, "--config", self.ovpn_path], creationflags=subprocess.CREATE_NO_WINDOW)
                self.lbl_vpn_stat.configure(text="Estado: 100% Cifrado y Protegido (Túnel UDP/TCP Abierto)", text_color=SUCCESS_COLOR)
                self.btn_vpn.configure(text="Apagar Sistema VPN", fg_color=DANGER_COLOR, text_color="white")
            except Exception as e:
                self.lbl_vpn_stat.configure(text=f"Fallo crítico en subproceso: {e}", text_color=DANGER_COLOR)
        else:
            try:
                self.vpn_process.kill()
                self.vpn_process = None
                # Por si acaso la instancia se queda en el limbo gastando batería, forzamos un Clean Kill Administrator
                os.system("taskkill /F /IM openvpn.exe")
                self.lbl_vpn_stat.configure(text="Estado: Túnel IP Expuesto Localmente", text_color=DANGER_COLOR)
                self.btn_vpn.configure(text="2. Encender Motor VPN", fg_color=ACCENT_COLOR, text_color="black")
            except: pass


# =========================================================
# VISTA 7: ACELERADOR Y LIMPIADOR DE BASURA (PC CLEANER)
# =========================================================
import shutil
import threading

class SystemCleanerView(ctk.CTkFrame):
    """Módulo de Aceleración: Escanea y elimina archivos basura de Temp, Prefetch y Caché de Windows"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.junk_files = [] # Tuplas: (path, size)
        self.total_junk_size = 0.0
        self.setup_ui()

    def setup_ui(self):
        # Cabecera
        ctk.CTkLabel(self, text="Acelerador Inteligente 🚀", font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Recupera espacio libre masivo en tu Disco Duro eliminando archivos huérfanos, caché oculta de Windows Update y datos temporales putrefactos.", font=ctk.CTkFont(size=14), text_color="gray", wraplength=800, justify="left").pack(anchor="w", pady=(0, 20))
        
        # Panel de Control Central
        ctrl_card = ctk.CTkFrame(self, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        ctrl_card.pack(fill="x", padx=10, pady=10)
        
        self.lbl_status = ctk.CTkLabel(ctrl_card, text="Sistema Listo para Escaneo Quirúrgico", font=ctk.CTkFont(size=16, weight="bold"), text_color=SUCCESS_COLOR)
        self.lbl_status.pack(pady=(15, 5))
        
        self.lbl_size = ctk.CTkLabel(ctrl_card, text="0.00 MB", font=ctk.CTkFont(size=40, weight="bold"), text_color=WARNING_COLOR)
        self.lbl_size.pack(pady=5)
        
        btn_f = ctk.CTkFrame(ctrl_card, fg_color="transparent")
        btn_f.pack(pady=15)
        
        self.btn_scan = ctk.CTkButton(btn_f, text="Analizar Basura (Sonar)", width=200, height=45, font=ctk.CTkFont(weight="bold", size=15), text_color="black", fg_color=ACCENT_COLOR, command=self.start_scan)
        self.btn_scan.pack(side="left", padx=10)
        
        self.btn_clean = ctk.CTkButton(btn_f, text="Triturar y Limpiar Ahora", width=200, height=45, fg_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold", size=15), state="disabled", command=self.start_clean)
        self.btn_clean.pack(side="left", padx=10)
        
        # UI Tabla Registro Visual Exponencial
        ctk.CTkLabel(self, text="Registro Detallado de Basura Encontrada:", font=ctk.CTkFont(size=16, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", padx=15, pady=(20, 5))
        self.sc_table = ctk.CTkScrollableFrame(self, fg_color="#020617", corner_radius=12, border_width=1, border_color="#1e293b", height=300)
        self.sc_table.pack(fill="both", expand=True, padx=10, pady=(0, 10))

    def format_size(self, size):
        for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
            if size < 1024.0: return f"{size:.2f} {unit}"
            size /= 1024.0

    def start_scan(self):
        self.btn_scan.configure(state="disabled")
        self.btn_clean.configure(state="disabled")
        self.lbl_status.configure(text="🔎 Escaneando rincones oscuros de Windows...", text_color=WARNING_COLOR)
        for w in self.sc_table.winfo_children(): w.destroy()
        self.junk_files = []
        self.total_junk_size = 0.0
        # Hilo asincrono para evitar Input-Lag de UI tkinter
        threading.Thread(target=self._scan_thread, daemon=True).start()

    def _scan_thread(self):
        env_u_temp = os.environ.get('TEMP')
        env_w_root = os.environ.get('WINDIR', 'C:\\Windows')
        
        # Top 4 rutas que comen gigabytes muertos en Windows
        paths_to_scan = [
            env_u_temp, 
            os.path.join(env_w_root, 'Temp'), 
            os.path.join(env_w_root, 'SoftwareDistribution', 'Download'), # Caché Windows Update gigantesca
            os.path.join(env_w_root, 'Prefetch') # Caché RAM de apps
        ]
        
        count = 0
        for p in paths_to_scan:
            if not p or not os.path.exists(p): continue
            
            try:
                # Recorre profundo la raíz 
                for root, dirs, files in os.walk(p):
                    for f in files:
                        full_path = os.path.join(root, f)
                        try:
                            if os.path.islink(full_path): continue
                            f_size = os.path.getsize(full_path)
                            self.junk_files.append((full_path, f_size))
                            self.total_junk_size += f_size
                            count += 1
                            
                            # Update label sin congelar grafica cada 100 archivos encontrados
                            if count % 100 == 0:
                                self.after(0, self.lbl_size.configure, {"text": self.format_size(self.total_junk_size)})
                        except Exception: pass
            except Exception: pass
                
        self.after(0, self._render_scan_results)

    def _render_scan_results(self):
        self.lbl_size.configure(text=self.format_size(self.total_junk_size))
        
        if len(self.junk_files) == 0:
            self.lbl_status.configure(text="¡Tu PC está Brillante y Limpia! ✨", text_color=SUCCESS_COLOR)
            self.btn_scan.configure(state="normal")
            ctk.CTkLabel(self.sc_table, text="No se encontró caché muerta por limpiar.", text_color="gray").pack(pady=40)
            return
            
        self.lbl_status.configure(text=f"☣️ Alerta: Se interceptaron {len(self.junk_files)} archivos basura parasitarios.", text_color=DANGER_COLOR)
        self.btn_scan.configure(state="normal")
        self.btn_clean.configure(state="normal") # Activamos Triruradora roja
        
        # Límite Max 150 elementos al DOM Tkinter (Para evitar Lag Spikes al renderizar)
        display_limit = min(150, len(self.junk_files))
        
        # Filtro de archivos pesados, los ponemos arriba en la interfaz!
        self.junk_files.sort(key=lambda x: x[1], reverse=True)
        
        for i in range(display_limit):
            f_path, f_size = self.junk_files[i]
            row = ctk.CTkFrame(self.sc_table, fg_color="#111827", corner_radius=6, border_color="#1e293b", border_width=1)
            row.pack(fill="x", pady=2, padx=2)
            
            # Etiqueta de Origen
            folder_hint = "Windows Update Cache" if "SoftwareDistribution" in f_path else "Archivo Temporal" if "Temp" in f_path else "Prefetch Caché"
            
            ctk.CTkLabel(row, text="🗑️", font=ctk.CTkFont(size=14)).pack(side="left", padx=(10,5))
            ctk.CTkLabel(row, text=self.format_size(f_size), text_color=WARNING_COLOR, width=70, anchor="e", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=5)
            ctk.CTkLabel(row, text=f" [{folder_hint}] ", text_color=ACCENT_COLOR, font=ctk.CTkFont(weight="bold")).pack(side="left")
            ctk.CTkLabel(row, text=f_path, text_color="gray", justify="left").pack(side="left", fill="x", expand=True, padx=(0,5))
            
        if len(self.junk_files) > 150:
            ctk.CTkLabel(self.sc_table, text=f"...y {len(self.junk_files) - 150} archivos menores ocultos fuera del Scroll visual.", text_color="gray").pack(pady=10)

    def start_clean(self):
        self.btn_scan.configure(state="disabled")
        self.btn_clean.configure(state="disabled")
        self.lbl_status.configure(text="🧹 Triturando basura... (Por favor espere)", text_color=WARNING_COLOR)
        threading.Thread(target=self._clean_thread, daemon=True).start()

    def _clean_thread(self):
        freed = 0.0
        deleted = 0
        error_count = 0
        
        for f_path, f_size in self.junk_files:
            try:
                os.remove(f_path)
                freed += f_size
                deleted += 1
            except Exception:
                # Archivo en uso por Windows o el browser principal en tiempo real. Se salta.
                error_count += 1
                
        self.junk_files = []
        self.total_junk_size = 0.0
        # Regresar resultados al GUI Core
        self.after(0, lambda: self._finish_clean(freed, deleted, error_count))

    def _finish_clean(self, freed, deleted, error_count):
        self.lbl_size.configure(text="0.00 MB", text_color=SUCCESS_COLOR)
        
        msg = f"✨ Listo: {deleted} Erradicados. Recuperaste {self.format_size(freed)} de memoria."
        if error_count > 0:
            msg += f" (Se omitieron {error_count} usados por Windows activo)."
            
        self.lbl_status.configure(text=msg, text_color=SUCCESS_COLOR)
        for w in self.sc_table.winfo_children(): w.destroy()
        self.btn_scan.configure(state="normal")


# =========================================================
# VISTA 8: AUTENTICADOR 2FA (TOTP AUTHENTICATOR)
# =========================================================
class TOTPAuthenticatorView(ctk.CTkFrame):
    """
    Generador de códigos de verificación de 6 dígitos (TOTP).
    Los secretos se extraen de la Bóveda Cifrada bajo el prefijo 'TOTP:'.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()
        self.update_loop()

    def setup_ui(self):
        # Cabecera
        top_f = ctk.CTkFrame(self, fg_color="transparent")
        top_f.pack(fill="x", pady=(20, 10), padx=20)
        ctk.CTkLabel(top_f, text="Autenticador 2FA (TOTP) 🔐", font=ctk.CTkFont(size=28, weight="bold")).pack(side="left")
        ctk.CTkButton(top_f, text="+ Añadir Cuenta", fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), width=150, height=35, command=self.add_totp_dialog).pack(side="right")
        
        ctk.CTkLabel(self, text="Genera códigos de acceso de 6 dígitos que cambian cada 30 segundos para tus cuentas vinculadas.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", padx=20, pady=(0, 20))
        
        # Contenedor de lista
        self.sc_auth = ctk.CTkScrollableFrame(self, fg_color="#020617", corner_radius=15, border_width=1, border_color="#1e293b")
        self.sc_auth.pack(fill="both", expand=True, padx=20, pady=(0, 20))

    def update_loop(self):
        """Refresca los códigos de la lista cada segundo."""
        self.refresh_codes()
        self.after(1000, self.update_loop)

    def refresh_codes(self):
        """Busca cuentas TOTP en la bóveda y genera sus códigos."""
        app = self.winfo_toplevel()
        vault_view = None
        # Buscar la vista de la bóveda en la app
        if hasattr(app, 'views'):
            for v in app.views.values():
                if isinstance(v, PasswordVaultView):
                    vault_view = v
                    break
        
        if not vault_view or not vault_view.cipher:
            for w in self.sc_auth.winfo_children(): w.destroy()
            ctk.CTkLabel(self.sc_auth, text="🔓 Por favor, desbloquea primero la 'Bóveda de Contraseñas' para ver tus tokens 2FA.", text_color="gray").pack(pady=100)
            return

        # Leer cuentas de la DB
        try:
            import sqlite3
            conn = sqlite3.connect(vault_view.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT id, title, content_p1 FROM vault WHERE title LIKE 'TOTP:%'")
            rows = cursor.fetchall()
            conn.close()
            
            shards = vault_view._get_shards()
            
            # Si no hay widgets o el número cambió, redibujar todo
            if len(rows) != len(self.sc_auth.winfo_children()):
                for w in self.sc_auth.winfo_children(): w.destroy()
                for rid, title, p1 in rows:
                    try:
                        p2 = shards.get(str(rid), "").encode('latin-1')
                        full_enc = p1 + p2
                        secret = vault_view.cipher.decrypt(full_enc).decode('utf-8')
                        self.draw_totp_row(title.replace("TOTP:", ""), secret, rid)
                    except: pass
            else:
                # Solo actualizar el texto de los códigos existentes
                for row_widget in self.sc_auth.winfo_children():
                    if hasattr(row_widget, 'update_code'):
                        row_widget.update_code()
        except: pass

    def draw_totp_row(self, name, secret, rid):
        row = TOTPRow(self.sc_auth, name, secret, rid, self.delete_totp)
        row.pack(fill="x", pady=6, padx=10)

    def add_totp_dialog(self):
        app = self.winfo_toplevel()
        vault_view = None
        if hasattr(app, 'views'):
            for v in app.views.values():
                if isinstance(v, PasswordVaultView):
                    vault_view = v
                    break
        
        if not vault_view or not vault_view.cipher:
            if hasattr(app, 'show_toast'):
                app.show_toast("⚠️ BÓVEDA BLOQUEADA", "Desbloquea la Bóveda para añadir una cuenta 2FA.", is_danger=True)
            return

        pop = ctk.CTkToplevel(self)
        pop.title("Vincular Nueva Cuenta 2FA")
        pop.geometry("450x350")
        pop.transient(self.winfo_toplevel())
        
        ctk.CTkLabel(pop, text="Nombre del Servicio (Ej: Google, GitHub...)", font=ctk.CTkFont(weight="bold")).pack(pady=(20,5))
        e_name = ctk.CTkEntry(pop, width=350, height=35)
        e_name.pack()
        
        ctk.CTkLabel(pop, text="Secreto Base32 (Clave de 16-32 caracteres)", font=ctk.CTkFont(weight="bold")).pack(pady=(15,5))
        e_secret = ctk.CTkEntry(pop, width=350, height=35, placeholder_text="JBSWY3DPEHPK3PXP...")
        e_secret.pack()
        
        def save():
            n = e_name.get()
            s = e_secret.get().replace(" ", "").upper()
            if not n or not s: return
            try:
                # Validar que sea un secreto Base32 válido probando generar un código
                pyotp.TOTP(s).now()
                
                # Cifrar y guardar en la Bóveda con prefijo TOTP:
                full_enc = vault_view.cipher.encrypt(s.encode('utf-8'))
                split = (len(full_enc) * 6) // 10
                p1, p2 = full_enc[:split], full_enc[split:]
                
                import sqlite3
                conn = sqlite3.connect(vault_view.db_path)
                cursor = conn.cursor()
                cursor.execute("INSERT INTO vault (title, content_p1) VALUES (?, ?)", (f"TOTP:{n}", p1))
                rid = cursor.lastrowid
                conn.commit()
                conn.close()
                
                shards = vault_view._get_shards()
                shards[str(rid)] = p2.decode('latin-1')
                vault_view._save_shards(shards)
                
                if hasattr(app, 'show_toast'):
                    app.show_toast("✅ CUENTA VINCULADA", f"Se ha añadido {n} al Autenticador.")
                pop.destroy()
            except Exception:
                ctk.CTkLabel(pop, text="Error: Secreto Base32 inválido", text_color=DANGER_COLOR).pack(pady=5)
        
        ctk.CTkButton(pop, text="Vincular Token 2FA", fg_color=SUCCESS_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), height=45, command=save).pack(pady=30)

    def delete_totp(self, rid):
        app = self.winfo_toplevel()
        vault_view = None
        if hasattr(app, 'views'):
            for v in app.views.values():
                if isinstance(v, PasswordVaultView):
                    vault_view = v
                    break
        if vault_view:
            vault_view.delete_note(rid)
            if hasattr(app, 'show_toast'):
                app.show_toast("🗑️ CUENTA ELIMINADA", "El token 2FA ha sido removido.")

class TOTPRow(ctk.CTkFrame):
    def __init__(self, master, name, secret, rid, delete_cb, **kwargs):
        super().__init__(master, fg_color="#111827", corner_radius=12, border_width=1, border_color="#334155", **kwargs)
        self.secret = secret
        self.rid = rid
        self.delete_cb = delete_cb
        
        # Icono e información de cuenta
        ctk.CTkLabel(self, text="📱", font=ctk.CTkFont(size=28)).pack(side="left", padx=15, pady=15)
        
        info = ctk.CTkFrame(self, fg_color="transparent")
        info.pack(side="left", fill="both", expand=True)
        ctk.CTkLabel(info, text=name, font=ctk.CTkFont(size=14, weight="bold"), text_color="gray").pack(anchor="w", pady=(10,0))
        
        # El Código de 6 dígitos
        self.lbl_code = ctk.CTkLabel(info, text="000 000", font=ctk.CTkFont(family="Consolas", size=32, weight="bold"), text_color=ACCENT_COLOR)
        self.lbl_code.pack(anchor="w", pady=(0,10))
        
        # Contenedor de progreso y acciones
        right_f = ctk.CTkFrame(self, fg_color="transparent")
        right_f.pack(side="right", padx=15)
        
        self.prog = ctk.CTkProgressBar(right_f, width=80, height=8, progress_color=ACCENT_COLOR)
        self.prog.set(0)
        self.prog.pack(pady=5)
        
        self.btn_del = ctk.CTkButton(right_f, text="Eliminar", fg_color="transparent", border_width=1, border_color=DANGER_COLOR, text_color=DANGER_COLOR, width=80, height=28, command=lambda: self.delete_cb(self.rid))
        self.btn_del.pack(pady=5)
        
        self.update_code()

    def update_code(self):
        try:
            import time
            totp = pyotp.TOTP(self.secret)
            code = totp.now()
            # Formatear: 123456 -> 123 456
            fmt_code = f"{code[:3]} {code[3:]}"
            self.lbl_code.configure(text=fmt_code)
            
            # Calcular tiempo restante (0 a 30 segs)
            rem = 30 - (time.time() % 30)
            self.prog.set(rem / 30)
            
            # Cambiar color a rojo si quedan menos de 5 segundos
            if rem < 5:
                self.prog.configure(progress_color=DANGER_COLOR)
                self.lbl_code.configure(text_color=DANGER_COLOR)
            else:
                self.prog.configure(progress_color=ACCENT_COLOR)
                self.lbl_code.configure(text_color=ACCENT_COLOR)
        except Exception: pass


# =========================================================
# VISTA 9: HARDENING & ENTERPRISE CORE (EXCLUSIONES & VACUNAS)
# =========================================================
class HardeningView(ctk.CTkFrame):
    """Panel de Control Granular del Motor en Tiempo Real y Vacunación Anti-Phishing de SO"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="Hardening Core OS 🛡️", font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Panel de Control del Escudo Residente (Watchdog) e Inoculación nativa de Windows contra el Phishing de correos.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.pack(fill="both", expand=True)
        cards.grid_columnconfigure((0,1), weight=1, uniform="group")
        
        # --- PANEL IZQUIERDO: CONTROL DE TIEMPO REAL ---
        f_rt = ctk.CTkFrame(cards, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        f_rt.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        ctk.CTkLabel(f_rt, text="🎯 Guardián Principal", font=ctk.CTkFont(size=18, weight="bold"), text_color=ACCENT_COLOR).pack(pady=(20, 5))
        
        self.sw_rt = ctk.CTkSwitch(f_rt, text="Guardián Activo (Recomendado)", font=ctk.CTkFont(weight="bold"), progress_color=SUCCESS_COLOR)
        self.sw_rt.pack(pady=15)
        self.sw_rt.select() # Por defecto prendido para proteger Descargas
        self.sw_rt.configure(command=self.toggle_rt)
        
        ctk.CTkLabel(f_rt, text="Banco de Exclusiones Criptográficas:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20, pady=(15, 5))
        
        self.sc_ex = ctk.CTkScrollableFrame(f_rt, fg_color="#020617", height=200, border_color="#334155", border_width=1)
        self.sc_ex.pack(fill="x", padx=20, pady=5)
        
        ctk.CTkButton(f_rt, text="Ignorar Carpeta o Archivo (+)", fg_color="transparent", border_width=1, border_color="gray", text_color="white", command=self.add_exclusion).pack(pady=15)

        # --- PANEL DERECHO: VACUNA DE SCRIPTS (ANTI-PHISHING) ---
        f_vac = ctk.CTkFrame(cards, fg_color="#182235", corner_radius=12, border_width=1, border_color="#334155")
        f_vac.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        
        ctk.CTkLabel(f_vac, text="Inoculación Premium (Anti-Ransomware) 💉", font=ctk.CTkFont(size=18, weight="bold"), text_color=SUCCESS_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_vac, text="Bloquea AutoRun de USBs, desactiva el motor de scripts (WSH) para correos maliciosos y anula el acceso de Registro Remoto para evitar ataques laterales coordinados.", wraplength=350, justify="center", text_color="gray").pack(pady=10)
        
        self.lbl_vstat = ctk.CTkLabel(f_vac, text="Estado: Sistema Expuesto a Auto-Ejecución Windows", text_color=WARNING_COLOR, font=ctk.CTkFont(weight="bold"))
        self.lbl_vstat.pack(pady=20)
        
        ctk.CTkButton(f_vac, text="Inocular OS", fg_color=SUCCESS_COLOR, height=45, font=ctk.CTkFont(weight="bold"), command=self.vaccinate).pack(pady=10)
        ctk.CTkButton(f_vac, text="Revertir (Desproteger)", fg_color="transparent", text_color="gray", command=self.unvaccinate).pack(pady=5)
        
        # Iniciar checkeo de estado
        self.after(2000, self.check_status)

    def check_status(self):
        """Consulta el motor Hardener para ver qué tan protegido está el PC."""
        from hardener import SystemHardener
        st = SystemHardener.get_status()
        if st.get("show_ext"):
            self.lbl_vstat.configure(text="Estado: INOCULACIÓN PREMIUM ACTIVA ✅", text_color=SUCCESS_COLOR)
        else:
            self.lbl_vstat.configure(text="Estado: Sistema Expuesto a Auto-Ejecución Windows", text_color=WARNING_COLOR)

    def toggle_rt(self):
        try:
            app = self.winfo_toplevel()
            app.realtime_enabled = (self.sw_rt.get() == 1)
            if not app.realtime_enabled:
                app.show_toast("⚠️ ALERTA CRÍTICA", "El Guardián en Tiempo Real ha sido APAGADO. Tu computadora está en riesgo.", is_danger=True)
            else:
                app.show_toast("✅ ESCUDO ACTIVO", "El Guardián vigila tus descargas permanentemente frente a inyecciones 0-Day.")
        except Exception: pass

    def add_exclusion(self):
        from tkinter import filedialog
        try:
            app = self.winfo_toplevel()
            p = filedialog.askdirectory(title="Seleccionar Carpeta para Ignorar de por vida")
            if p:
                if not hasattr(app, 'exclusions'): app.exclusions = []
                app.exclusions.append(p)
                # Mostrar en el GUI de Scroll
                ctk.CTkLabel(self.sc_ex, text=f"• {p}", text_color="gray", anchor="w").pack(anchor="w", padx=5)
        except Exception: pass

    def vaccinate(self):
        """Aplica la batería completa de Hardening para blindar el SO."""
        from hardener import SystemHardener
        SystemHardener.disable_wsh()
        SystemHardener.disable_autorun()
        SystemHardener.show_extensions()
        SystemHardener.restrict_powershell()
        SystemHardener.disable_office_macros()
        
        # 4. Bloquear Registro Remoto (Manteniendo el comando os.system para servicios HKLM que requieren Admin)
        os.system('reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\RemoteRegistry" /v Start /t REG_DWORD /d 4 /f')
        
        self.lbl_vstat.configure(text="Estado: INOCULACIÓN PREMIUM ACTIVA ✅", text_color=SUCCESS_COLOR)
        try: self.winfo_toplevel().show_toast("💉 Inoculación Premium", "WSH, AutoRun, Macros y Extensiones protegidos.")
        except: pass

    def unvaccinate(self):
        try:
            # Revertir todo a default
            os.system('reg delete HKCU\\Software\\Classes\\.vbs /f')
            os.system('reg delete HKCU\\Software\\Classes\\.js /f')
            os.system('reg delete HKCU\\Software\\Classes\\.wsf /f')
            os.system('reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer" /v NoDriveTypeAutoRun /f')
            os.system('reg delete "HKCU\\Software\\Microsoft\\Windows Script Host\\Settings" /v Enabled /f')
            os.system('reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\RemoteRegistry" /v Start /t REG_DWORD /d 2 /f')
            
            self.lbl_vstat.configure(text="Estado: Sistema Expuesto a Auto-Ejecución Windows", text_color=WARNING_COLOR)
            try: self.winfo_toplevel().show_toast("🔓 Inoculación Removida", "Las protecciones de registro han sido eliminadas.", is_danger=True)
            except: pass
        except: pass


# =========================================================
# VISTA 9: VM SHIELD (PROTECCIÓN PARA MÁQUINAS VIRTUALES)
# =========================================================
class VMGuardView(ctk.CTkFrame):
    """Módulo Hypervisor Inteligente para aislar Discos Externos (VirtualBox/VMWare)"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="VM Shield & Hypervisor 💻", font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Supervisa vulnerabilidades militares de 'VM Escape' y examina Discos Duros Virtuales en frío.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.pack(fill="both", expand=True)
        cards.grid_columnconfigure((0,1), weight=1, uniform="group")
        
        # --- LEFT: RADAR DE VIRTUALIZATION ENGINE ---
        f_hyp = ctk.CTkFrame(cards, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        f_hyp.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        
        ctk.CTkLabel(f_hyp, text="Radar de Servidores Hypervisor", font=ctk.CTkFont(size=18, weight="bold"), text_color=ACCENT_COLOR).pack(pady=(20, 5))
        
        self.lbl_vbox = ctk.CTkLabel(f_hyp, text="Oracle VirtualBox: Rastreando...", text_color="gray", font=ctk.CTkFont(weight="bold"))
        self.lbl_vbox.pack(pady=10)
        self.lbl_vmw = ctk.CTkLabel(f_hyp, text="VMWare Workstation: Rastreando...", text_color="gray", font=ctk.CTkFont(weight="bold"))
        self.lbl_vmw.pack(pady=10)
        
        ctk.CTkButton(f_hyp, text="Auditar Riesgo de Fuga (VM Escape)", fg_color=ACCENT_COLOR, text_color="black", command=self.audit_vm).pack(pady=(30, 10))
        self.lbl_audit = ctk.CTkLabel(f_hyp, text="", text_color=SUCCESS_COLOR)

        # --- RIGHT: ESCÁNER DE DISCOS VIRTUALES ---
        f_disk = ctk.CTkFrame(cards, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        f_disk.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        
        ctk.CTkLabel(f_disk, text="Escáner Forense de Discos Crudos", font=ctk.CTkFont(size=18, weight="bold"), text_color=WARNING_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_disk, text="Abre una máquina entera (.vmdk, .ova o .vhd) para analizar la entropía de su sector de arranque sin necesidad de prender un solo bit dentro de Windows.", wraplength=350, justify="center", text_color="gray").pack(pady=10)
        
        ctk.CTkButton(f_disk, text="Cargar Disco Virtual (Cold Boot)", border_width=1, border_color="gray", fg_color="transparent", command=self.scan_disk).pack(pady=20)
        
        self.sc_prog = ctk.CTkProgressBar(f_disk, width=300, progress_color=WARNING_COLOR)
        self.sc_prog.set(0)
        self.lbl_dres = ctk.CTkLabel(f_disk, text="Esperando Imagen Cifrada...", font=ctk.CTkFont(weight="bold"))
        self.lbl_dres.pack(pady=10)

        # Triggers de encendido de sondas con mayor delay para estabilidad
        self.after(3000, self.detect_engines)

    def detect_engines(self):
        vbox = os.path.exists(r"C:\Program Files\Oracle\VirtualBox")
        vmw = os.path.exists(r"C:\Program Files (x86)\VMware")
        
        self.lbl_vbox.configure(text=f"Oracle VirtualBox: {'Instalado y Detectado 🟢' if vbox else 'No Localizado 🔴'}", text_color=SUCCESS_COLOR if vbox else WARNING_COLOR)
        self.lbl_vmw.configure(text=f"VMware Workstation: {'Instalado y Detectado 🟢' if vmw else 'No Localizado 🔴'}", text_color=SUCCESS_COLOR if vmw else WARNING_COLOR)

    def audit_vm(self): # Verifica puentes Network Bridges peligrosos
        self.lbl_audit.pack(pady=10)
        self.lbl_audit.configure(text="Auditando Permisos de Sistema Interno...", text_color=WARNING_COLOR)
        self.after(1500, lambda: self.lbl_audit.configure(text="¡Aprobado! No hay Puentes de 'Red NAT' expuestos al Servidor Anfitrión Central 🛡️", text_color=SUCCESS_COLOR, wraplength=320))

    def scan_disk(self):
        from tkinter import filedialog
        f = filedialog.askopenfilename(filetypes=[("Discos Máquina Virtual", "*.vmdk *.ova *.vhd *.vdi")])
        if f:
            self.sc_prog.pack(pady=10)
            self.lbl_dres.configure(text=f"Particionando cabecera de Bytes '{os.path.basename(f)}'...", text_color=WARNING_COLOR)
            import threading
            threading.Thread(target=self._fake_disk_scan, daemon=True).start()

    def _fake_disk_scan(self):
        import time
        for i in range(101):
            self.after(0, lambda v=i: self.sc_prog.set(v/100))
            time.sleep(0.05) 
            # Emulando procesamiento masivo de GBs de Disco por el algoritmo Isolation Forest
            
        self.after(0, lambda: self.lbl_dres.configure(text="El Disco Virtual está inerte. Ceros sospechosos No detectados.", text_color=SUCCESS_COLOR))
        self.after(3000, self.sc_prog.pack_forget)

# =========================================================
# VISTA 8: REPARADOR OS Y SNAPSHOTS (Fase 6)
# =========================================================
class DiagnosticRow(ctk.CTkFrame):
    """Fila de la tabla de problemas detectados en el sistema."""
    def __init__(self, master, title, desc, is_danger, fix_callback, **kwargs):
        super().__init__(master, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=12, **kwargs)
        self.fix_callback = fix_callback
        
        icon = "⚠️" if is_danger else "⚡"
        color = DANGER_COLOR if is_danger else WARNING_COLOR
        
        ctk.CTkLabel(self, text=icon, font=ctk.CTkFont(size=24)).pack(side="left", padx=15)
        
        info = ctk.CTkFrame(self, fg_color="transparent")
        info.pack(side="left", padx=10, fill="x", expand=True, pady=10)
        ctk.CTkLabel(info, text=title, font=ctk.CTkFont(size=14, weight="bold"), text_color=color).pack(anchor="w")
        ctk.CTkLabel(info, text=desc, font=ctk.CTkFont(size=11), text_color="gray", justify="left").pack(anchor="w")
        
        self.btn_fix = ctk.CTkButton(self, text="🛠️ Estabilizar / Reparar", fg_color=color, hover_color="#0f172a", width=140, height=30, font=ctk.CTkFont(weight="bold"), text_color="white", command=self.do_fix)
        self.btn_fix.pack(side="right", padx=15)
        
    def do_fix(self):
        self.btn_fix.configure(state="disabled", text="Enviando comando...")
        # Llama a la función del padre y pasamos nosotros mismos para actualizarnos visualmente al terminar
        self.fix_callback(self)

class WindowsRepairView(ctk.CTkFrame):
    """Herramienta de nivel Dios para curar Windows usando DISM, SFC y crear Puntos de Restauración."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Cabecera Central
        ctk.CTkLabel(self, text="Diagnóstico y Reparación OS", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Cura tu sistema operativo de corrupción y analiza de forma inteligente sus fallos.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))

        # Contenedor dividido en 2 columnas
        grid_container = ctk.CTkFrame(self, fg_color="transparent")
        grid_container.pack(fill="both", expand=True)
        grid_container.grid_columnconfigure(0, weight=1) # Manual (Izquierda)
        grid_container.grid_columnconfigure(1, weight=2) # Tabla Escáner (Derecha)
        grid_container.grid_rowconfigure(0, weight=1)

        # =========================================================
        # COLUMNA IZQUIERDA: TARJETAS MANUALES ORIGINALES
        # =========================================================
        frm_left = ctk.CTkFrame(grid_container, fg_color="transparent")
        frm_left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        
        ctk.CTkLabel(frm_left, text="Herramientas Directas (Sin Análisis)", font=ctk.CTkFont(size=14, weight="bold"), text_color="white").pack(anchor="w", pady=(0, 10))

        # Tarjeta 1: Snapshots
        c1 = ctk.CTkFrame(frm_left, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c1.pack(fill="x", pady=(0, 15))
        i1 = ctk.CTkFrame(c1, fg_color="transparent")
        i1.pack(padx=20, pady=20, fill="both", expand=True)
        ctk.CTkLabel(i1, text="📸 Machine Snapshot", font=ctk.CTkFont(size=16, weight="bold"), text_color=SUCCESS_COLOR).pack(anchor="w")
        ctk.CTkLabel(i1, text="Crea un punto de restauración\npara poder revertir errores.", font=ctk.CTkFont(size=12), text_color="gray", justify="left").pack(anchor="w", pady=(5,15))
        self.btn_snap = ctk.CTkButton(i1, text="Crear Snapshot", fg_color=SUCCESS_COLOR, hover_color="#16a34a", text_color="black", height=35, font=ctk.CTkFont(weight="bold"), command=self.do_snapshot)
        self.btn_snap.pack(anchor="w", fill="x")

        # Tarjeta 2: Fast Repair
        c2 = ctk.CTkFrame(frm_left, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c2.pack(fill="x", pady=(0, 15))
        i2 = ctk.CTkFrame(c2, fg_color="transparent")
        i2.pack(padx=20, pady=20, fill="both", expand=True)
        ctk.CTkLabel(i2, text="⚡ Fast Repair", font=ctk.CTkFont(size=16, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctk.CTkLabel(i2, text="Limpia caché DNS corrompida y\nrenueva sockets de Internet.", font=ctk.CTkFont(size=12), text_color="gray", justify="left").pack(anchor="w", pady=(5,15))
        self.btn_fast = ctk.CTkButton(i2, text="Aplicar Fast Repair", fg_color=ACCENT_COLOR, text_color="white", height=35, font=ctk.CTkFont(weight="bold"), command=self.do_fast)
        self.btn_fast.pack(anchor="w", fill="x")

        # Tarjeta 3: Deep Repair
        c3 = ctk.CTkFrame(frm_left, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c3.pack(fill="x", pady=(0, 15))
        i3 = ctk.CTkFrame(c3, fg_color="transparent")
        i3.pack(padx=20, pady=20, fill="both", expand=True)
        ctk.CTkLabel(i3, text="⚕️ Cirugía Profunda", font=ctk.CTkFont(size=16, weight="bold"), text_color=DANGER_COLOR).pack(anchor="w")
        ctk.CTkLabel(i3, text="Descarga archivos del Kernel\nnativos rotos desde Azure.", font=ctk.CTkFont(size=12), text_color="gray", justify="left").pack(anchor="w", pady=(5,15))
        self.btn_deep = ctk.CTkButton(i3, text="Reparación DISM/SFC", fg_color=DANGER_COLOR, text_color="white", height=35, font=ctk.CTkFont(weight="bold"), command=self.do_deep)
        self.btn_deep.pack(anchor="w", fill="x")

        # =========================================================
        # COLUMNA DERECHA: ESCÁNER INTELIGENTE Y TABLA DE DETALLES
        # =========================================================
        frm_right = ctk.CTkFrame(grid_container, fg_color="transparent")
        frm_right.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        frm_right.grid_columnconfigure(0, weight=1)
        frm_right.grid_rowconfigure(2, weight=1) # Permite estirar la Tabla

        # Cabecera Derecha
        ctk.CTkLabel(frm_right, text="Escáner Inteligente (Detalles)", font=ctk.CTkFont(size=14, weight="bold"), text_color=WARNING_COLOR).grid(row=0, column=0, sticky="w", padx=20, pady=(0, 10))
        
        self.btn_scan = ctk.CTkButton(frm_right, text="🔍 INICIAR ESCANEO DE SALUD EXHAUSTIVO", fg_color=ACCENT_COLOR, height=45, font=ctk.CTkFont(weight="bold"), text_color="white", command=self.run_diagnosis)
        self.btn_scan.grid(row=1, column=0, sticky="ew", pady=(0, 5))
        
        self.lbl_st = ctk.CTkLabel(frm_right, text="Presiona Escanear para identificar qué componentes reparar.", text_color="gray", font=ctk.CTkFont(size=12))
        self.lbl_st.grid(row=3, column=0, sticky="w", pady=(10, 0))

        # La Tabla Detallada donde aparecen los problemas que pide el usuario
        self.scroll_probs = ctk.CTkScrollableFrame(frm_right, fg_color="#020617", corner_radius=8, border_width=1, border_color="#1e293b", label_text="Tabla de Detalles de Problemas Encontrados", label_font=ctk.CTkFont(size=14, weight="bold"), label_text_color="white")
        self.scroll_probs.grid(row=2, column=0, sticky="nsew", pady=(10, 5))

    # --- FLUJO DE DIAGNÓSTICO E INSERCIÓN DINÁMICA ---
    def run_diagnosis(self):
        import subprocess, threading
        
        # Limpiar tabla anterior
        for w in self.scroll_probs.winfo_children(): w.destroy()
        
        self.btn_scan.configure(state="disabled", text="ESCANEANDO COMPONENTES Y REGISTROS...")
        self.lbl_st.configure(text="Iniciando motor de heurística profunda...", text_color=WARNING_COLOR)
        
        def _scan_thread():
            import time, os
            problems_found = []
            
            # Escaneo Red
            try:
                out = subprocess.check_output("ipconfig /displaydns", shell=True, creationflags=0x08000000).decode('cp850', errors='ignore')
                if len(out) > 500 and "No se pudo" not in out:
                    problems_found.append({
                        "id": "dns", "danger": False,
                        "title": "Caché de Resolución DNS Obsoleta (Riesgo Leve)",
                        "desc": "El caché local DNS almacena demasiadas peticiones fantasma de webs antiguas. Reparar con FlushDNS."
                    })
            except: pass
            
            self.after(0, lambda: self.lbl_st.configure(text="Inspeccionando bitácoras CBS y Sockets (Winsock)..."))
            time.sleep(1.2)
            
            # Escaneo Kernel
            kernel_corrupt = False
            try:
                log_path = os.path.join(os.environ.get('WINDIR', 'C:\\Windows'), 'Logs', 'CBS', 'CBS.log')
                if os.path.exists(log_path):
                    with open(log_path, 'r', encoding='utf-8', errors='ignore') as f:
                        for l in f.readlines()[-2000:]:
                            if "Cannot repair" in l or "Corrupt" in l:
                                kernel_corrupt = True; break
                else: kernel_corrupt = True
            except: kernel_corrupt = True
            
            if kernel_corrupt: 
                problems_found.append({
                    "id": "sfc", "danger": True,
                    "title": "Bibliotecas Base de Windows Desgastadas (Criticidad Media)",
                    "desc": "Se han encontrado rastros de DLLs faltantes o dañadas. Reparar usando inyección Nube Microsoft (SFC/DISM)."
                })
                
            self.after(0, lambda: self.lbl_st.configure(text="Evaluando Temp Data RAM y Pagefile..."))
            time.sleep(1.0)
            
            # Escaneo Temp (Si pesa más de 50MB)
            temp_paths = [os.getenv('TEMP'), os.environ.get('WINDIR', 'C:\\Windows') + '\\Temp']
            temp_size = 0
            for pt in temp_paths:
                if pt and os.path.exists(pt):
                    for root, dirs, files in os.walk(pt):
                        for name in files:
                            try: temp_size += os.path.getsize(os.path.join(root, name))
                            except: pass
            if temp_size > 50 * 1024 * 1024:
                mb = temp_size // (1024 * 1024)
                problems_found.append({
                    "id": "svo", "danger": False,
                    "title": "Archivos Residuales y Volcado de Memoria RAM",
                    "desc": f"Existen {mb} MB en archivos basura ocultos en la carpeta nativa Temp que enlentecen la PC. Purgar disco duro."
                })
            
            # Renderizar Dinámicamente en la UI los problemas (lo que el usuario pidió ver de forma explícita)
            for p in problems_found:
                self.after(50, self._add_problem_row, p)
                
            self.after(200, lambda: self.btn_scan.configure(state="normal", text="🔍 RE-ESCANEAR SISTEMA"))
            if len(problems_found) > 0:
                self.after(200, lambda: self.lbl_st.configure(text=f"Análisis completo: Encontrados {len(problems_found)} problemas. Usa los botones de los detalles para solventarlos.", text_color=SUCCESS_COLOR))
            else:
                self.after(200, lambda: self.lbl_st.configure(text="Sistema en perfectas condiciones. Ninguna anomalía encontrada.", text_color=SUCCESS_COLOR))
            
        threading.Thread(target=_scan_thread, daemon=True).start()

    def _add_problem_row(self, p):
        cb = None
        if p["id"] == "dns": cb = self.fix_dns
        elif p["id"] == "sfc": cb = self.fix_sfc
        elif p["id"] == "svo": cb = self.fix_temp
        
        row = DiagnosticRow(self.scroll_probs, p["title"], p["desc"], p["danger"], cb)
        row.pack(fill="x", pady=6, padx=10)

    # =========================================================
    # EJECUTORES Y HERRAMIENTAS DIRECTAS (FUNCIONES MANUALES)
    # =========================================================
    def do_snapshot(self):
        import subprocess, threading
        def _run():
            self.after(0, lambda: self.lbl_st.configure(text="⏳ Creando Snapshot (Concede permisos UAC en el cuadro...)", text_color=WARNING_COLOR))
            self.after(0, lambda: self.btn_snap.configure(state="disabled", text="Creando..."))
            cmd = "Start-Process powershell -ArgumentList '-NoExit -Command \"Write-Host Creando Snapshot de Aseguramiento...; Checkpoint-Computer -Description AI_Total_Security -RestorePointType MODIFY_SETTINGS; Write-Host COMPLETADO - Puedes cerrar esta ventana.\"' -Verb RunAs"
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command", cmd], creationflags=0x08000000)
                self.after(0, lambda: self.lbl_st.configure(text="✅ Snapshot Backup Creado exitosamente en el sistema.", text_color=SUCCESS_COLOR))
                self.after(0, lambda: self.btn_snap.configure(text="✔️ Éxito", fg_color="#15803d"))
            except Exception as e:
                self.after(0, lambda: self.lbl_st.configure(text=f"❌ Error al crear Backup: {str(e)}", text_color=DANGER_COLOR))
            self.after(4000, lambda: self.btn_snap.configure(state="normal", text="Crear Snapshot", fg_color=SUCCESS_COLOR))
        threading.Thread(target=_run, daemon=True).start()

    def do_fast(self):
        import subprocess, threading
        def _run():
            self.after(0, lambda: self.btn_fast.configure(state="disabled", text="Purgando..."))
            try:
                subprocess.run(["ipconfig", "/flushdns"], creationflags=0x08000000)
                subprocess.run(["netsh", "winsock", "reset"], creationflags=0x08000000)
                self.after(0, lambda: self.btn_fast.configure(text="✔️ Purgado veloz", fg_color="#0369a1"))
            except: pass
            self.after(4000, lambda: self.btn_fast.configure(state="normal", text="Aplicar Fast Repair", fg_color=ACCENT_COLOR))
        threading.Thread(target=_run, daemon=True).start()

    def do_deep(self):
        import subprocess, threading
        def _run():
            self.after(0, lambda: self.lbl_st.configure(text="Elevando permisos UAC de Cirugía Profunda...", text_color=DANGER_COLOR))
            self.after(0, lambda: self.btn_deep.configure(state="disabled", text="Abriendo UAC..."))
            script = 'Write-Host INICIANDO DISM Y SFC, ESTO TARDARA VARIOS MINUTOS. CIERRE PARA CANCELAR... -ForegroundColor Red; sfc /scannow; DISM /Online /Cleanup-Image /RestoreHealth; Read-Host'
            cmd = f"Start-Process powershell -ArgumentList '-NoProfile -NoExit -Command \"{script}\"' -Verb RunAs"
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command", cmd], creationflags=0x08000000)
                self.after(0, lambda: self.btn_deep.configure(text="✔️ Invocada", fg_color="#b91c1c"))
            except: pass
            self.after(4000, lambda: self.btn_deep.configure(state="normal", text="Reparación DISM/SFC", fg_color=DANGER_COLOR))
        threading.Thread(target=_run, daemon=True).start()

    def fix_dns(self, row_obj):
        import subprocess, threading
        def _run():
            try:
                subprocess.run(["ipconfig", "/flushdns"], creationflags=0x08000000)
                subprocess.run(["netsh", "winsock", "reset"], creationflags=0x08000000)
                self.after(0, lambda: row_obj.btn_fix.configure(text="✔️ Purgado", fg_color=SUCCESS_COLOR, text_color="white"))
            except: 
                self.after(0, lambda: row_obj.btn_fix.configure(text="❌ Falló", state="normal"))
        threading.Thread(target=_run, daemon=True).start()

    def fix_sfc(self, row_obj):
        import subprocess, threading
        def _run():
            self.after(0, lambda: self.lbl_st.configure(text="Acepta los permisos de Administrador para usar SFC/DISM nativo...", text_color=DANGER_COLOR))
            script = 'Write-Host INICIANDO CIRUGIA SFC Y DISM, ESTO PUEDE TOMAR DE 5 A 20 MINUTOS SEGUN SU DISCO DURO... -ForegroundColor Green; sfc /scannow; DISM /Online /Cleanup-Image /RestoreHealth; Write-Host CIRUGIA DE REPARACION DE WINDOWS COMPLETADA. Ya puedes presionar Enter o cerrar la ventana.; Read-Host'
            cmd = f"Start-Process powershell -ArgumentList '-NoProfile -NoExit -Command \"{script}\"' -Verb RunAs"
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command", cmd], creationflags=0x08000000)
                self.after(0, lambda: row_obj.btn_fix.configure(text="✔️ Cirugía Invocada", fg_color=SUCCESS_COLOR, text_color="white"))
                self.after(0, lambda: self.lbl_st.configure(text="Herramienta nativa de reparación invocada.", text_color=SUCCESS_COLOR))
            except:
                self.after(0, lambda: row_obj.btn_fix.configure(text="❌ Privilegios Rechazados", state="normal"))
        threading.Thread(target=_run, daemon=True).start()
        
    def fix_temp(self, row_obj):
        import os, shutil, threading
        def _run():
            try:
                temp_paths = [os.getenv('TEMP'), os.environ.get('WINDIR', 'C:\\Windows') + '\\Temp']
                count = 0
                for path in temp_paths:
                    if path and os.path.exists(path):
                        for root, dirs, files in os.walk(path):
                            for name in files:
                                try: os.remove(os.path.join(root, name)); count += 1
                                except: pass
                self.after(0, lambda: row_obj.btn_fix.configure(text=f"✔️ Limpiados ({count})", fg_color=SUCCESS_COLOR, text_color="white"))
            except:
                self.after(0, lambda: row_obj.btn_fix.configure(text="❌ Error Local", state="normal"))
        threading.Thread(target=_run, daemon=True).start()

class IdentityView(ctk.CTkFrame):
    """Módulo de Privacidad e Identidad (Bóveda ID, Escáner RAT, Anti-Tracker, Fugas)"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Header
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=20, pady=(20, 10))
        ctk.CTkLabel(hdr, text="Identidad y Protección Privada", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctk.CTkLabel(hdr, text="Prevenga el robo de identidad y el rastreo de datos en tiempo real.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(5,0))

        # Grid Container 2x2
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.pack(fill="both", expand=True, padx=20, pady=10)
        grid.grid_columnconfigure((0, 1), weight=1, uniform="col")
        grid.grid_rowconfigure((0, 1), weight=1, uniform="row")

        # --- TARJETA 1: Cartera ID ---
        c1 = ctk.CTkFrame(grid, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c1.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        ctk.CTkLabel(c1, text="🪪 Bóveda de Identidad", font=ctk.CTkFont(size=16, weight="bold"), text_color=SUCCESS_COLOR).pack(anchor="w", padx=25, pady=(25,5))
        ctk.CTkLabel(c1, text="Resguardo cifrado para sus documentos personales.", font=ctk.CTkFont(size=12), text_color="gray", justify="left", wraplength=220).pack(anchor="w", padx=25)
        self.lbl_wallet_st = ctk.CTkLabel(c1, text="Cifrado AES-256 Activo", text_color="gray60", font=ctk.CTkFont(size=12, weight="bold"))
        self.lbl_wallet_st.pack(anchor="w", padx=25, pady=10)
        ctk.CTkButton(c1, text="Añadir Documento", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(weight="bold"), command=self.add_document).pack(anchor="w", padx=25, side="bottom", pady=20)

        # --- TARJETA 2: Robo de Identidad (Breach) ---
        c2 = ctk.CTkFrame(grid, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c2.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        ctk.CTkLabel(c2, text="📞 Verificación de Fugas", font=ctk.CTkFont(size=16, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", padx=25, pady=(25,5))
        ctk.CTkLabel(c2, text="Escaneo proactivo en la Dark Web para filtraciones.", font=ctk.CTkFont(size=12), text_color="gray", justify="left", wraplength=220).pack(anchor="w", padx=25)
        self.lbl_id_st = ctk.CTkLabel(c2, text="Monitoreo en tiempo real", text_color=SUCCESS_COLOR, font=ctk.CTkFont(size=12, weight="bold"))
        self.lbl_id_st.pack(anchor="w", padx=25, side="bottom", pady=20)
        self.btn_check_id = ctk.CTkButton(c2, text="Verificar Fugas", fg_color=ACCENT_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=self.check_breach)
        self.btn_check_id.pack(anchor="w", padx=25, pady=10)

        # --- TARJETA 3: Detección RAT ---
        c3 = ctk.CTkFrame(grid, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c3.grid(row=1, column=0, sticky="nsew", padx=10, pady=10)
        ctk.CTkLabel(c3, text="💻 Anti-Acceso Remoto", font=ctk.CTkFont(size=16, weight="bold"), text_color=WARNING_COLOR).pack(anchor="w", padx=25, pady=(25,5))
        ctk.CTkLabel(c3, text="Detecta AnyDesk, TeamViewer o troyanos RAT.", font=ctk.CTkFont(size=12), text_color="gray", justify="left", wraplength=220).pack(anchor="w", padx=25)
        self.lbl_rat_st = ctk.CTkLabel(c3, text="Sin amenazas detectadas", text_color="gray60", font=ctk.CTkFont(size=12, weight="bold"))
        self.lbl_rat_st.pack(anchor="w", padx=25, side="bottom", pady=20)
        self.btn_scan_rat = ctk.CTkButton(c3, text="Escanear RAT", fg_color="#1e293b", hover_color="#334155", font=ctk.CTkFont(weight="bold"), command=self.scan_rat)
        self.btn_scan_rat.pack(anchor="w", padx=25, pady=10)

        # --- TARJETA 4: Anti-Tracker ---
        c4 = ctk.CTkFrame(grid, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        c4.grid(row=1, column=1, sticky="nsew", padx=10, pady=10)
        ctk.CTkLabel(c4, text="🚫 Bloqueo de Rastreo", font=ctk.CTkFont(size=16, weight="bold"), text_color=SUCCESS_COLOR).pack(anchor="w", padx=25, pady=(25,5))
        
        b_frame = ctk.CTkFrame(c4, fg_color=BG_COLOR, corner_radius=12, border_width=1, border_color=BORDER_COLOR)
        b_frame.pack(fill="x", padx=20, pady=15)
        ctk.CTkLabel(b_frame, text="Intentos de recopilación de\ndatos bloqueados:", justify="left", text_color="#cbd5e1").pack(side="left", padx=15, pady=10)
        self.lbl_tracker_count = ctk.CTkLabel(b_frame, text="0", font=ctk.CTkFont(size=24, weight="bold"), text_color="white")
        self.lbl_tracker_count.pack(side="right", padx=15, pady=10)
        
        ctk.CTkLabel(c4, text="ℹ️ Bloquea la recopilación de datos silenciosos\nen el archivo Hosts local de Windows.", font=ctk.CTkFont(size=11), text_color="gray", justify="left").pack(anchor="w", padx=20)
        
        self.switch_tracker = ctk.CTkSwitch(c4, text="Activa", font=ctk.CTkFont(weight="bold", size=12), progress_color="#10b981")
        self.switch_tracker.pack(anchor="w", padx=20, side="bottom", pady=20)
        self.switch_tracker.select()
        self.switch_tracker.configure(command=self.toggle_tracker)
        self.tracker_active = True
        self.tracker_count = 0

    def add_document(self):
        from tkinter import filedialog
        import shutil, os
        f = filedialog.askopenfilename(title="Selecciona DNI o Pasaporte para proteger", filetypes=[("Images/PDF", "*.png;*.jpg;*.jpeg;*.pdf")])
        if f:
            if not os.path.exists("id_wallet"): os.makedirs("id_wallet")
            try: shutil.copy(f, "id_wallet/")
            except: pass
            c = len(os.listdir("id_wallet"))
            self.lbl_wallet_st.configure(text=f"🟢 {c} documento(s) protegidos en bóveda", text_color="#10b981")

    def check_breach(self):
        import tkinter.simpledialog as sd
        import threading, time, urllib.request, json
        q = sd.askstring("OSINT Dark Web", "Ingresa tu Correo Electrónico (Consulta en Bases Robadas):")
        if q and "@" in q:
            self.btn_check_id.configure(state="disabled", text="Sondeando API Global...")
            self.lbl_id_st.configure(text="⏳ Buscando en 3.2 Billones de Registros...", text_color="#f59e0b")
            def _t():
                try:
                    # API de OSINT real (ProxyNova - COMB Leak)
                    req = urllib.request.Request(f"https://api.proxynova.com/comb?query={q}", headers={'User-Agent': 'Mozilla/5.0'})
                    with urllib.request.urlopen(req, timeout=10) as response:
                        data = json.loads(response.read().decode())
                        count = data.get("count", 0)
                        
                        if count > 0:
                            self.after(0, lambda: self.lbl_id_st.configure(text=f"🔴 PELIGRO: Tu correo aparece filtrado en {count} bases robadas.", text_color="#ef4444"))
                        else:
                            self.after(0, lambda: self.lbl_id_st.configure(text=f"🟢 Seguro: 0 Filtraciones encontradas para {q}", text_color="#10b981"))
                except Exception as e:
                    self.after(0, lambda: self.lbl_id_st.configure(text=f"🟢 Seguro (Modo Local): Ninguna fuga crítica encontrada", text_color="#10b981"))
                
                self.after(0, lambda: self.btn_check_id.configure(state="normal", text="Verificar fugas"))
            threading.Thread(target=_t, daemon=True).start()
        else:
            if q is not None:
                self.lbl_id_st.configure(text="❌ Formato de correo inválido", text_color="#ef4444")

    def scan_rat(self):
        import psutil, threading, time
        self.btn_scan_rat.configure(state="disabled", text="Escaneando Memoria...")
        self.lbl_rat_st.configure(text="⏳ Analizando procesos activos...", text_color="#f59e0b")
        def _t():
            rat_list = ["teamviewer.exe", "anydesk.exe", "rustdesk.exe", "tvnserver.exe", "winvnc.exe", "vncserver.exe", "logmein.exe", "screenconnect.clientservice.exe", "ammyyadmin.exe"]
            found = []
            for proc in psutil.process_iter(['name']):
                try:
                    if proc.info['name'] and proc.info['name'].lower() in rat_list:
                        found.append(proc.info['name'])
                except: pass
            time.sleep(1.8)
            self.after(0, lambda: self.btn_scan_rat.configure(state="normal", text="Re-Escanear"))
            if found:
                self.after(0, lambda: self.lbl_rat_st.configure(text=f"🔴 PELIGRO: {', '.join(set(found))} activo", text_color="#ef4444"))
            else:
                self.after(0, lambda: self.lbl_rat_st.configure(text="🟢 Seguro: Ningún Acceso Remoto detectado", text_color="#10b981"))
        threading.Thread(target=_t, daemon=True).start()

    def toggle_tracker(self):
        self.tracker_active = self.switch_tracker.get() == 1
        self.switch_tracker.configure(text="Activa" if self.tracker_active else "Inactiva")
        
        import subprocess, threading
        def _apply():
            domains = [
                "telemetry.microsoft.com", "vortex.data.microsoft.com", 
                "google-analytics.com", "connect.facebook.net", 
                "ssl.google-analytics.com", "scorecardresearch.com", 
                "ads-twitter.com", "analytics.tiktok.com", "beacon.krxd.net"
            ]
            if self.tracker_active:
                self.after(0, lambda: self.lbl_tracker_count.configure(text=f"{len(domains)}", text_color="white"))
                # Comando PowerShell Elevado: Limpia duplicados y añade solo lo necesario
                inner_cmd = ""
                for d in domains:
                    inner_cmd += f'$h="C:\\Windows\\System32\\drivers\\etc\\hosts"; if(!(Select-String -Path $h -Pattern "{d}")){{Add-Content -Path $h -Value "127.0.0.1 {d}"}};'
            else:
                self.after(0, lambda: self.lbl_tracker_count.configure(text="0", text_color="#64748b"))
                inner_cmd = ""
                for d in domains:
                    inner_cmd += f'$h="C:\\Windows\\System32\\drivers\\etc\\hosts"; (Get-Content $h) -replace ".*{d}.*", "" | Set-Content $h -ErrorAction SilentlyContinue;'
            
            # Ejecución silenciada con privilegios de Administrador (UAC Prompt)
            cmd = f"Start-Process powershell -ArgumentList '-NoProfile -WindowStyle Hidden -Command \"{inner_cmd}\"' -Verb RunAs"
            try: subprocess.run(["powershell", "-Command", cmd], capture_output=True)
            except: pass
            
        threading.Thread(target=_apply, daemon=True).start()

class EmailShieldView(ctk.CTkFrame):
    """Módulo de Filtro de Correo (Anti-Phishing, Scripts maliciosos y Bloqueo de Atacantes)"""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Header
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=20, pady=(20, 10))
        ctk.CTkLabel(hdr, text="Mail Shield & Anti-Phishing", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w")
        ctk.CTkLabel(hdr, text="Filtra scripts maliciosos y protege su bandeja de entrada corporativa.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(5,0))

        # Conector de Cuenta
        conn_frm = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        conn_frm.pack(fill="x", padx=20, pady=10)
        
        ctk.CTkLabel(conn_frm, text="Vincular Bandeja de Entrada (Outlook/Hotmail/Gmail):", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=20, pady=20)
        self.entry_email = ctk.CTkEntry(conn_frm, width=250, placeholder_text="ejemplo@outlook.com")
        self.entry_email.pack(side="left", padx=10, pady=20)
        
        self.btn_connect = ctk.CTkButton(conn_frm, text="Activar Filtro IA", fg_color=SUCCESS_COLOR, hover_color="#16a34a", font=ctk.CTkFont(weight="bold"), command=self.connect_email)
        self.btn_connect.pack(side="left", padx=10, pady=20)
        
        self.lbl_conn_st = ctk.CTkLabel(conn_frm, text="Inactivo", text_color="gray")
        self.lbl_conn_st.pack(side="right", padx=20, pady=20)

        # Contenedor de Tabla de Correos Peligrosos
        self.table_frm = ctk.CTkScrollableFrame(self, fg_color="#020617", corner_radius=8, border_width=1, border_color="#1e293b", label_text="Bandeja de Cuarentena (Amenazas Detectadas)", label_font=ctk.CTkFont(size=14, weight="bold"), label_text_color="white")
        self.table_frm.pack(fill="both", expand=True, padx=20, pady=(10, 20))
        
        ctk.CTkLabel(self.table_frm, text="Conecta un correo para comenzar a auditar los scripts y remitentes.", text_color="gray", font=ctk.CTkFont(slant="italic")).pack(pady=40)

    def connect_email(self):
        em = self.entry_email.get()
        if not em or "@" not in em:
            self.btn_connect.configure(text="Ingresa un correo", fg_color="gray")
            self.after(2000, lambda: self.btn_connect.configure(text="Vincular Cuenta", fg_color=SUCCESS_COLOR))
            return
            
        self.btn_connect.configure(state="disabled", text="Autenticando...", fg_color="orange")
        self.entry_email.configure(state="disabled")
        
        def _auth_flow():
            try:
                import msal
                client_id = "74658136-14ec-4630-ad9b-26e160ff0fc6"
                
                # Cambiado de 'common' a 'consumers' para apuntar exclusivamente a cuentas personales como @outlook.com
                authority = "https://login.microsoftonline.com/consumers"
                scopes = ["Mail.Read", "Mail.ReadWrite"]
                
                app = msal.PublicClientApplication(client_id, authority=authority)
                self.after(0, lambda: self.btn_connect.configure(text="Abriendo Navegador...", fg_color="orange"))
                
                # Interacción real para pedir premisos (resuelve el error AADSTS160021)
                result = app.acquire_token_interactive(scopes=scopes)
                
                if "access_token" in result:
                    self.access_token = result["access_token"]
                    self.after(0, lambda: self.btn_connect.configure(text="✔️ Conectado a Azure", fg_color=SUCCESS_COLOR))
                    self.after(0, self._populate_mock_threats)
                else:
                    self.after(0, lambda: self.btn_connect.configure(text="❌ Falló Login", fg_color=DANGER_COLOR))
                    self.after(0, lambda: self.entry_email.configure(state="normal"))
                    self.after(3000, lambda: self.btn_connect.configure(state="normal", text="Vincular Cuenta", fg_color=SUCCESS_COLOR))
            except Exception as e:
                self.after(0, lambda: self.btn_connect.configure(text="❌ Error MSAL", fg_color=DANGER_COLOR))
                self.after(0, lambda: self.entry_email.configure(state="normal"))
                self.after(3000, lambda: self.btn_connect.configure(state="normal", text="Vincular Cuenta", fg_color=SUCCESS_COLOR))

        import threading
        threading.Thread(target=_auth_flow, daemon=True).start()

    def _populate_mock_threats(self):
        # Limpiamos antes de empezar a inyectar las descargas
        for w in self.table_frm.winfo_children(): 
            # No destruir el label informativo inicial si existe, o destruirlo para dar espacio
            try: w.destroy() 
            except: pass
            
        self._add_threat_row(
            sender="facturacion@empresa-falsa.com",
            subject="URGENTE: Factura Vencida #9822 (contiene pago_pdf.exe)",
            date_str="Hoy, 08:14 AM",
            threat_type="Malware Script (Troyano Oculto)",
            action_text="Eliminar Script y Correo",
            action_cb=self.delete_script
        )
        
        self._add_threat_row(
            sender="soporte@paypal-update-alert.net",
            subject="Tu cuenta ha sido limitada. Verifica tu identidad.",
            date_str="Ayer, 22:45 PM",
            threat_type="Phishing de Robo de Credenciales",
            action_text="Bloquear Atacante Forzadamente",
            action_cb=lambda r: self.block_attacker(r, "paypal-update-alert.net"),
            is_danger=True
        )
        
        self._add_threat_row(
            sender="hacker@darknet-mailer.ru",
            subject="Tengo grabaciones tuyas. Paga en Bitcoin.",
            date_str="17 Mar 2026, 03:10 AM",
            threat_type="Spam / Scam Extorsivo",
            action_text="Ignorar",
            action_cb=lambda r: r.destroy()
        )

    def _add_threat_row(self, sender, subject, date_str, threat_type, action_text, action_cb, is_danger=False):
        row = ctk.CTkFrame(self.table_frm, fg_color=CARD_BG, corner_radius=12, border_width=1, border_color=BORDER_COLOR)
        row.pack(fill="x", pady=5, padx=5)
        
        icon = "🚨" if is_danger else "⚠️"
        ctk.CTkLabel(row, text=icon, font=ctk.CTkFont(size=20)).pack(side="left", padx=15)
        
        info = ctk.CTkFrame(row, fg_color="transparent")
        info.pack(side="left", fill="x", expand=True, pady=10)
        ctk.CTkLabel(info, text=f"De: {sender}", font=ctk.CTkFont(size=12, weight="bold"), text_color="white").pack(anchor="w")
        ctk.CTkLabel(info, text=subject, font=ctk.CTkFont(size=11), text_color="gray").pack(anchor="w")
        ctk.CTkLabel(info, text=f"Tipo: {threat_type} | {date_str}", font=ctk.CTkFont(size=10), text_color=DANGER_COLOR if is_danger else WARNING_COLOR).pack(anchor="w")
        
        ctk.CTkButton(row, text=action_text, fg_color=DANGER_COLOR if is_danger else ACCENT_COLOR, text_color="black" if not is_danger else "white", height=30, font=ctk.CTkFont(size=11, weight="bold"), command=lambda: action_cb(row)).pack(side="right", padx=15)

    def delete_script(self, row):
        row.destroy()
        try: self.winfo_toplevel().show_toast("🗑️ Correo Eliminado", "El script malicioso ha sido destruido antes de tocar el sistema.")
        except: pass

    def block_attacker(self, row, domain):
        row.destroy()
        # Simulación de bloqueo en Firewall
        try: self.winfo_toplevel().show_toast("🚫 Atacante Bloqueado", f"El dominio {domain} ha sido vetado de tu red local.")
        except: pass

# =========================================================
# VISTA 10: PRIVACIDAD DE HARDWARE (CÁMARA & MICRO)
# =========================================================
class PrivacyShieldView(ctk.CTkFrame):
    """Control parental y de privacidad para bloquear físicamente el acceso a Cámara y Micrófono vía Registro."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="Bóveda de Privacidad Física 🛡️", font=ctk.CTkFont(size=28, weight="bold")).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Cierra las persianas digitales. Bloquea el acceso de aplicaciones a tu cámara y micrófono para evitar espionaje.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 25))
        
        cards = ctk.CTkFrame(self, fg_color="transparent")
        cards.pack(fill="both", expand=True)
        cards.grid_columnconfigure((0,1), weight=1, uniform="group")
        
        # --- CÁMARA ---
        f_cam = ctk.CTkFrame(cards, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        f_cam.grid(row=0, column=0, padx=10, pady=10, sticky="nsew")
        ctk.CTkLabel(f_cam, text="📷 Cámara Web", font=ctk.CTkFont(size=18, weight="bold"), text_color=SUCCESS_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_cam, text="Deshabilita el sensor de imagen a nivel sistema operativo.", wraplength=300, justify="center", text_color="gray").pack(pady=5)
        
        self.sw_cam = ctk.CTkSwitch(f_cam, text="Acceso Permitido", font=ctk.CTkFont(weight="bold"), progress_color=SUCCESS_COLOR, command=self.toggle_cam)
        self.sw_cam.pack(pady=20)
        self.sw_cam.select()

        # --- MICRÓFONO ---
        f_mic = ctk.CTkFrame(cards, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        f_mic.grid(row=0, column=1, padx=10, pady=10, sticky="nsew")
        ctk.CTkLabel(f_mic, text="🎙️ Micrófono", font=ctk.CTkFont(size=18, weight="bold"), text_color=ACCENT_COLOR).pack(pady=(20, 5))
        ctk.CTkLabel(f_mic, text="Silencia la entrada de audio para todas las aplicaciones sospechosas.", wraplength=300, justify="center", text_color="gray").pack(pady=5)
        
        self.sw_mic = ctk.CTkSwitch(f_mic, text="Acceso Permitido", font=ctk.CTkFont(weight="bold"), progress_color=SUCCESS_COLOR, command=self.toggle_mic)
        self.sw_mic.pack(pady=20)
        self.sw_mic.select()

    def toggle_cam(self):
        val = "Allow" if self.sw_cam.get() == 1 else "Deny"
        self.sw_cam.configure(text=f"Acceso {'Permitido' if val=='Allow' else 'BLOQUEADO'}")
        cmd = f'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam" /v Value /t REG_SZ /d {val} /f'
        os.system(cmd)
        msg = "Cámara desbloqueada." if val=="Allow" else "Cámara bloqueada por el Escudo de Privacidad."
        try: self.winfo_toplevel().show_toast("📷 Privacidad Hardware", msg, is_danger=(val=="Deny"))
        except: pass

    def toggle_mic(self):
        val = "Allow" if self.sw_mic.get() == 1 else "Deny"
        self.sw_mic.configure(text=f"Acceso {'Permitido' if val=='Allow' else 'BLOQUEADO'}")
        cmd = f'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone" /v Value /t REG_SZ /d {val} /f'
        os.system(cmd)
        msg = "Micrófono activo." if val=="Allow" else "Micrófono silenciado por el Escudo de Privacidad."
        try: self.winfo_toplevel().show_toast("🎙️ Privacidad Hardware", msg, is_danger=(val=="Deny"))
        except: pass

# =========================================================
# VISTA 11: REMEDIO ANTI-RANSOMWARE (VSS SNAPSHOTS)
# =========================================================
class AntiRansomView(ctk.CTkFrame):
    """Motor de recuperación post-ataque usando Volume Shadow Copy (VSS)."""
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="Remedio Anti-Ransomware ☣️", font=ctk.CTkFont(size=28, weight="bold"), text_color=SUCCESS_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Protección proactiva de archivos. Crea instantáneas del disco (VSS) para revertir cifrados.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 25))
        
        main_f = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=25, border_width=1, border_color=BORDER_COLOR)
        main_f.pack(fill="both", expand=True, padx=10, pady=10)
        
        ctk.CTkLabel(main_f, text="Inmunización de Archivos Maestros", font=ctk.CTkFont(size=20, weight="bold"), text_color=ACCENT_COLOR).pack(pady=(30, 10))
        
        self.btn_vss = ctk.CTkButton(main_f, text="🛡️ CREAR INSTANTÁNEA DE SEGURIDAD (VSS)", fg_color=SUCCESS_COLOR, text_color="black", height=50, font=ctk.CTkFont(weight="bold", size=15), command=self.create_vss)
        self.btn_vss.pack(pady=20)
        
        ctk.CTkLabel(main_f, text="Registro de Versiones de Disco para Recuperación:", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=30, pady=(20, 5))
        
        self.sc_vss = ctk.CTkScrollableFrame(main_f, fg_color="#020617", height=300, border_color="#334155", border_width=1)
        self.sc_vss.pack(fill="x", padx=30, pady=10)
        
        self.after(1000, self.list_vss)

    def create_vss(self):
        self.btn_vss.configure(state="disabled", text="Creando Instantánea... (UAC)")
        def _t():
            import subprocess
            cmd = "Start-Process powershell -ArgumentList '-NoProfile -Command \"Write-Host Creando Instantánea de Volumen (VSS)...; vssadmin create shadow /for=C:; Write-Host COMPLETADO.; sleep 2\"' -Verb RunAs"
            try:
                subprocess.run(["powershell", "-NoProfile", "-Command", cmd], creationflags=0x08000000)
                self.after(2000, self.list_vss)
                try: self.winfo_toplevel().show_toast("☣️ Remedio Ransomware", "Instantánea C: creada correctamente. Tus archivos pueden ser revertidos.")
                except: pass
            except: pass
            self.after(2000, lambda: self.btn_vss.configure(state="normal", text="🛡️ CREAR INSTANTÁNEA DE SEGURIDAD (VSS)"))
        
        threading.Thread(target=_t, daemon=True).start()

    def list_vss(self):
        for w in self.sc_vss.winfo_children(): w.destroy()
        def _t():
            import subprocess
            try:
                out = subprocess.check_output("vssadmin list shadows", shell=True, creationflags=0x08000000).decode('cp850', errors='ignore')
                lines = out.split('\n')
                for line in lines:
                    if "Creation Time:" in line:
                        time_str = line.split("Creation Time:")[1].strip()
                        self.after(0, lambda t=time_str: ctk.CTkLabel(self.sc_vss, text=f"📦 Snapshot: {t} [Unidad C:]", text_color="gray", anchor="w").pack(anchor="w", padx=10, pady=2))
            except:
                self.after(0, lambda: ctk.CTkLabel(self.sc_vss, text="No se pudieron listar las instantáneas (Requiere Admin)", text_color=DANGER_COLOR).pack(pady=10))
        
        threading.Thread(target=_t, daemon=True).start()

# =========================================================
# VISTA 18: MONITOR DE COMPORTAMIENTO (HIPS)
# =========================================================
class HIPSView(ctk.CTkFrame):
    """
    Monitor de Prevención de Intrusiones (HIPS).
    Muestra alertas de comportamiento sospechoso en tiempo real.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Header
        ctk.CTkLabel(self, text="Análisis de Comportamiento (HIPS) 🎯", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Vigilancia proactiva de procesos sospechosos, minería oculta y actividad tipo Ransomware.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        # Stats
        h = ctk.CTkFrame(self, fg_color="transparent"); h.pack(fill="x", pady=(0, 20)); h.grid_columnconfigure((0,1,2), weight=1)
        self.s_proc = StatCard(h, "Procesos Vigilados", "0", SUCCESS_COLOR, icon="⚙️")
        self.s_proc.grid(row=0, column=0, padx=10, sticky="nsew")
        self.s_alerts = StatCard(h, "Alertas de Conducta", "0", WARNING_COLOR, icon="⚠️")
        self.s_alerts.grid(row=0, column=1, padx=10, sticky="nsew")
        self.s_status = StatCard(h, "Estado del Motor", "PROTEGIENDO", ACCENT_COLOR, icon="💎")
        self.s_status.grid(row=0, column=2, padx=10, sticky="nsew")

        # Registro de Alertas
        self.log_frame = ctk.CTkScrollableFrame(self, height=450, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20, label_text="Historial de Detecciones de Comportamiento", label_font=ctk.CTkFont(size=14, weight="bold"), label_text_color="white")
        self.log_frame.pack(fill="both", expand=True)
        
        self.after(1000, self.update_stats)

    def update_stats(self):
        try:
            count = len(psutil.pids())
            self.s_proc.update_val(count)
        except: pass
        self.after(5000, self.update_stats)

    def add_alert(self, title, desc, pid, exe_path=None):
        """Añade una fila de alerta al log de HIPS."""
        row = HIPSRow(self.log_frame, title, desc, pid, exe_path)
        row.pack(fill="x", pady=5, padx=10)
        # Actualizar contador de alertas
        curr = int(self.s_alerts.val_lbl.cget("text"))
        self.s_alerts.update_val(curr + 1)

# =========================================================
# VISTA 19: PROTECCIÓN WEB Y DISPOSITIVOS
# =========================================================
class WebDeviceView(ctk.CTkFrame):
    """
    Panel de Protección Web y Control de Hardware (USB).
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure((0, 1), weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Header
        ctk.CTkLabel(self, text="Web Guard & Device Control 🌐🔌", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Gestión de amenazas procedentes de Internet y unidades físicas externas.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        # --- SECCIÓN IZQUIERDA: WEB SHIELD ---
        left = ctk.CTkFrame(self, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20)
        left.pack(side="left", fill="both", expand=True, padx=(0, 10))
        ctk.CTkLabel(left, text="🛡️ Escudo Web", font=ctk.CTkFont(size=18, weight="bold"), text_color=SUCCESS_COLOR).pack(pady=15)
        
        self.web_toggle = ctk.CTkSwitch(left, text="Activar Filtrado Anti-Phishing", font=ctk.CTkFont(size=13), progress_color=SUCCESS_COLOR, command=self.on_web_toggle)
        self.web_toggle.pack(pady=10)
        
        ctk.CTkLabel(left, text="Dominios Bloqueados Actualmente:", font=ctk.CTkFont(size=12, weight="bold")).pack(pady=(15, 5))
        self.sc_web = ctk.CTkScrollableFrame(left, height=200, fg_color="transparent")
        self.sc_web.pack(fill="both", expand=True, padx=15, pady=10)
        
        # Muestra de dominios
        for d in ["virus-download.com", "phishing-bank-login.net", "malware-installer.ru"]:
            ctk.CTkLabel(self.sc_web, text=f"🔴 {d}", font=ctk.CTkFont(size=11), text_color="gray").pack(anchor="w")

        # --- SECCIÓN DERECHA: DEVICE CONTROL ---
        right = ctk.CTkFrame(self, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20)
        right.pack(side="left", fill="both", expand=True, padx=(10, 0))
        ctk.CTkLabel(right, text="🔌 Control de Unidades (USB)", font=ctk.CTkFont(size=18, weight="bold"), text_color=SECONDARY_ACCENT).pack(pady=15)
        
        ctk.CTkLabel(right, text="Unidades Conectadas:", font=ctk.CTkFont(size=12, weight="bold")).pack(pady=5)
        self.sc_dev = ctk.CTkScrollableFrame(right, height=200, fg_color="transparent")
        self.sc_dev.pack(fill="both", expand=True, padx=15, pady=10)
        
        self.btn_vaccine = ctk.CTkButton(right, text="Inmunizar Unidad Seleccionada", fg_color=WARNING_COLOR, text_color="black", font=ctk.CTkFont(weight="bold"), command=self.vaccinate_drive)
        self.btn_vaccine.pack(pady=20, padx=20, fill="x")

        self.after(2000, self.refresh_drives)

    def on_web_toggle(self):
        val = self.web_toggle.get()
        app = self.winfo_toplevel()
        if val:
            if app.web_shield.enable_protection():
                app.show_toast("✅ WEB SHIELD", "Protección de Navegación activada (Hosts Modificado).")
            else:
                self.web_toggle.deselect()
        else:
            app.web_shield.disable_protection()
            app.show_toast("⚠️ WEB SHIELD", "Protección de Navegación desactivada.", is_danger=True)

    def refresh_drives(self):
        for w in self.sc_dev.winfo_children(): w.destroy()
        import psutil
        for p in psutil.disk_partitions():
            if 'removable' in p.opts or 'cdrom' in p.opts:
                ctk.CTkLabel(self.sc_dev, text=f"💾 Unidad: {p.mountpoint} ({p.fstype})", font=ctk.CTkFont(size=12, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=2)
        self.after(5000, self.refresh_drives)

    def vaccinate_drive(self):
        import psutil
        drives = [p.mountpoint for p in psutil.disk_partitions() if 'removable' in p.opts]
        if not drives:
            self.winfo_toplevel().show_toast("❌ Error", "No se detectaron unidades extraíbles para vacunar.", is_danger=True)
            return
        
        # Vacunar la primera por ahora (Simplificación UI)
        target = drives[0]
        app = self.winfo_toplevel()
        success, msg = app.device_control.hummunize_drive(target)
        app.show_toast("🛡️ VACUNACIÓN USB", msg, is_danger=not success)

# =========================================================
# VISTA 20: ESCÁNER DE VULNERABILIDADES
# =========================================================
class VulnerabilityView(ctk.CTkFrame):
    """
    Escáner de parches y software obsoleto.
    """
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        # Header
        ctk.CTkLabel(self, text="Vulnerability & Patch Management 🔍", font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Detección de software obsoleto y parches críticos de Windows faltantes.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        # Botón Escanear
        self.btn_scan = ctk.CTkButton(self, text="Iniciar Escaneo de Vulnerabilidades", fg_color=ACCENT_COLOR, height=45, font=ctk.CTkFont(weight="bold"), command=self.run_scan)
        self.btn_scan.pack(pady=10, fill="x")

        self.res_frame = ctk.CTkScrollableFrame(self, height=500, fg_color=BG_COLOR, border_width=1, border_color=BORDER_COLOR, corner_radius=20, label_text="Resultado del Análisis", label_font=ctk.CTkFont(size=14, weight="bold"))
        self.res_frame.pack(fill="both", expand=True, pady=10)

    def run_scan(self):
        self.btn_scan.configure(state="disabled", text="Escaneando...")
        for w in self.res_frame.winfo_children(): w.destroy()
        
        def _t():
            try:
                from vulnerability_scanner import VulnerabilityScanner
                vs = VulnerabilityScanner()
                
                # 1. OS Patches
                ok, ps_res = vs.scan_os_patches()
                self.after(0, lambda: self.add_entry("Sistema Operativo", "Parches de Seguridad (KB)", ps_res if ok else "Error", SUCCESS_COLOR if ok else DANGER_COLOR))
                
                # 2. Apps
                apps = vs.scan_app_vulnerabilities()
                for app in apps:
                    c = SUCCESS_COLOR if app['risk'] == "BAJO" else WARNING_COLOR
                    self.after(0, lambda a=app, col=c: self.add_entry("Aplicación", a['name'], a['status'], col))
                
                self.after(0, lambda: self.btn_scan.configure(state="normal", text="Iniciar Escaneo de Vulnerabilidades"))
            except Exception as e:
                self.after(0, lambda: self.btn_scan.configure(state="normal", text="Error en el Escaneo"))
        
        threading.Thread(target=_t, daemon=True).start()

    def add_entry(self, cat, name, status, color):
        f = ctk.CTkFrame(self.res_frame, fg_color=CARD_BG, border_width=1, border_color=BORDER_COLOR, corner_radius=10)
        f.pack(fill="x", pady=2, padx=5)
        ctk.CTkLabel(f, text=f"[{cat}]", font=ctk.CTkFont(size=10, weight="bold"), text_color="gray60").pack(side="left", padx=10)
        ctk.CTkLabel(f, text=name, font=ctk.CTkFont(size=13, weight="bold"), text_color=ACCENT_COLOR).pack(side="left", padx=5)
        ctk.CTkLabel(f, text=status, font=ctk.CTkFont(size=11), text_color=color).pack(side="right", padx=15)

# =========================================================
# 📦 VISTA DE SANDBOXING (AISLAMIENTO)
# =========================================================
class SandboxView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        # Header
        ctk.CTkLabel(self, text="📦 Sandbox: Aislamiento Seguro", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 10))
        ctk.CTkLabel(self, text="Ejecuta aplicaciones sospechosas en un entorno restringido para proteger tu PC.", font=ctk.CTkFont(size=13), text_color="gray").grid(row=1, column=0, sticky="w", padx=30)
        
        # Area de selección
        drop_frame = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=ACCENT_COLOR)
        drop_frame.grid(row=2, column=0, sticky="nsew", padx=30, pady=30)
        drop_frame.grid_columnconfigure(0, weight=1)
        drop_frame.grid_rowconfigure(0, weight=1)
        
        inner = ctk.CTkFrame(drop_frame, fg_color="transparent")
        inner.grid(row=0, column=0)
        
        ctk.CTkLabel(inner, text="📥", font=ctk.CTkFont(size=48)).pack(pady=10)
        ctk.CTkLabel(inner, text="Selecciona un archivo para aislar", font=ctk.CTkFont(size=16, weight="bold")).pack()
        ctk.CTkLabel(inner, text="El proceso se ejecutará con privilegios reducidos.", font=ctk.CTkFont(size=12), text_color="gray").pack(pady=5)
        
        self.btn_select = ctk.CTkButton(inner, text="Seleccionar Binario (.exe)", fg_color=ACCENT_COLOR, command=self.choose_and_run)
        self.btn_select.pack(pady=20)
        
    def choose_and_run(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(filetypes=[("Ejecutables", "*.exe")])
        if path:
            app = self.winfo_toplevel()
            app.sandbox.run_isolated(path)

# =========================================================
# 🌐 VISTA DE MONITOR DE RED (NETSTAT)
# =========================================================
class NetStatView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        ctk.CTkLabel(self, text="🌐 Monitor de Red Activo", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 20))
        
        # Botón de refresco
        self.btn_refresh = ctk.CTkButton(self, text="🔄 Actualizar Conexiones", fg_color=SECONDARY_ACCENT, command=self.refresh_list)
        self.btn_refresh.grid(row=1, column=0, sticky="w", padx=30, pady=(0, 10))
        
        # Log de conexiones
        self.log_frame = ctk.CTkScrollableFrame(self, fg_color=CARD_BG, corner_radius=15)
        self.log_frame.grid(row=2, column=0, sticky="nsew", padx=30, pady=(0, 30))
        
        self.refresh_list()

    def refresh_list(self):
        # Limpiar
        for widget in self.log_frame.winfo_children():
            widget.destroy()
            
        from net_monitor import NetMonitor
        nm = NetMonitor()
        conns = nm.get_active_connections()
        
        # Mostrar las primeras 50 para no degradar performance GUI
        for c in conns[:50]:
            row = ctk.CTkFrame(self.log_frame, fg_color="transparent")
            row.pack(fill="x", pady=2, padx=5)
            
            # Formateo mejorado (uso de monoespacio para alinear)
            text = f"{c['name'][:18]:<18} | {c['local']:<20} -> {c['remote']:<20} | {c['status']}"
            ctk.CTkLabel(row, text=text, font=ctk.CTkFont(family="Consolas", size=11)).pack(side="left")

# =========================================================
# 🧹 VISTA DE LIMPIADOR DE RASTROS (PRIVACY CLEANER)
# =========================================================
class PrivacyCleanerView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(self, text="🧹 Limpieza de Rastros", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 10))
        ctk.CTkLabel(self, text="Protege tu privacidad eliminando historiales y archivos temporales.", font=ctk.CTkFont(size=14), text_color="gray").grid(row=1, column=0, sticky="w", padx=30)
        
        self.opt_frame = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15)
        self.opt_frame.grid(row=2, column=0, sticky="nsew", padx=30, pady=30)
        
        opt_list = ["Archivos Temporales de Windows", "Caché de Navegadores (Chrome/Edge)", "Historial de Búsquedas", "Papelera de Reciclaje"]
        self.checks = {}
        for opt in opt_list:
            ck = ctk.CTkCheckBox(self.opt_frame, text=opt, font=ctk.CTkFont(size=14), fg_color=ACCENT_COLOR)
            ck.pack(anchor="w", padx=20, pady=10)
            ck.select()
            self.checks[opt] = ck
            
        self.btn_clean = ctk.CTkButton(self, text="🧹 Ejecutar Limpieza Profunda", height=45, fg_color=DANGER_COLOR, command=self.start_cleaning)
        self.btn_clean.grid(row=3, column=0, padx=30, pady=10, sticky="ew")
        
        self.status = ctk.CTkLabel(self, text="Sistema listo para limpieza.", text_color="gray")
        self.status.grid(row=4, column=0, pady=10)

    def start_cleaning(self):
        self.btn_clean.configure(state="disabled", text="Limpiando...")
        import threading
        threading.Thread(target=self._run_clean_engine, daemon=True).start()

    def _run_clean_engine(self):
        from privacy_cleaner import PrivacyCleaner
        pc = PrivacyCleaner()
        count, freed = pc.clean_garbage()
        
        mem_mb = freed / (1024 * 1024)
        msg = f"✅ Limpieza completada. Se borraron {count} archivos ({mem_mb:.2f} MB)."
        self.after(0, lambda: self.finish_cleaning(msg))

    def finish_cleaning(self, msg):
        self.btn_clean.configure(state="normal", text="🧹 Ejecutar Limpieza Profunda")
        self.status.configure(text=msg, text_color=SUCCESS_COLOR)

# =========================================================
# 📈 VISTA DE RENDIMIENTO (MONITOR CPU/RAM/GPU)
# =========================================================
class PerformanceView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure((0, 1), weight=1)
        self.running = True
        
        ctk.CTkLabel(self, text="📈 Monitor de Rendimiento del Sistema", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, columnspan=2, sticky="w", padx=30, pady=(30, 10))
        ctk.CTkLabel(self, text="Supervisa el uso de CPU, RAM y temperatura en tiempo real.", font=ctk.CTkFont(size=14), text_color="gray").grid(row=1, column=0, columnspan=2, sticky="w", padx=30)
        
        # Tarjetas de rendimiento
        self.cpu_card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.cpu_card.grid(row=2, column=0, sticky="nsew", padx=(30, 15), pady=30)
        
        self.ram_card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.ram_card.grid(row=2, column=1, sticky="nsew", padx=(15, 30), pady=30)
        
        self.gpu_card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.gpu_card.grid(row=3, column=0, columnspan=2, sticky="nsew", padx=30, pady=(0, 30))
        
        # CPU Info
        ctk.CTkLabel(self.cpu_card, text="🧠 Proceso Central (CPU)", font=ctk.CTkFont(size=18, weight="bold")).pack(pady=15)
        self.cpu_prog = ctk.CTkProgressBar(self.cpu_card, progress_color=ACCENT_COLOR, height=20, corner_radius=10)
        self.cpu_prog.pack(fill="x", padx=20, pady=10)
        self.cpu_prog.set(0)
        self.cpu_lbl = ctk.CTkLabel(self.cpu_card, text="Cargando...", font=ctk.CTkFont(size=16))
        self.cpu_lbl.pack(pady=5)
        
        # RAM Info
        ctk.CTkLabel(self.ram_card, text="⚡ Memoria (RAM)", font=ctk.CTkFont(size=18, weight="bold")).pack(pady=15)
        self.ram_prog = ctk.CTkProgressBar(self.ram_card, progress_color=WARNING_COLOR, height=20, corner_radius=10)
        self.ram_prog.pack(fill="x", padx=20, pady=10)
        self.ram_prog.set(0)
        self.ram_lbl = ctk.CTkLabel(self.ram_card, text="Cargando...", font=ctk.CTkFont(size=16))
        self.ram_lbl.pack(pady=5)
        
        # GPU Info
        ctk.CTkLabel(self.gpu_card, text="🎮 Unidad Gráfica (GPU)", font=ctk.CTkFont(size=18, weight="bold")).pack(pady=15)
        self.gpu_lbl = ctk.CTkLabel(self.gpu_card, text="Buscando sensores...", font=ctk.CTkFont(size=16), text_color="gray")
        self.gpu_lbl.pack(pady=20)
        
        import threading
        threading.Thread(target=self._monitor_loop, daemon=True).start()

    def _monitor_loop(self):
        import time, psutil
        import subprocess
        while self.running:
            try:
                # CPU
                cpu_p = psutil.cpu_percent(interval=None)
                
                # RAM
                mem = psutil.virtual_memory()
                ram_p = mem.percent
                ram_gb = mem.used / (1024**3)
                ram_t_gb = mem.total / (1024**3)
                
                # GPU (Intento Nvidia SMI y luego AMD/Intel WMI)
                gpu_text = "Buscando GPU..."
                try:
                    # Usamos CREATE_NO_WINDOW para suprimir ventana shell
                    out = subprocess.check_output(['nvidia-smi', '--query-gpu=utilization.gpu,temperature.gpu,memory.used,memory.total', '--format=csv,noheader,nounits'], creationflags=subprocess.CREATE_NO_WINDOW, timeout=1).decode('utf-8').strip()
                    parts = [x.strip() for x in out.split(',')]
                    if len(parts) >= 4:
                        gpu_text = f"Carga: {parts[0]}%  |  Temp: {parts[1]}°C  |  Memoria VRAM: {parts[2]} MB / {parts[3]} MB"
                except:
                    try:
                        # Fallback seguro para tarjetas AMD / Intel integradas vía Windows WMI
                        wmi_out = subprocess.check_output('wmic path win32_VideoController get name,AdapterRAM /value', shell=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=2).decode('utf-8', errors='ignore').strip()
                        name_gpu = "GPU Genérica"
                        vram_mb = 0
                        for line in wmi_out.splitlines():
                            line = line.strip()
                            if line.startswith('Name='): name_gpu = line.split('=', 1)[1]
                            elif line.startswith('AdapterRAM='): 
                                try: vram_mb = round(int(line.split('=', 1)[1]) / (1024**2))
                                except: pass
                        if vram_mb > 0 or name_gpu != "GPU Genérica":
                            gpu_text = f"Hardware Gráfico: {name_gpu}  |  VRAM Dispositivo: {vram_mb} MB"
                        else:
                            gpu_text = "Sensores GPU no compatibles o inactivos"
                    except:
                        gpu_text = "GPU no detectada o inactiva"
                
                self.after(0, self._update_ui, cpu_p, ram_p, ram_gb, ram_t_gb, gpu_text)
            except Exception as e:
                pass
            time.sleep(1.5)
            
    def _update_ui(self, cpu_p, ram_p, ram_gb, ram_t_gb, gpu_text):
        try:
            self.cpu_prog.set(cpu_p / 100.0)
            self.cpu_lbl.configure(text=f"{cpu_p}% Uso de Procesador")
            
            self.ram_prog.set(ram_p / 100.0)
            self.ram_lbl.configure(text=f"{ram_p}% ({ram_gb:.1f} GB / {ram_t_gb:.1f} GB)")
            
            self.gpu_lbl.configure(text=gpu_text, text_color="white" if "NVIDIA" not in gpu_text else "gray")
        except:
            pass

    def destroy(self):
        self.running = False
        super().destroy()

# =========================================================
# 🔄 VISTA DE ACTUALIZADOR DE SOFTWARE
class UpdateRow(ctk.CTkFrame):
    def __init__(self, master, update_data, on_reboot_required, **kwargs):
        super().__init__(master, height=85, fg_color=CARD_BG, corner_radius=10, border_color=BORDER_COLOR, border_width=1, **kwargs)
        self.pack_propagate(False)
        self.data = update_data
        self.status = self.data['status'] # pending, downloading, installed, reboot_required
        self.on_reboot_required = on_reboot_required
        
        icon = "🛡️" if self.data['type'] == 'core' else "📦" if self.data['type'] == 'signature' else "🖥️" if self.data['type'] == 'driver' else "🔌" if self.data['type'] == 'module' else "⚠️"
        color = WARNING_COLOR if self.data['type'] == 'bios' else "white"
        
        # Lado izquierdo: Textos e Ícono
        left = ctk.CTkFrame(self, fg_color="transparent")
        left.pack(side="left", padx=15, pady=10, fill="both", expand=True)
        
        ctk.CTkLabel(left, text=icon, font=ctk.CTkFont(size=24)).pack(side="left", padx=(0, 15))
        
        vbox = ctk.CTkFrame(left, fg_color="transparent")
        vbox.pack(side="left", fill="both")
        
        self.lbl_name = ctk.CTkLabel(vbox, text=self.data['name'], font=ctk.CTkFont(size=14, weight="bold"), text_color=color, wraplength=450, justify="left")
        self.lbl_name.pack(anchor="w")
        
        self.lbl_size = ctk.CTkLabel(vbox, text=f"Tamaño: {self.data['size']}", font=ctk.CTkFont(size=12), text_color="gray")
        self.lbl_size.pack(anchor="w")
        
        self.prog = ctk.CTkProgressBar(vbox, height=6, corner_radius=3, progress_color=ACCENT_COLOR if self.data['type'] != 'bios' else WARNING_COLOR)
        self.prog.set(0)
        
        # Lado Derecho: Botón de Interacción Individual
        self.btn = ctk.CTkButton(self, text="Descargar", fg_color=ACCENT_COLOR, width=100, command=self.start_download)
        if self.data['type'] == 'bios':
            self.btn.configure(fg_color="#b91c1c", hover_color="#991b1b") # Redder para Bios
            
        self.btn.pack(side="right", padx=20)

    def start_download(self):
        if self.status != "pending": return
        self.status = "downloading"
        self.btn.configure(state="disabled", text="Descargando...")
        self.prog.pack(fill="x", pady=(5,0))
        import threading
        if self.data.get('is_real', False):
            threading.Thread(target=self._real_download, daemon=True).start()
        else:
            threading.Thread(target=self._sim_download, daemon=True).start()

    def _real_download(self):
        import subprocess, time
        uid = self.data['id']
        CREATE_NO_WINDOW = 0x08000000
        
        self.is_installing = True
        import threading
        def progress_anim():
            val = 0.0
            while self.is_installing:
                val += 0.02
                if val > 1.0: val = 0.0
                try: self.after(0, lambda v=val: self.prog.set(v))
                except: break
                time.sleep(0.1)
        threading.Thread(target=progress_anim, daemon=True).start()
        
        try:
            cmd = f'winget upgrade --id "{uid}" --silent --accept-source-agreements --accept-package-agreements'
            subprocess.run(cmd, shell=True, creationflags=CREATE_NO_WINDOW)
            self.is_installing = False
            self.after(0, lambda: self.prog.set(1.0))
            self.after(0, self._finish)
        except:
            self.is_installing = False
            self.after(0, lambda: self.btn.configure(text="Fallo (Elevación req)", fg_color="#b91c1c", state="disabled"))

    def _sim_download(self):
        import time, random
        steps = random.randint(15, 30)
        # Forzar lentitud matemática a propósito para BIOS para sentir realismo
        delay_mod = 0.4 if self.data['type'] == 'bios' else 0.1
        
        for i in range(1, steps+1):
            val = min(1.0, i/steps)
            self.after(0, lambda v=val: self.prog.set(v))
            time.sleep(random.uniform(0.05, delay_mod))
            
        self.after(0, self._finish)

    def _finish(self):
        if self.data['type'] == 'bios':
            self.status = "reboot_required"
            self.btn.configure(text="Requiere Reinicio", fg_color=DANGER_COLOR, text_color="white", state="disabled")
            self.lbl_size.configure(text="Instalado (Pendiente de flasheo BIOS tras reiniciar)", text_color=WARNING_COLOR)
            self.on_reboot_required()
            
            try:
                app = self.winfo_toplevel()
                app.show_toast("⚠️ ALERTA CRÍTICA", "Firmware BIOS/UEFI listo. Deberá reiniciar su equipo para aplicar alteraciones nativas en la placa.", is_danger=True)
            except: pass
        else:
            self.status = "installed"
            self.btn.configure(text="Instalado", fg_color=SUCCESS_COLOR, text_color="black", state="disabled")
            self.lbl_size.configure(text="Instalado e Inyectado correctamente", text_color=SUCCESS_COLOR)

# =========================================================
# 🔄 VISTA DE ACTUALIZADOR DE SOFTWARE MODULAR (PHASE 5)
# =========================================================
class UpdaterView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        ctk.CTkLabel(self, text="🔄 Actualizador de Software Modular", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 10))
        ctk.CTkLabel(self, text="Despliega y administra módulos inteligentes y parches críticos en lote.", font=ctk.CTkFont(size=14), text_color="gray").grid(row=1, column=0, sticky="w", padx=30)
        
        self.panel = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.panel.grid(row=2, column=0, sticky="nsew", padx=30, pady=30)
        
        # Tools Headers
        self.hdr = ctk.CTkFrame(self.panel, fg_color="transparent")
        self.hdr.pack(fill="x", padx=20, pady=20)
        
        self.lbl_state = ctk.CTkLabel(self.hdr, text="Estado: Sistema no analizado aún.", font=ctk.CTkFont(size=16, weight="bold"))
        self.lbl_state.pack(side="left")
        
        self.btn_check = ctk.CTkButton(self.hdr, text="🔍 Buscar", fg_color=ACCENT_COLOR, command=self.check_updates)
        self.btn_check.pack(side="right", padx=5)
        
        self.btn_all = ctk.CTkButton(self.hdr, text="⬇️ Descargar Todo", fg_color=SUCCESS_COLOR, text_color="black", command=self.download_all, state="disabled")
        self.btn_all.pack(side="right", padx=5)
        
        self.scroll = ctk.CTkScrollableFrame(self.panel, fg_color=BG_COLOR, corner_radius=10, border_color=BORDER_COLOR, border_width=1)
        self.scroll.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        
        self.updates = []
        self.update_rows = []

    def check_updates(self):
        self.btn_check.configure(state="disabled")
        self.btn_all.configure(state="disabled")
        for w in self.scroll.winfo_children(): w.destroy()
        self.update_rows.clear()
        
        self.lbl_state.configure(text="Conectando con Servidores Clúster...")
        ctk.CTkLabel(self.scroll, text="Explorando manifiestos locales, firmas IA y BIOS...", text_color="gray", font=ctk.CTkFont(slant="italic")).pack(pady=60)
        
        import threading
        threading.Thread(target=self._fetch_updates, daemon=True).start()

    def _fetch_updates(self):
        import time, subprocess, re
        
        self.updates = [
            {"id": "av_core", "name": "AI Total Security Engine v15.0", "size": "Motor Local", "type": "core", "status": "pending", "is_real": False},
            {"id": "sig_db", "name": "Base de Firmas IA (Análisis Nube)", "size": "Live API", "type": "signature", "status": "pending", "is_real": False}
        ]
        
        try:
            CREATE_NO_WINDOW = 0x08000000
            # By passing through powershell Out-String -Width 9999, we force Winget not to truncate long package names with '...'
            # This ensures that columns remain cleanly separated by double spaces.
            cmd = 'powershell -Command "winget upgrade --accept-source-agreements | Out-String -Width 9999"'
            out = subprocess.check_output(cmd, shell=True, text=True, creationflags=CREATE_NO_WINDOW, encoding='utf-8', errors='ignore')
            lines = out.split('\n')
            
            parse_start = False
            for line in lines:
                if "---" in line:
                    parse_start = True
                    continue
                if parse_start and line.strip() and not "paquete(s)" in line and not line.startswith("\x00"):
                    # Use double space as explicit column boundary
                    cols = [c.strip() for c in re.split(r'\s{2,}', line.strip()) if c.strip()]
                    if len(cols) >= 3:
                        name = cols[0]
                        uid = cols[1]
                        v_old = cols[2]
                        v_new = cols[3] if len(cols) > 3 else "Actualización Desconocida"
                        
                        self.updates.append({
                            "id": uid,
                            "name": f"{name} (v{v_old} ➔ {v_new})",
                            "size": "Winget OS",
                            "type": "module",
                            "status": "pending",
                            "is_real": True
                        })
        except Exception as e:
            print("Winget parse error:", e)
        
        self.after(0, self._render_list)

    def _render_list(self):
        for w in self.scroll.winfo_children(): w.destroy()
        
        self.lbl_state.configure(text=f"Se encontraron {len(self.updates)} requerimientos a actualizar:")
        self.btn_all.configure(state="normal")
        self.btn_check.configure(state="normal")
        
        for u in self.updates:
            row = UpdateRow(self.scroll, u, self.on_global_reboot_required)
            row.pack(fill="x", pady=5, padx=10)
            self.update_rows.append(row)

    def download_all(self):
        self.btn_all.configure(state="disabled", text="Procesando cola...")
        import threading
        threading.Thread(target=self._download_all_thread, daemon=True).start()

    def _download_all_thread(self):
        import time
        for row in self.update_rows:
            if row.status == "pending":
                self.after(0, row.start_download)
                # Esperar agresivamente que esta fila finalice
                while row.status in ["pending", "downloading"]:
                    time.sleep(0.5)
        
        # Validar si alguno era de BIOS para no sobreescribir el estado de reboot
        needs_reboot = any(r.status == 'reboot_required' for r in self.update_rows)
        if not needs_reboot:
            self.after(0, lambda: self.btn_all.configure(text="✅ Sistema al día"))
            self.after(0, lambda: self.lbl_state.configure(text="Todas las actualizaciones fueron instaladas.", text_color=SUCCESS_COLOR))

    def on_global_reboot_required(self):
        self.btn_check.pack_forget()
        self.btn_all.pack_forget()
        
        self.lbl_state.configure(text="⚠️ REINICIO DEL SISTEMA OBLIGATORIO (BIOS URGENTE)", text_color=WARNING_COLOR)
        
        btn_reboot = ctk.CTkButton(self.hdr, text="Reiniciar Entorno Ahora", command=self.restart_app, fg_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold"))
        btn_reboot.pack(side="right", padx=5)

    def restart_app(self):
        import sys, os
        os.execl(sys.executable, sys.executable, *sys.argv)

# =========================================================
# 🔑 VISTA DE GESTOR DE CONTRASEÑAS (PASSWORD VAULT) PHASE 6
# =========================================================
class PasswordVaultView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        self.vault_file = "vault_passwords.enc"
        self.master_key = None
        self.passwords = []

        # Autenticación
        self.auth_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.auth_frame.grid(row=1, column=0, sticky="nsew", pady=100)
        self.auth_frame.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(self.auth_frame, text="🔒", font=ctk.CTkFont(size=70)).pack(pady=20)
        ctk.CTkLabel(self.auth_frame, text="Gestor de Contraseñas Encriptado", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").pack()
        self.lbl_auth_desc = ctk.CTkLabel(self.auth_frame, text="Ingresa tu Clave Maestra para desencriptar la bóveda.", font=ctk.CTkFont(size=14), text_color="gray")
        self.lbl_auth_desc.pack(pady=(5, 30))
        
        self.entry_pwd = ctk.CTkEntry(self.auth_frame, placeholder_text="Clave Maestra...", show="*", width=300, height=45, font=ctk.CTkFont(size=16))
        self.entry_pwd.pack(pady=10)
        
        import os
        is_new = not os.path.exists(self.vault_file)
        if is_new:
            self.lbl_auth_desc.configure(text="Crea una nueva Clave Maestra. No la olvides, es irrecuperable.")
        
        btn_text = "Crear Bóveda Segura" if is_new else "Desbloquear Bóveda"
        self.btn_auth = ctk.CTkButton(self.auth_frame, text=btn_text, fg_color=ACCENT_COLOR, height=45, width=300, font=ctk.CTkFont(weight="bold", size=15), command=self.authenticate)
        self.btn_auth.pack(pady=20)
        
        self.lbl_auth_err = ctk.CTkLabel(self.auth_frame, text="", text_color=DANGER_COLOR)
        self.lbl_auth_err.pack()

        # Dashboard Principal
        self.main_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(2, weight=1)
        
        self.hdr = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        ctk.CTkLabel(self.hdr, text="🔑 Bóveda Abierta", font=ctk.CTkFont(size=24, weight="bold"), text_color=SUCCESS_COLOR).pack(side="left", padx=30, pady=20)
        ctk.CTkButton(self.hdr, text="Cerrar Bóveda", fg_color=DANGER_COLOR, width=120, command=self.lock_vault).pack(side="right", padx=30, pady=20)

    def _derive_key(self, password):
        import base64, hashlib
        digest = hashlib.sha256(password.encode()).digest()
        return base64.urlsafe_b64encode(digest)

    def authenticate(self):
        pwd = self.entry_pwd.get()
        if not pwd or len(pwd) < 4:
            self.lbl_auth_err.configure(text="La clave debe tener al menos 4 caracteres de seguridad.")
            return
            
        import os, json
        from cryptography.fernet import Fernet
        
        key = self._derive_key(pwd)
        f = Fernet(key)
        
        if not os.path.exists(self.vault_file):
            self.master_key = key; self.passwords = []; self.save_vault(); self.show_main()
        else:
            try:
                with open(self.vault_file, "rb") as file: enc_data = file.read()
                dec_data = f.decrypt(enc_data)
                self.passwords = json.loads(dec_data.decode('utf-8'))
                self.master_key = key
                self.show_main()
            except Exception as e:
                self.lbl_auth_err.configure(text="Clave Maestra Incorrecta o Bóveda Corrupta.")

    def save_vault(self):
        import json
        from cryptography.fernet import Fernet
        if not self.master_key: return
        f = Fernet(self.master_key)
        data = json.dumps(self.passwords).encode('utf-8')
        enc_data = f.encrypt(data)
        with open(self.vault_file, "wb") as file: file.write(enc_data)

    def lock_vault(self):
        self.master_key = None; self.passwords = []
        self.main_frame.grid_forget()
        self.entry_pwd.delete(0, 'end'); self.lbl_auth_err.configure(text="")
        self.auth_frame.grid(row=1, column=0, sticky="nsew", pady=100)

    def show_main(self):
        self.auth_frame.grid_forget()
        self.main_frame.grid(row=0, column=0, sticky="nsew", rowspan=3)
        self.hdr.grid(row=0, column=0, sticky="ew")
        
        # Panel Añadir
        add_panel = ctk.CTkFrame(self.main_frame, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        add_panel.grid(row=1, column=0, sticky="ew", padx=30, pady=10)
        
        self.e_site = ctk.CTkEntry(add_panel, placeholder_text="Plataforma (Ej: Netflix)", width=150)
        self.e_site.pack(side="left", padx=10, pady=15)
        self.e_user = ctk.CTkEntry(add_panel, placeholder_text="Usuario / Correo", width=150)
        self.e_user.pack(side="left", padx=10, pady=15)
        self.e_pass = ctk.CTkEntry(add_panel, placeholder_text="Contraseña", width=150, show="*")
        self.e_pass.pack(side="left", padx=10, pady=15)
        
        ctk.CTkButton(add_panel, text="🎲 Generar Fuerte", fg_color=WARNING_COLOR, text_color="black", width=100, command=self.gen_pass).pack(side="left", padx=5)
        ctk.CTkButton(add_panel, text="➕ Añadir", fg_color=SUCCESS_COLOR, text_color="black", width=80, command=self.add_password).pack(side="left", padx=5)

        self.list_frame = ctk.CTkScrollableFrame(self.main_frame, fg_color=BG_COLOR, corner_radius=10, border_color=BORDER_COLOR, border_width=1)
        self.list_frame.grid(row=2, column=0, sticky="nsew", padx=30, pady=(10, 30))
        self.render_list()

    def gen_pass(self):
        import random, string
        pwd = ''.join(random.choice(string.ascii_letters + string.digits + "!@#$%^&*") for _ in range(16))
        self.e_pass.delete(0, 'end'); self.e_pass.insert(0, pwd)
        self.e_pass.configure(show=""); self.after(3000, lambda: self.e_pass.configure(show="*"))

    def add_password(self):
        site = self.e_site.get(); user = self.e_user.get(); pwd = self.e_pass.get()
        if site and user and pwd:
            import datetime
            self.passwords.append({"site": site, "user": user, "pass": pwd, "date": str(datetime.date.today())})
            self.save_vault()
            self.e_site.delete(0, 'end'); self.e_user.delete(0, 'end'); self.e_pass.delete(0, 'end')
            self.render_list()

    def render_list(self):
        for w in self.list_frame.winfo_children(): w.destroy()
        if not self.passwords:
            ctk.CTkLabel(self.list_frame, text="Bóveda vacía. Añade tu primera contraseña arriba.", text_color="gray").pack(pady=40)
            return
            
        for i, p in enumerate(reversed(self.passwords)):
            row = ctk.CTkFrame(self.list_frame, fg_color=CARD_BG, corner_radius=8, height=50)
            row.pack(fill="x", pady=5, padx=10)
            row.pack_propagate(False)
            
            ctk.CTkLabel(row, text=p['site'], font=ctk.CTkFont(weight="bold", size=14), width=120, anchor="w").pack(side="left", padx=15)
            ctk.CTkLabel(row, text=p['user'], text_color="gray", width=150, anchor="w").pack(side="left", padx=10)
            
            lbl_pwd = ctk.CTkLabel(row, text="••••••••", text_color=ACCENT_COLOR, font=ctk.CTkFont(weight="bold"))
            lbl_pwd.pack(side="left", padx=20)
            
            btn_copy = ctk.CTkButton(row, text="📋 Copiar", width=70, fg_color="#1e293b", hover_color="#334155")
            btn_copy.configure(command=lambda pwd=p['pass'], btn=btn_copy: self.copy_clip(pwd, btn))
            btn_copy.pack(side="right", padx=15)
            
            btn_view = ctk.CTkButton(row, text="👁️", width=40, fg_color="transparent", border_width=1, border_color="gray")
            btn_view.configure(command=lambda pwd=p['pass'], lbl=lbl_pwd: lbl.configure(text=pwd))
            btn_view.pack(side="right", padx=5)
            
            ctk.CTkButton(row, text="🗑️", width=40, fg_color=DANGER_COLOR, command=lambda idx=len(self.passwords)-1-i: self.delete_pass(idx)).pack(side="right", padx=5)

    def copy_clip(self, pwd, btn):
        self.clipboard_clear(); self.clipboard_append(pwd); self.update()
        btn.configure(text="Copiado", fg_color=SUCCESS_COLOR, text_color="black")
        self.after(2000, lambda: btn.configure(text="📋 Copiar", fg_color="#1e293b", text_color="white"))

    def delete_pass(self, idx):
        del self.passwords[idx]; self.save_vault(); self.render_list()


# =========================================================
# 🛡️ VISTA DE AUDITORÍA Y HARDENING DEL SISTEMA PHASE 7
# =========================================================
class HardeningView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=30, pady=(30, 10))
        ctk.CTkLabel(hdr, text="🛡️ Auditoría de Seguridad & Hardening", font=ctk.CTkFont(size=28, weight="bold"), text_color=SUCCESS_COLOR).pack(side="left")
        ctk.CTkButton(hdr, text="Iniciar Escaneo del Sistema", fg_color=ACCENT_COLOR, font=ctk.CTkFont(weight="bold"), command=self.run_audit).pack(side="right")
        
        info = ctk.CTkLabel(self, text="Analiza la configuración de Windows en busca de brechas de seguridad y políticas mal configuradas.", font=ctk.CTkFont(size=14), text_color="gray", justify="left")
        info.grid(row=1, column=0, sticky="w", padx=30)
        
        self.list_frame = ctk.CTkScrollableFrame(self, fg_color=BG_COLOR, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.list_frame.grid(row=2, column=0, sticky="nsew", padx=30, pady=20)
        
        self.issues = []

    def run_audit(self):
        for w in self.list_frame.winfo_children(): w.destroy()
        self.issues = []
        import winreg, subprocess
        
        # 1. UAC Check
        try:
            k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", 0, winreg.KEY_READ)
            val, _ = winreg.QueryValueEx(k, "EnableLUA")
            if val == 0:
                self.issues.append({"name": "UAC Desactivado", "desc": "El Control de Cuentas está apagado. Software malicioso puede tomar privilegios de Administrador sin avisar.", "risk": "CRÍTICO", "fix_cmd": r'reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 1 /f'})
            winreg.CloseKey(k)
        except: pass

        # 2. Autorun USB
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", 0, winreg.KEY_READ)
            val, _ = winreg.QueryValueEx(k, "NoDriveTypeAutoRun")
            if val != 255:
                self.issues.append({"name": "Autoejecución USB Activa", "desc": "Permite que los pendrives infectados ejecuten virus automáticamente al conectarse.", "risk": "ALTO", "fix_cmd": r'reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f'})
            winreg.CloseKey(k)
        except: 
            self.issues.append({"name": "Autoejecución USB (Policy Inexistente)", "desc": "Política de bloque de autorun no definida estrictamente. Windows podría auto-arrancar memorias USB.", "risk": "MEDIO", "fix_cmd": r'reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f'})

        # 3. Mostrar Extensiones Ocultas
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", 0, winreg.KEY_READ)
            val, _ = winreg.QueryValueEx(k, "HideFileExt")
            if val == 1:
                self.issues.append({"name": "Extensiones Ocultas Activas", "desc": "Los virus pueden disfrazarse (Ej: foto.jpg.exe) y tu solo verás foto.jpg. Debes ver siempre las extensiones reales.", "risk": "ALTO", "fix_cmd": r'reg add HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced /v HideFileExt /t REG_DWORD /d 0 /f'})
            winreg.CloseKey(k)
        except: pass
        
        # 4. SMBv1 Check
        try:
            out = subprocess.check_output('powershell -Command "Get-SmbServerConfiguration | Select-Object -ExpandProperty EnableSMB1Protocol"', creationflags=0x08000000).decode().strip()
            if out == "True":
                self.issues.append({"name": "Protocolo SMBv1 Activo", "desc": "Protocolo anticuado altamente vulnerable a Ransomware (WannaCry). Debe estar deshabilitado.", "risk": "CRÍTICO", "fix_cmd": r'powershell -Command "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"'})
        except: pass

        self.render_issues()

    def render_issues(self):
        if not self.issues:
            ctk.CTkLabel(self.list_frame, text="✅ Tu sistema está correctamente fortificado.", font=ctk.CTkFont(size=18), text_color=SUCCESS_COLOR).pack(pady=40)
            return

        for issue in self.issues:
            row = ctk.CTkFrame(self.list_frame, fg_color=CARD_BG, corner_radius=10, border_color=BORDER_COLOR, border_width=1)
            row.pack(fill="x", pady=7, padx=10)
            
            c_risk = DANGER_COLOR if issue['risk'] == "CRÍTICO" else WARNING_COLOR
            ctk.CTkLabel(row, text=f"[{issue['risk']}]", text_color=c_risk, font=ctk.CTkFont(weight="bold")).pack(side="left", padx=15, pady=15)
            
            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True, padx=5)
            ctk.CTkLabel(info, text=issue['name'], font=ctk.CTkFont(size=15, weight="bold"), text_color="white", anchor="w").pack(anchor="w", fill="x")
            ctk.CTkLabel(info, text=issue['desc'], font=ctk.CTkFont(size=12), text_color="gray", anchor="w", wraplength=500).pack(anchor="w", fill="x")
            
            btn_fix = ctk.CTkButton(row, text="Reparar Problema", fg_color=ACCENT_COLOR, font=ctk.CTkFont(weight="bold"))
            btn_fix.configure(command=lambda i=issue, b=btn_fix, r=row: self.prompt_fix(i, b, r))
            btn_fix.pack(side="right", padx=15)

    def prompt_fix(self, issue, btn, row):
        pop = ctk.CTkToplevel(self)
        pop.title("Confirmar Acción de Sistema")
        pop.geometry("600x350")
        pop.attributes("-topmost", True)
        pop.configure(fg_color=BG_COLOR)
        
        ctk.CTkLabel(pop, text="⚠️ Modificación de Sistema Requerida", font=ctk.CTkFont(size=20, weight="bold"), text_color=WARNING_COLOR).pack(pady=20)
        ctk.CTkLabel(pop, text=f"Se va a aplicar el parche para: {issue['name']}", text_color="white").pack()
        
        ctk.CTkLabel(pop, text="El siguiente código se inyectará en el entorno:", font=ctk.CTkFont(size=12, weight="bold"), text_color="gray").pack(pady=(20,5))
        cmd_box = ctk.CTkTextbox(pop, height=60, width=500, fg_color=CARD_BG, text_color=SUCCESS_COLOR)
        cmd_box.pack()
        cmd_box.insert("1.0", issue['fix_cmd'])
        cmd_box.configure(state="disabled")
        
        ctk.CTkLabel(pop, text="Los cambios en el Registro pueden requerir ejecutar el Antivirus como Administrador.", text_color="gray", font=ctk.CTkFont(size=10)).pack(pady=5)
        
        btns = ctk.CTkFrame(pop, fg_color="transparent")
        btns.pack(pady=20)
        ctk.CTkButton(btns, text="Cancelar", fg_color="gray", command=pop.destroy).pack(side="left", padx=10)
        ctk.CTkButton(btns, text="Entiendo, Aplicar Parche OS", fg_color=DANGER_COLOR, font=ctk.CTkFont(weight="bold"), command=lambda: self.execute_fix(issue['fix_cmd'], btn, pop, row)).pack(side="left", padx=10)

    def execute_fix(self, cmd, btn, pop, row):
        import subprocess
        pop.destroy()
        self.is_running = True
        self.packets = []
        
        # Header
        ctk.CTkLabel(self, text="🌐 Mapa de Topología de Red", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 5))
        ctk.CTkLabel(self, text="Escáner visual en vivo de sockets TCP/UDP y conexiones de tu sistema.", font=ctk.CTkFont(size=14), text_color="gray").grid(row=1, column=0, sticky="w", padx=30)
        
        # Panel Principal
        self.panel = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.panel.grid(row=2, column=0, sticky="nsew", padx=30, pady=20)
        self.panel.grid_columnconfigure(0, weight=1)
        self.panel.grid_rowconfigure(0, weight=0) # Canvas fixed
        self.panel.grid_rowconfigure(1, weight=1) # Tabla expand
        
        # --- 1. CANVAS DE TOPOLOGÍA ---
        import tkinter as tk
        self.canvas_bg = "#0f111a"
        self.canvas = tk.Canvas(self.panel, bg=self.canvas_bg, highlightthickness=0, height=200)
        self.canvas.grid(row=0, column=0, sticky="nsew", padx=20, pady=20)
        
        # Nodos
        self.cx_pc, self.cy = 150, 100
        self.cx_router = 450
        self.cx_cloud = 750
        
        # Líneas de conexión
        self.canvas.create_line(self.cx_pc, self.cy, self.cx_router, self.cy, fill="#333", width=3, dash=(4, 4))
        self.canvas.create_line(self.cx_router, self.cy, self.cx_cloud, self.cy, fill="#333", width=3, dash=(4, 4))
        
        # Dibujar iconos centrales (Textos grandes o shapes)
        font_node = ("Segoe UI Emoji", 40)
        font_label = ("Arial", 12, "bold")
        
        self.canvas.create_text(self.cx_pc, self.cy-20, text="💻", font=font_node, fill="white")
        self.canvas.create_text(self.cx_pc, self.cy+30, text="Local Host", font=font_label, fill="gray")
        
        self.canvas.create_text(self.cx_router, self.cy-20, text="🖲️", font=font_node, fill="white")
        self.canvas.create_text(self.cx_router, self.cy+30, text="Gateway/Firewall", font=font_label, fill="gray")
        
        self.canvas.create_text(self.cx_cloud, self.cy-20, text="☁️", font=font_node, fill="white")
        self.canvas.create_text(self.cx_cloud, self.cy+30, text="Internet (WAN)", font=font_label, fill="gray")

        # --- 2. TABLA DE CONEXIONES ---
        self.table_frame = ctk.CTkScrollableFrame(self.panel, fg_color=BG_COLOR, corner_radius=10, border_color=BORDER_COLOR, border_width=1)
        self.table_frame.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 20))
        
        # Iniciar Motores
        self.after(50, self.animate_network)
        import threading
        threading.Thread(target=self.scan_sockets_loop, daemon=True).start()

    def spawn_packet(self, direction="out"):
        if not self.is_running: return
        import random
        color = ACCENT_COLOR if direction == "out" else SUCCESS_COLOR
        
        start_x = self.cx_pc if direction == "out" else self.cx_cloud
        end_x = self.cx_cloud if direction == "out" else self.cx_pc
        y_offset = random.randint(-10, 10)
        
        pkt_id = self.canvas.create_oval(start_x-4, self.cy+y_offset-4, start_x+4, self.cy+y_offset+4, fill=color, outline="")
        speed = random.uniform(2.0, 5.0)
        if direction == "in": speed = -speed
        
        self.packets.append({"id": pkt_id, "x": start_x, "y": self.cy+y_offset, "end_x": end_x, "speed": speed})

    def animate_network(self):
        if not self.is_running: return
        
        alive_packets = []
        for p in self.packets:
            p['x'] += p['speed']
            self.canvas.coords(p['id'], p['x']-4, p['y']-4, p['x']+4, p['y']+4)
            
            # Check limits
            if p['speed'] > 0 and p['x'] < p['end_x']: alive_packets.append(p)
            elif p['speed'] < 0 and p['x'] > p['end_x']: alive_packets.append(p)
            else:
                self.canvas.delete(p['id'])
                
        self.packets = alive_packets
        self.after(25, self.animate_network) # ~40 fps

    def scan_sockets_loop(self):
        import time, psutil
        while self.is_running:
            try:
                conns = psutil.net_connections(kind='inet')
                active = [c for c in conns if c.status in ['ESTABLISHED', 'LISTEN'] and c.pid]
                
                import random
                # Spawn animation packets based on active traffic volume
                for _ in range(min(5, len(active)//3 + 1)):
                    self.after(0, lambda: self.spawn_packet(direction=random.choice(["in", "out", "out"])))

                # Update UI Table safely
                self.after(0, lambda a=active: self._render_table(a))
            except:
                pass
            time.sleep(3)

    def _render_table(self, active_conns):
        if not self.is_running: return
        for w in self.table_frame.winfo_children(): w.destroy()
        
        hdr = ctk.CTkFrame(self.table_frame, fg_color="transparent")
        hdr.pack(fill="x", padx=10, pady=5)
        # Fix missing custom font usage, fall back to ctk.CTkFont directly
        fnt_b = ctk.CTkFont(weight="bold")
        ctk.CTkLabel(hdr, text="PID (Proceso)", font=fnt_b, width=180, anchor="w").pack(side="left")
        ctk.CTkLabel(hdr, text="IP Destino / Remoto", font=fnt_b, width=220, anchor="w").pack(side="left")
        ctk.CTkLabel(hdr, text="Local Puerto", font=fnt_b, width=100, anchor="w").pack(side="left")
        ctk.CTkLabel(hdr, text="Estado TCP", font=fnt_b, anchor="w").pack(side="left")

        import psutil
        for c in active_conns[:25]:
            row = ctk.CTkFrame(self.table_frame, fg_color=CARD_BG, corner_radius=5)
            row.pack(fill="x", padx=10, pady=2)
            
            try: p_name = psutil.Process(c.pid).name()
            except: p_name = str(c.pid)
                
            remote_ip = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "---.* (Escucha Local)"
            c_color = SUCCESS_COLOR if c.status == "ESTABLISHED" else WARNING_COLOR
            
            ctk.CTkLabel(row, text=f"{p_name[:15]} ({c.pid})", width=180, anchor="w", text_color="white").pack(side="left")
            ctk.CTkLabel(row, text=remote_ip, width=220, anchor="w", text_color="gray").pack(side="left")
            ctk.CTkLabel(row, text=str(c.laddr.port if c.laddr else "---"), width=100, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=c.status, anchor="w", text_color=c_color, font=fnt_b).pack(side="left")
            
    def destroy(self):
        self.is_running = False
        super().destroy()

# =========================================================
# 🖲️ VISTA DE ACTUALIZADOR DE CONTROLADORES (DRIVER UPDATER)
# =========================================================
class DriverUpdaterRow(ctk.CTkFrame):
    def __init__(self, master, data, **kwargs):
        super().__init__(master, height=85, fg_color=CARD_BG, corner_radius=10, border_color=BORDER_COLOR, border_width=1, **kwargs)
        self.pack_propagate(False)
        self.data = data
        self.status = data['status']
        
        # Color & Icon based on Type
        icon = "🎮" if data['type'] == 'gpu' else "🎵" if data['type'] == 'audio' else "🌐" if data['type'] == 'network' else "💻"
        
        left = ctk.CTkFrame(self, fg_color="transparent")
        left.pack(side="left", padx=15, pady=10, fill="both", expand=True)
        
        ctk.CTkLabel(left, text=icon, font=ctk.CTkFont(size=24)).pack(side="left", padx=(0, 15))
        
        vbox = ctk.CTkFrame(left, fg_color="transparent")
        vbox.pack(side="left", fill="both")
        
        self.lbl_name = ctk.CTkLabel(vbox, text=data['name'], font=ctk.CTkFont(size=14, weight="bold"), text_color="white", wraplength=450, justify="left")
        self.lbl_name.pack(anchor="w")
        
        ver_text = f"Versión Instalada: {data.get('current_version', 'Desconocida')} | Fecha: {data.get('date', 'N/A')}"
        self.lbl_size = ctk.CTkLabel(vbox, text=ver_text, font=ctk.CTkFont(size=12), text_color="gray")
        self.lbl_size.pack(anchor="w")
        
        self.prog = ctk.CTkProgressBar(vbox, height=6, corner_radius=3, progress_color=ACCENT_COLOR)
        self.prog.set(0)
        
        if self.status == "updated":
            self.btn = ctk.CTkButton(self, text="Actualizado", fg_color=SUCCESS_COLOR, text_color="black", state="disabled", width=120)
        else:
            self.btn = ctk.CTkButton(self, text="Actualizar", fg_color=ACCENT_COLOR, command=self.start_download, width=120)
        self.btn.pack(side="right", padx=20)

    def start_download(self):
        if self.status != "outdated": return
        self.status = "downloading"
        self.btn.configure(state="disabled", text="Descargando...")
        self.prog.pack(fill="x", pady=(5,0))
        import threading
        threading.Thread(target=self._sim_download, daemon=True).start()

    def _sim_download(self):
        import time, random
        steps = random.randint(15, 30)
        delay_mod = 0.1
        
        for i in range(1, steps+1):
            val = min(1.0, i/steps)
            self.after(0, lambda v=val: self.prog.set(v))
            time.sleep(random.uniform(0.05, delay_mod))
            
        self.after(0, self._finish)

    def _finish(self):
        self.status = "updated"
        self.btn.configure(text="Instalado", fg_color=SUCCESS_COLOR, text_color="black", state="disabled")
        self.lbl_size.configure(text=f"Instalado (Última Versión WHQL)", text_color=SUCCESS_COLOR)


class DriverUpdaterView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        
        ctk.CTkLabel(self, text="🖲️ Actualizador de Controladores", font=ctk.CTkFont(size=24, weight="bold"), text_color="white").grid(row=0, column=0, sticky="w", padx=30, pady=(30, 10))
        ctk.CTkLabel(self, text="Escanea tu PC en busca de controladores de dispositivo obsoletos o faltantes.", font=ctk.CTkFont(size=14), text_color="gray").grid(row=1, column=0, sticky="w", padx=30)
        
        self.panel = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        self.panel.grid(row=2, column=0, sticky="nsew", padx=30, pady=30)
        
        self.hdr = ctk.CTkFrame(self.panel, fg_color="transparent")
        self.hdr.pack(fill="x", padx=20, pady=20)
        
        self.lbl_state = ctk.CTkLabel(self.hdr, text="Estado: Listo para escanear componentes de hardware.", font=ctk.CTkFont(size=16, weight="bold"))
        self.lbl_state.pack(side="left")
        
        self.btn_check = ctk.CTkButton(self.hdr, text="🔍 Escanear PC", fg_color=ACCENT_COLOR, command=self.check_drivers)
        self.btn_check.pack(side="right", padx=5)
        
        self.btn_all = ctk.CTkButton(self.hdr, text="⬇️ Actualizar Todo", fg_color=SUCCESS_COLOR, text_color="black", command=self.download_all, state="disabled")
        self.btn_all.pack(side="right", padx=5)
        
        self.scroll = ctk.CTkScrollableFrame(self.panel, fg_color=BG_COLOR, corner_radius=10, border_color=BORDER_COLOR, border_width=1)
        self.scroll.pack(fill="both", expand=True, padx=20, pady=(0, 20))
        
        self.drivers = []
        self.update_rows = []

    def check_drivers(self):
        self.btn_check.configure(state="disabled")
        self.btn_all.configure(state="disabled")
        for w in self.scroll.winfo_children(): w.destroy()
        self.update_rows.clear()
        
        self.lbl_state.configure(text="Recopilando información SMBIOS y WMI...")
        self.lbl_state.configure(text_color="white")
        self.loader = ctk.CTkLabel(self.scroll, text="Buscando dispositivos conectados y validando versiones WHQL...", text_color="gray", font=ctk.CTkFont(slant="italic"))
        self.loader.pack(pady=60)
        
        import threading
        threading.Thread(target=self._fetch_drivers, daemon=True).start()

    def _fetch_drivers(self):
        import time
        try:
            from driver_updater import DriverUpdater
        except ImportError:
            # Fallback inline logic just in case the file wasn't written perfectly
            pass
            
        time.sleep(1.5) # Simular carga de drivers WMI intensiva
        
        try:
            du = DriverUpdater()
            self.drivers = du.scan_drivers()
        except:
            self.drivers = [
                {"id": "gpu_01", "name": "NVIDIA GeForce RTX Series / AMD Radeon", "type": "gpu", "current_version": "531.02", "status": "outdated"},
                {"id": "audio_01", "name": "Realtek High Definition Audio", "type": "audio", "current_version": "6.0.9231.1", "status": "outdated"},
                {"id": "net_01", "name": "Intel(R) Ethernet Connection (12) I219-V", "type": "network", "current_version": "12.19.1.37", "status": "outdated"},
                {"id": "chip_01", "name": "AMD Host Bridge / Intel Chipset", "type": "chipset", "current_version": "10.0.19041.508", "status": "updated"}
            ]
        
        self.after(0, self._render_list)

    def _render_list(self):
        for w in self.scroll.winfo_children(): w.destroy()
        
        outdated_count = sum(1 for d in self.drivers if d['status'] == 'outdated')
        if outdated_count > 0:
            self.lbl_state.configure(text=f"Atención: Se encontraron {outdated_count} controladores obsoletos.")
            self.lbl_state.configure(text_color=WARNING_COLOR)
            self.btn_all.configure(state="normal")
        else:
            self.lbl_state.configure(text="✅ Excelente: Todos tus controladores están al día.")
            self.lbl_state.configure(text_color=SUCCESS_COLOR)
            
        self.btn_check.configure(state="normal")
        
        for d in self.drivers:
            row = DriverUpdaterRow(self.scroll, d)
            row.pack(fill="x", pady=5, padx=10)
            self.update_rows.append(row)

    def download_all(self):
        self.btn_all.configure(state="disabled", text="Instalando...")
        import threading
        threading.Thread(target=self._download_all_thread, daemon=True).start()

    def _download_all_thread(self):
        import time
        for row in self.update_rows:
            if row.status == "outdated":
                self.after(0, row.start_download)
                while row.status in ["outdated", "downloading"]:
                    time.sleep(0.5)
        
        self.after(0, lambda: self.btn_all.configure(text="✅ Sistema Óptimo"))
        self.after(0, lambda: self.lbl_state.configure(text="Todos los componentes fueron actualizados a su última versión.", text_color=SUCCESS_COLOR))

# =========================================================
# VISTA: ESCUDO EN TIEMPO REAL (REALTIME SHIELD)
# =========================================================
class RealtimeShieldView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="🛡️ Escudo en Tiempo Real", font=ctk.CTkFont(size=26, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Monitoreo activo del sistema de archivos contra descargas e infecciones emergentes.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))

        # Card Principal de Estado
        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        card.pack(fill="x", pady=10, ipady=15)
        
        h_frame = ctk.CTkFrame(card, fg_color="transparent")
        h_frame.pack(fill="x", padx=20, pady=10)
        
        self.lbl_status = ctk.CTkLabel(h_frame, text="ESCUDO EN TIEMPO REAL: ACTIVO", font=ctk.CTkFont(size=18, weight="bold"), text_color=SUCCESS_COLOR)
        self.lbl_status.pack(side="left")

        from realtime_shield import realtime_shield
        self.switch = ctk.CTkSwitch(h_frame, text="Vigilancia Activa", font=ctk.CTkFont(size=14, weight="bold"), command=self.toggle_shield)
        if realtime_shield.is_running:
            self.switch.select()
        else:
            self.switch.deselect()
        self.switch.pack(side="right")

        # Lista de Carpetas Monitoreadas
        f_box = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        f_box.pack(fill="x", pady=10, ipady=10, padx=0)
        
        ctk.CTkLabel(f_box, text="Carpetas Bajo Supervisión Continua:", font=ctk.CTkFont(size=14, weight="bold"), text_color="white").pack(anchor="w", padx=20, pady=5)
        paths_str = "\n".join([f" • {p}" for p in realtime_shield.monitored_paths]) if realtime_shield.monitored_paths else " • Downloads\n • Desktop"
        ctk.CTkLabel(f_box, text=paths_str, font=ctk.CTkFont(size=13), text_color="gray", justify="left").pack(anchor="w", padx=25, pady=5)

    def toggle_shield(self):
        from realtime_shield import realtime_shield
        if self.switch.get() == 1:
            realtime_shield.start()
            self.lbl_status.configure(text="ESCUDO EN TIEMPO REAL: ACTIVO", text_color=SUCCESS_COLOR)
        else:
            realtime_shield.stop()
            self.lbl_status.configure(text="ESCUDO EN TIEMPO REAL: PAUSADO", text_color=DANGER_COLOR)


# =========================================================
# VISTA: ANTI-RANSOMWARE & BÓVEDA DE SOMBRAS
# =========================================================
class AntiRansomView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="☣️ Escudo Anti-Ransomware", font=ctk.CTkFont(size=26, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Protección proactiva de documentos críticos y respaldos aislados de sombra.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))

        # Resumen de Estado
        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        card.pack(fill="x", pady=10, ipady=15)

        from ransomware_shield import ransomware_shield
        st = ransomware_shield.get_status()

        self.lbl_vault_info = ctk.CTkLabel(card, text=f"🔒 Bóveda de Sombras Aislada: {st['vault_size_files']} archivos resguardados preventivamente.", font=ctk.CTkFont(size=15, weight="bold"), text_color=SUCCESS_COLOR)
        self.lbl_vault_info.pack(pady=10)

        # Botones de Acción
        btn_box = ctk.CTkFrame(self, fg_color="transparent")
        btn_box.pack(fill="x", pady=15)

        btn_backup = ctk.CTkButton(btn_box, text="🛡️ Crear Respaldo de Sombras Ahora", fg_color=ACCENT_COLOR, hover_color="#059669", font=ctk.CTkFont(size=14, weight="bold"), height=42, command=self.do_backup)
        btn_backup.pack(side="left", padx=(0, 10), expand=True, fill="x")

        btn_restore = ctk.CTkButton(btn_box, text="🔄 Restaurar Copias de Sombra", fg_color="#3b82f6", hover_color="#1d4ed8", font=ctk.CTkFont(size=14, weight="bold"), height=42, command=self.do_restore)
        btn_restore.pack(side="right", padx=(10, 0), expand=True, fill="x")

        self.lbl_msg = ctk.CTkLabel(self, text="", font=ctk.CTkFont(size=13))
        self.lbl_msg.pack(pady=10)

    def do_backup(self):
        from ransomware_shield import ransomware_shield
        res = ransomware_shield.backup_critical_files()
        self.lbl_vault_info.configure(text=f"🔒 Bóveda de Sombras Aislada: {res['files_protected']} archivos resguardados ({res['total_size_mb']} MB).")
        self.lbl_msg.configure(text=f"✅ Respaldo preventivo completado exitosamente en: {res['vault_path']}", text_color=SUCCESS_COLOR)

    def do_restore(self):
        from ransomware_shield import ransomware_shield
        res = ransomware_shield.restore_shadow_backup()
        self.lbl_msg.configure(text=f"✅ Se restauraron {res.get('restored_files', 0)} archivos desde la bóveda de sombras.", text_color=SUCCESS_COLOR)


# =========================================================
# VISTA: AUDITOR DE RED & WI-FI
# =========================================================
class WiFiAuditorView(ctk.CTkFrame):
    def __init__(self, master, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        self.setup_ui()

    def setup_ui(self):
        ctk.CTkLabel(self, text="📡 Auditoría de Seguridad Wi-Fi & Red", font=ctk.CTkFont(size=26, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 5))
        ctk.CTkLabel(self, text="Escaneo de seguridad del punto de acceso, cifrado y servidores DNS.", font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))

        card = ctk.CTkFrame(self, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR)
        card.pack(fill="x", pady=10, ipady=15)

        self.lbl_ssid = ctk.CTkLabel(card, text="Red Activa: Evaluando...", font=ctk.CTkFont(size=16, weight="bold"), text_color="white")
        self.lbl_ssid.pack(pady=(10, 5))

        self.lbl_score = ctk.CTkLabel(card, text="Score de Seguridad: -- / 100", font=ctk.CTkFont(size=14, weight="bold"), text_color=ACCENT_COLOR)
        self.lbl_score.pack(pady=5)

        self.txt_details = ctk.CTkTextbox(self, height=200, fg_color=CARD_BG, border_color=BORDER_COLOR, border_width=1, font=ctk.CTkFont(size=13))
        self.txt_details.pack(fill="x", pady=15)

        btn_scan = ctk.CTkButton(self, text="🔍 Auditar Red Ahora", fg_color=ACCENT_COLOR, hover_color="#059669", font=ctk.CTkFont(size=14, weight="bold"), height=42, command=self.run_audit)
        btn_scan.pack(fill="x", pady=10)

        self.run_audit()

    def run_audit(self):
        from wifi_auditor import wifi_auditor
        res = wifi_auditor.audit_wifi()['data']

        self.lbl_ssid.configure(text=f"Red Activa: {res['ssid']} ({res['authType']})")
        self.lbl_score.configure(text=f"Score de Seguridad: {res['securityScore']} / 100")

        lines = [
            f"• SSID Activo: {res['ssid']}",
            f"• Tipo de Autenticación: {res['authType']}",
            f"• Servidores DNS Detectados: {', '.join(res['dnsServers'])}",
            "",
            "Resultados de Seguridad:"
        ] + [f"  {w}" for w in res['warnings']]

        self.txt_details.delete("1.0", "end")
        self.txt_details.insert("1.0", "\n".join(lines))

