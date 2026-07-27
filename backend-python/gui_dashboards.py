import customtkinter as ctk
from gui_components import ACCENT_COLOR, CARD_BG, BORDER_COLOR

class DashboardGrid(ctk.CTkFrame):
    """Clase base reutilizable para crear los Grids estilo Kaspersky"""
    def __init__(self, master, title, desc, tiles, **kwargs):
        super().__init__(master, fg_color="transparent", **kwargs)
        self.grid_columnconfigure(0, weight=1)
        
        ctk.CTkLabel(self, text=title, font=ctk.CTkFont(size=28, weight="bold"), text_color=ACCENT_COLOR).pack(anchor="w", pady=(0, 2))
        ctk.CTkLabel(self, text=desc, font=ctk.CTkFont(size=14), text_color="gray").pack(anchor="w", pady=(0, 20))
        
        # Scrollable por si hay muchas tarjetas
        self.grid_frame = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.grid_frame.pack(fill="both", expand=True)
        self.grid_frame.grid_columnconfigure((0, 1, 2), weight=1, uniform="g")
        
        for i, tile in enumerate(tiles):
            title_text, desc_text, icon, view_id = tile
            r = i // 3
            c = i % 3
            self._make_tile(self.grid_frame, r, c, title_text, desc_text, icon, view_id)

    def _make_tile(self, parent, r, c, title, desc, icon, view_id):
        # El contenedor explicitly define la geometría para evitar el colapso del scrollable frame
        f = ctk.CTkFrame(parent, fg_color=CARD_BG, corner_radius=15, border_width=1, border_color=BORDER_COLOR, height=140)
        f.grid(row=r, column=c, sticky="nsew", padx=10, pady=10)
        f.pack_propagate(False)
        
        # El botón captura todo el espacio interno y se encarga del Hover y Click nativamente
        btn_text = f"{icon}\n\n{title}\n\n{desc}"
        btn = ctk.CTkButton(f, text=btn_text, fg_color="transparent", hover_color="#1e293b", corner_radius=15,
                            font=ctk.CTkFont(size=13, weight="bold"),
                            command=lambda v=view_id: self.winfo_toplevel().show_view(v))
        btn.pack(fill="both", expand=True)


class SecurityDashboardView(DashboardGrid):
    def __init__(self, master, **kwargs):
        tiles = [
            ("Escudo Tiempo Real", "Supervisión activa de disco", "🛡️", "realtime"),
            ("Anti-Ransomware", "Respaldo y bloqueo de cifrado", "☣️", "ransom"),
            ("Firewall Avanzado", "Control bidireccional de red", "🌐", "fw"),
            ("Inteligencia HIPS", "Detección Zero-Day en RAM", "🎯", "hips"),
            ("Escudo Web & USB", "Bloquea amenazas externas", "🛡️", "web"),
            ("Protección Identidad", "Vigila tus contraseñas", "👤", "ident"),
            ("Escudo de Correo", "Analiza adjuntos peligrosos", "📧", "mail"),
            ("Escáner de Vulnerab.", "Auditoría de software OS", "🔍", "vuln"),
            ("Entorno Sandbox", "Ejecución aislada y segura", "📦", "sandbox"),
            ("Auditoría Hardening", "Cierra puertos Windows", "🛡️", "hard"),
            ("VM Guard", "Virtualización Segura", "💻", "vm")
        ]
        super().__init__(master, "Seguridad Total", "Controles de protección avanzada y módulos inteligentes.", tiles, **kwargs)

class PrivacyDashboardView(DashboardGrid):
    def __init__(self, master, **kwargs):
        tiles = [
            ("Bóveda de Archivos", "Cifrado Militar AES-256", "🔐", "vault"),
            ("Auditoría Wi-Fi", "Inspección de cifrado y DNS", "📡", "wifi"),
            ("Gestor Contraseñas", "Keypass encriptado local", "📝", "pass"),
            ("Escudo de Privacidad", "Monitorea cámara y micro", "🛡️", "privacy"),
            ("Red Fantasma", "Enruta tráfico seguro", "👻", "ghost"),
            ("Limpiador Rastros", "Borra cookies y trackers", "🧹", "clean"),
            ("Smart Home", "Audita red Wi-Fi y LAN", "🏠", "home")
        ]
        super().__init__(master, "Protección de Privacidad", "Salvaguarda tu identidad digital y datos sensibles.", tiles, **kwargs)

class PerformanceDashboardView(DashboardGrid):
    def __init__(self, master, **kwargs):
        tiles = [
            ("Control de Arranque", "Acelera el encendido de PC", "🚀", "start"),
            ("Optimizador de RAM", "Libera memoria del sistema", "📈", "perf"),
            ("Trituradora Archivos", "Borrado nivel Gutmann", "💀", "shred"),
            ("Modo Juego", "Desactiva alertas FPS", "🎮", "game"),
            ("Reparación Windows", "Arregla archivos corruptos", "🔧", "repair"),
            ("Updater Software", "Gestiona parches vulnerables", "🔄", "update"),
            ("Actualizador Hardware", "Instala drivers obsoletos", "🖲️", "driver"),
            ("Monitor Conexiones", "Audita tu tarjeta de red", "📡", "netstat")
        ]
        super().__init__(master, "Mantenimiento y Rendimiento", "Herramientas para mantener el ordenador como el primer día.", tiles, **kwargs)
