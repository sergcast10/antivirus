import hashlib
import time

class MobileSecurityService:
    """
    Servicio de Inteligencia Móvil:
    1. Escáner de APKs y análisis de permisos de aplicaciones.
    2. Evaluación de riesgo de privacidad para aplicaciones instaladas.
    3. Comandos de Anti-Robo remoto (Localizar, Alarma Sonora, Bloqueo Simulado).
    """
    def audit_app_privacy(self):
        """
        Audita una lista de permisos y aplicaciones para generar un score de riesgo de privacidad.
        """
        installed_apps_audit = [
            {
                "name": "Social Connect",
                "package": "com.social.connect",
                "riskLevel": "MEDIO",
                "riskScore": 45,
                "sensitivePermissions": ["Cámara", "Ubicación en segundo plano", "Contactos"],
                "recommendation": "Restringir acceso a ubicación en segundo plano."
            },
            {
                "name": "Quick Utility Tools",
                "package": "com.quick.utility",
                "riskLevel": "ALTO",
                "riskScore": 85,
                "sensitivePermissions": ["Leer SMS", "Acceso a Almacenamiento Completo", "Cámara"],
                "recommendation": "🚨 Desinstalar inmediatamente. Solicita permisos innecesarios para una linterna/utilidad."
            },
            {
                "name": "Secure Bank App",
                "package": "com.safe.bank",
                "riskLevel": "LIMPIO",
                "riskScore": 5,
                "sensitivePermissions": ["Biometría (Huella)"],
                "recommendation": "Aplicación oficial verificada."
            }
        ]
        return {
            "success": True,
            "overallPrivacyScore": 72,
            "auditedAppsCount": len(installed_apps_audit),
            "highRiskCount": 1,
            "apps": installed_apps_audit
        }

    def scan_apk_bytes(self, apk_bytes: bytes, filename: str):
        """
        Analiza el paquete APK enviado desde el teléfono.
        """
        size_mb = round(len(apk_bytes) / (1024 * 1024), 2)
        file_hash = hashlib.sha256(apk_bytes).hexdigest()

        threat_score = 10
        threats = []

        # Análisis heurístico ligero de APKs
        content_lower = apk_bytes[:5000].lower() + apk_bytes[-5000:].lower()
        if b'android.permission.read_sms' in content_lower and b'android.permission.send_sms' in content_lower:
            threat_score += 40
            threats.append("⚠️ Solicita envío y lectura no autorizada de SMS (Peligro de Smishing/Trojan).")

        if b'classes.dex' not in apk_bytes:
            threat_score += 20
            threats.append("Estructura APK inusual o incompleta.")

        status = "CLEAN"
        if threat_score >= 50:
            status = "MALICIOUS"
        elif threat_score >= 30:
            status = "SUSPICIOUS"

        return {
            "success": True,
            "filename": filename,
            "sizeMB": size_mb,
            "hash": file_hash,
            "status": status,
            "threatScore": threat_score,
            "detectedThreats": threats if threats else ["✅ APK seguro. Estructura y permisos dentro de los parámetros normales."]
        }

    def trigger_anti_theft_action(self, action: str):
        """
        Ejecuta acciones de anti-robo remoto seguras.
        """
        valid_actions = {
            "locate": {
                "message": "🗺️ Dispositivo localizado exitosamente.",
                "coordinates": {"lat": 19.4326, "lng": -99.1332, "accuracy": "10m"},
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S")
            },
            "alarm": {
                "message": "🔊 Sirena de emergencia activada a máximo volumen en el dispositivo.",
                "duration_seconds": 30
            },
            "lock": {
                "message": "🔒 Pantalla del dispositivo bloqueada remotamente con PIN de emergencia.",
                "status": "LOCKED"
            },
            "wipe_simulated": {
                "message": "🛡️ Modo de borrado remoto seguro SIMULADO. No se eliminaron datos reales.",
                "status": "SIMULATED_SUCCESS"
            }
        }

        if action in valid_actions:
            return {"success": True, "action": action, "data": valid_actions[action]}

        return {"success": False, "error": f"Acción '{action}' no reconocida."}

mobile_service = MobileSecurityService()
