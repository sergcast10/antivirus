from fastapi import FastAPI, File, UploadFile, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.templating import Jinja2Templates
from scanner import scan_file
import uvicorn
import psutil
import sys
import os

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")

    return os.path.join(base_path, relative_path)

app = FastAPI(title="AI Antivirus API")

templates = Jinja2Templates(directory=resource_path("templates"))

# Allow CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
async def serve_frontend(request: Request):
    """
    Serves the 100% Python Native Web Interface.
    No Node.js involved!
    """
    return templates.TemplateResponse("index.html", {"request": request})

@app.post("/api/scan")
async def scan_endpoint(file: UploadFile = File(...)):
    """
    Receives an uploaded file and passes its binary content to the AI scanner.
    """
    content = await file.read()
    
    # Process the binary content using our heuristic scanner logic
    result = await scan_file(content, file.filename)
    
    return {
        "success": True,
        "message": "Scan complete",
        "data": result
    }

@app.get("/api/stats")
async def stats_endpoint():
    """
    Returns mock global scanning statistics.
    """
    return {
        "success": True,
        "data": {
            "filesScanned": 1205,
            "threatsDetected": 44
        }
    }

@app.get("/api/network")
async def network_endpoint():
    """
    Returns real-time active network connections for the Network Monitor UI.
    """
    connections = []
    try:
        # Check up to 150 connections to keep the UI fast
        for c in psutil.net_connections()[:150]:
            if c.status in ['LISTEN', 'ESTABLISHED']:
                try:
                    name = psutil.Process(c.pid).name() if c.pid else "System"
                    ip = c.laddr.ip if hasattr(c.laddr, 'ip') else "0.0.0.0"
                    port = c.laddr.port if hasattr(c.laddr, 'port') else 0
                    
                    rip = c.raddr.ip if len(c.raddr) > 0 and hasattr(c.raddr, 'ip') else "-"
                    rport = c.raddr.port if len(c.raddr) > 0 and hasattr(c.raddr, 'port') else "-"
                    r_str = f"{rip}:{rport}" if rip != "-" else "-"
                    
                    # Basic AI Risk Level mock logic (mirroring the desktop app)
                    risk = "BAJO"
                    name_lower = name.lower()
                    if any(x in name_lower for x in ["cmd.exe", "powershell", "python", "nc.exe", "netcat"]):
                        risk = "ALTO"
                    elif port > 49152:
                        risk = "MEDIO"

                    connections.append({
                        "id": f"{c.pid}-{port}-{ip}",
                        "name": name,
                        "pid": c.pid,
                        "protocol": "TCP" if c.type == 1 else "UDP",
                        "localAddress": f"{ip}:{port}",
                        "remoteAddress": r_str,
                        "status": c.status,
                        "risk": risk
                    })
                except Exception:
                    pass
    except Exception as e:
        return {"success": False, "error": str(e)}
    
    return {"success": True, "data": connections}

import json
import os

VAULT_STORAGE = "vault_cloud.json"

@app.post("/api/vault/sync")
async def sync_vault_endpoint(request: Request):
    """
    Recibe los fragmentos cifrados de la Bóveda desde el Desktop.
    No se descifra nada en el servidor (Zero Knowledge).
    """
    data = await request.json()
    with open(VAULT_STORAGE, "w") as f:
        json.dump(data, f)
    return {"success": True, "message": "Bóveda sincronizada en la nube local"}

@app.get("/api/vault/sync")
async def get_vault_sync_endpoint():
    """
    Entrega los datos de la Bóveda al dispositivo móvil.
    """
    if not os.path.exists(VAULT_STORAGE):
        return {"success": False, "message": "No hay datos de sincronización"}
    with open(VAULT_STORAGE, "r") as f:
        data = json.load(f)
    return {"success": True, "data": data}

from privacy_cleaner import PrivacyCleaner
from driver_updater import DriverUpdater
from vulnerability_scanner import VulnerabilityScanner
import subprocess

@app.post("/api/privacy/clean")
async def privacy_clean_endpoint():
    cleaner = PrivacyCleaner()
    deleted_count, bytes_freed = cleaner.clean_garbage()
    mb_freed = round(bytes_freed / (1024 * 1024), 2)
    return {
        "success": True,
        "data": {
            "deletedCount": deleted_count,
            "bytesFreed": bytes_freed,
            "mbFreed": mb_freed
        }
    }

@app.get("/api/drivers/scan")
async def drivers_scan_endpoint():
    updater = DriverUpdater()
    drivers = updater.scan_drivers()
    return {
        "success": True,
        "data": drivers
    }

@app.get("/api/vulnerabilities/scan")
async def vulnerabilities_scan_endpoint():
    vs = VulnerabilityScanner()
    patches_ok, patches_info = vs.scan_os_patches()
    apps = vs.scan_app_vulnerabilities()
    return {
        "success": True,
        "data": {
            "patchesOk": patches_ok,
            "patchesInfo": patches_info,
            "apps": apps
        }
    }

@app.post("/api/rust/scan")
async def rust_scan_endpoint(request: Request):
    body = await request.json()
    scan_path = body.get("path", ".")
    rust_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend-rust"))
    try:
        res = subprocess.check_output(
            ["cargo", "run", "--quiet", "--", "--scan", scan_path],
            cwd=rust_dir,
            shell=True
        ).decode()
        messages = []
        for line in res.strip().split("\n"):
            line = line.strip()
            if line.startswith("{"):
                try:
                    messages.append(json.loads(line))
                except Exception:
                    pass
        return {"success": True, "data": messages}
    except Exception as e:
        return {"success": False, "error": str(e)}

# === NUEVOS ENDPOINTS DE SEGURIDAD AVANZADA (ESCRITORIO Y MÓVIL) ===

from realtime_shield import realtime_shield
from ransomware_shield import ransomware_shield
from wifi_auditor import wifi_auditor
from mobile_security_api import mobile_service
from scanner import update_definitions

@app.get("/api/realtime/status")
async def realtime_status_endpoint():
    return {"success": True, "data": realtime_shield.get_status()}

@app.post("/api/realtime/toggle")
async def realtime_toggle_endpoint(request: Request):
    data = await request.json()
    enable = data.get("enable", True)
    if enable:
        realtime_shield.start()
    else:
        realtime_shield.stop()
    return {"success": True, "data": realtime_shield.get_status()}

@app.get("/api/ransomware/status")
async def ransomware_status_endpoint():
    return {"success": True, "data": ransomware_shield.get_status()}

@app.post("/api/ransomware/backup")
async def ransomware_backup_endpoint():
    res = ransomware_shield.backup_critical_files()
    return res

@app.post("/api/ransomware/restore")
async def ransomware_restore_endpoint():
    res = ransomware_shield.restore_shadow_backup()
    return res

@app.get("/api/wifi/audit")
async def wifi_audit_endpoint():
    res = wifi_auditor.audit_wifi()
    return res

@app.get("/api/mobile/privacy-audit")
async def mobile_privacy_endpoint():
    return mobile_service.audit_app_privacy()

@app.post("/api/mobile/apk-scan")
async def mobile_apk_scan_endpoint(file: UploadFile = File(...)):
    content = await file.read()
    return mobile_service.scan_apk_bytes(content, file.filename)

@app.post("/api/mobile/antitheft/{action}")
async def mobile_antitheft_endpoint(action: str):
    return mobile_service.trigger_anti_theft_action(action)

@app.post("/api/definitions/update")
async def definitions_update_endpoint():
    return await update_definitions()

if __name__ == "__main__":
    # Autostart Realtime Shield
    try:
        realtime_shield.start()
    except Exception as e:
        print(f"[MAIN] Shield Start Warning: {e}")
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)

