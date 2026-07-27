import asyncio
from scanner import scan_file, init_ai_models
import os

async def test_dl():
    print("--- TEST DE MOTOR DE MACHINE LEARNING (PE) ---")
    init_ai_models()
    
    # 1. Escanear Binario Legítimo de Windows
    print("\n[+] Escaneando Ejecutable Legítimo (cmd.exe)...")
    if os.path.exists("C:\\Windows\\System32\\cmd.exe"):
        with open("C:\\Windows\\System32\\cmd.exe", "rb") as f:
            data = f.read()
            res1 = await scan_file(data, "cmd.exe")
            print(f"Status: {res1['status']} | Score: {res1['threatScore']}%")
            print(f"Heurísticas:\n - " + "\n - ".join(res1['heuristics']))

    # 2. Escanear Archivo Anómalo
    print("\n[+] Escaneando Archivo Mutado/Anómalo...")
    malicious_data = bytes([i % 20 for i in range(500)]) + bytes([240 + (i % 10) for i in range(500)])
    res2 = await scan_file(malicious_data, "mutated_payload.exe")
    print(f"Status: {res2['status']} | Score: {res2['threatScore']}%")
    print(f"Heurísticas:\n - " + "\n - ".join(res2['heuristics']))

if __name__ == "__main__":
    asyncio.run(test_dl())
