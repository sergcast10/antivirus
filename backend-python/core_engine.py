import ctypes
import ctypes.wintypes as wintypes
from ctypes import byref, sizeof, POINTER, Structure
import time

# Constantes de kernel32 / psapi
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

# Librerías
psapi = ctypes.WinDLL('psapi', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
ntdll = ctypes.WinDLL('ntdll', use_last_error=True)

# Tipos para ctypes
DWORD = wintypes.DWORD
HANDLE = wintypes.HANDLE
LPDWORD = POINTER(DWORD)
HMODULE = wintypes.HMODULE
SIZE_T = ctypes.c_size_t

# Definiciones de Estructuras
class MEMORY_BASIC_INFORMATION(Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", SIZE_T),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]

class NativeProcessMonitor:
    """
    Motor nativo para operaciones de monitoreo avanzadas a baja latencia usando Syscalls y Kernel APIs.
    Mucho más rápido que WMI e inferior en sobrecarga a psutil.
    """
    def __init__(self):
        # Buffer reusado para EnumProcesses incrementa masivamente el rendimiento
        self.max_procs = 2048
        self.pid_array_type = wintypes.DWORD * self.max_procs
        
    def enum_processes(self):
        """Devuelve un set de PIDs activos usando EnumProcesses nativo (~1ms)"""
        pids = self.pid_array_type()
        bytes_returned = wintypes.DWORD()
        
        if psapi.EnumProcesses(byref(pids), sizeof(pids), byref(bytes_returned)):
            num_procs = int(bytes_returned.value / sizeof(wintypes.DWORD))
            return set(pids[i] for i in range(num_procs) if pids[i] != 0)
        return set()

    def get_process_name_and_exe(self, pid):
        """Retorna (nombre_proceso, ruta_ejecutable) nativamente"""
        h_process = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_process:
            return ("Unknown", "Unknown")

        try:
            exe_path_buffer = ctypes.create_unicode_buffer(512)
            size = wintypes.DWORD(512)
            
            # QueryFullProcessImageNameW es rápido y seguro
            if kernel32.QueryFullProcessImageNameW(h_process, 0, exe_path_buffer, byref(size)):
                exe_path = exe_path_buffer.value
                name = exe_path.split('\\')[-1]
                return (name, exe_path)
            
            # Fallback a nombre base
            base_name_buffer = ctypes.create_unicode_buffer(512)
            if psapi.GetModuleBaseNameW(h_process, None, base_name_buffer, 512):
                return (base_name_buffer.value, "Unknown")
        finally:
            kernel32.CloseHandle(h_process)
            
        return ("Unknown", "Unknown")

    def check_process_hollowing(self, pid):
        """
        Detección Avanzada EDR: Verifica si el proceso tiene firmas de inyección o 
        Procesos Huecos (Hollowing) leyendo directamente su memoria.
        El malware suele inyectar ejecutables (que empiezan con 'MZ') en zonas de memoria privadas o sin nombre.
        Devuelve (bool_hollowing, string_razon).
        """
        h_process = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_process:
            return False, ""

        try:
            # Leeremos las cabeceras/estructuras básicas, no toda la memoria
            # Una técnica es escanear regiones para PAGE_EXECUTE_READWRITE
            address = ctypes.c_void_p(0)
            mbi = MEMORY_BASIC_INFORMATION()
            
            # Parámetros básicos para simplificar
            MEM_COMMIT = 0x1000
            PAGE_EXECUTE_READWRITE = 0x40
            
            # Limitar iteraciones para rendimiento (no escanear todos los 2TB o 4GB enteramente)
            iter_limit = 100 
            
            while iter_limit > 0:
                result = kernel32.VirtualQueryEx(h_process, address, byref(mbi), sizeof(mbi))
                if result == 0:
                    break
                
                # Si encontramos un bloque de memoria ejecutable e inyectable (RWX) y modificado privadamente:
                if mbi.State == MEM_COMMIT and mbi.Protect == PAGE_EXECUTE_READWRITE:
                    # Leer los primeros 2 bytes para ver si es 'MZ' (Cabecera Archivo Pe/Exe Inyectado Reflectivamente)
                    buffer = ctypes.create_string_buffer(2)
                    bytes_read = SIZE_T(0)
                    
                    if kernel32.ReadProcessMemory(h_process, mbi.BaseAddress, buffer, 2, byref(bytes_read)):
                        if bytes_read.value == 2 and buffer.value == b'MZ':
                            kernel32.CloseHandle(h_process)
                            return True, f"Código PE Oculto (MZ) en memoria inyectada ({hex(mbi.BaseAddress or 0)})"
                
                address = ctypes.c_void_p((mbi.BaseAddress or 0) + mbi.RegionSize)
                iter_limit -= 1

        except Exception as e:
            pass
        finally:
            kernel32.CloseHandle(h_process)
            
        return False, ""

if __name__ == "__main__":
    print("[+] Inicializando Native Core Engine...")
    engine = NativeProcessMonitor()
    t1 = time.time()
    pids = engine.enum_processes()
    t2 = time.time()
    
    print(f"[+] {len(pids)} procesos listados en {(t2-t1)*1000:.2f} ms")
    
    # Prueba pequeña de memoria
    for pid in list(pids)[:10]:
        name, exe = engine.get_process_name_and_exe(pid)
        print(f"    - {pid}: {name}")
