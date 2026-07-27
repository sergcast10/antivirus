# 🛡️ AI Total Security Suite - Documentación General

Bienvenido a la documentación oficial de la **AI Total Security Suite**. Este sistema es una solución de seguridad integral que combina un potente motor en Python con interfaces de vanguardia en Flutter para escritorio, móvil y web.

---

## 📝 1. Resumen de lo Implementado

El sistema se divide en tres componentes principales que trabajan de forma sincronizada:

### 🐍 **Backend & Desktop (Python)**
Este es el "cerebro" del sistema. Gestiona la seguridad local y sirve el API para las aplicaciones móviles.
*   **Motor de Escaneo (Scanner):** Escaneo de archivos en tiempo real contra bases de datos de malware.
*   **Bóveda Segura (Vault):** Contenedor cifrado con **AES-256-GCM** para archivos sensibles.
*   **Actualizador de Drivers:** Escaneo y detección de controladores desactualizados.
*   **HIPS (Intrusion Prevention):** Monitorización de procesos sospechosos y prevención de intrusiones.
*   **Limpiador de Privacidad:** Eliminación de rastros de navegación y archivos temporales.
*   **Sandbox:** Entorno aislado para ejecutar archivos sospechosos sin riesgo.
*   **Interfaz de Usuario:** Diseño premium basado en **Glassmorphism (CustomTkinter)** con estética de Kaspersky 2024.
*   **Servidor API:** API robusta construida con **FastAPI** para sincronización con el móvil.

### 🌐 **Web Dashboard (Next.js)**
Una plataforma de gestión centralizada integrada con el servidor de seguridad.
*   **Gestión de Dispositivos:** Visualización de todos los terminales conectados.
*   **Reportes de Seguridad:** Historial completo de detecciones y limpiezas.
*   **Tecnología:** Desarrollado con **Next.js 15 (App Router)** para máxima velocidad.

### 📱 **Mobile App (Flutter)**
Una aplicación móvil moderna y fluida para gestionar la seguridad desde cualquier lugar.
*   **Dashboard Inteligente:** Resumen visual del estado de seguridad del sistema.
*   **Sincronización de Bóveda:** Acceso remoto a los archivos protegidos en la PC.
*   **Limpiador Remoto:** Capacidad para iniciar limpiezas desde el móvil.
*   **Autenticador 2FA:** Generación de códigos de seguridad para acceso a la bóveda (TOTP).
*   **Diseño:** UI adaptativa (Android/iOS) con animaciones suaves y modo oscuro.

---

## 🚀 2. Comandos de Ejecución

### 🐍 **1. Componente Python (Escritorio / API)**
Asegúrate de tener Python 3.10+ instalado.

```powershell
# 1. Navegar al directorio
cd backend-python

# 2. Instalar todas las dependencias
pip install -r requirements.txt

# 3. Lanzar la Interfaz de Escritorio (GUI)
# Esto abrirá la ventana principal de la Suite AI
python gui.py

# 4. Iniciar el Servidor API & Web (Importante para conectividad móvil)
# Abre una nueva terminal para correr esto simultáneamente
python main.py
```
> [!TIP]
> Si quieres usar la **Aplicación Móvil**, debes tener `python main.py` ejecutándose para que el móvil pueda sincronizar la Bóveda y recibir alertas en tiempo real.

### 🖥️ **2. Web Dashboard (Next.js)**
Requiere Node.js instalado.

```powershell
# 1. Navegar al directorio
cd frontend

# 2. Instalar dependencias (Solo la primera vez)
npm install

# 3. Iniciar en modo desarrollo
npm run dev
```
> [!NOTE]
> La aplicación estará disponible por defecto en: [http://localhost:3000](http://localhost:3000)

### 📱 **3. Componente Flutter (Móvil & Web)**
Requiere Flutter SDK configurado.

**Para Móvil (Android/iOS):**
```powershell
# 1. Navegar al directorio
cd mobile-flutter

# 2. Obtener paquetes
flutter pub get

# 3. Lanzar en el dispositivo seleccionado
flutter run
```

**Para la Web (Versión Flutter):**
```powershell
# Ejecutar en el navegador Chrome
flutter run -d chrome
```

---

## 💻 3. Guía de Emulación y Pruebas

Para probar la aplicación móvil sin un teléfono físico, sigue estos pasos:

### **Listar Dispositivos Disponibles**
Antes de correr, verifica qué emuladores o navegadores están conectados:
```powershell
flutter devices
```

### **Lanzar un Emulador Específico**
Si tienes varios dispositivos configurados (ej. Android Studio):
```powershell
# Ver nombres de emuladores
flutter emulators

# Lanzar un emulador por ID
flutter emulators --launch <Nombre_del_Emulador>
```

### **Atajos Útiles durante la Ejecución**
Mientras la app corre en la terminal:
*   `r`: **Hot Reload** (Actualiza cambios en el código instantáneamente).
*   `R`: **Hot Restart** (Reinicia la app por completo).
*   `q`: Detener la ejecución.
*   `d`: Abrir Herramientas de Desarrollo (DevTools).

---

## 🚀 4. Creación del Instalador (Windows/Linux)

Si quieres generar un ejecutable independiente que no requiera tener Python instalado para funcionar:

1.  **Navega a la carpeta del backend:**
    ```powershell
    cd backend-python
    ```

2.  **Ejecuta el script de construcción:**
    ```powershell
    python setup_build.py
    ```

3.  **Resultado:**
    *   Se creará una carpeta llamada `dist/AI_Total_Security`.
    *   Dentro encontrarás el archivo `AI_Total_Security.exe` (en Windows) o un binario (en Linux).
    *   Este ejecutable inicia la **Interfaz de Escritorio** y el **Servidor API** al mismo tiempo.

> [!IMPORTANT]
> El instalador empaqueta automáticamente todas las dependencias (`CustomTkinter`, `FastAPI`, `uvicorn`, etc.) y los recursos (`Logo`, `Plantillas HTML`). Basta con copiar la carpeta `dist/AI_Total_Security` a otra máquina para que funcione.

---

## 🛠️ Requisitos Técnicos Mínimos
*   **SO:** Windows 10/11 (Recomendado para el Backend).
*   **Python:** 3.10+.
*   **Flutter:** 3.x.
*   **Memoria:** 8GB RAM para emulación fluida.

---
© 2024 AI Total Security Suite - "Privacidad y Potencia en un solo clic"
