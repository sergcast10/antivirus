# 🚀 Guía de Ejecución: AI Total Security Suite

Esta documentación detalla los comandos necesarios para poner en marcha todos los componentes de la suite.

---

## 🐍 1. Backend & Desktop (Python)
El motor principal que gestiona el escaneo, la bóveda y sirve el API para el móvil.

**Requisitos**: Python 3.10 o superior.

### Instalación de Dependencias
Ejecuta esto la primera vez para preparar el entorno:
```bash
cd backend-python
pip install -r requirements.txt
```

### Iniciar la Aplicación (GUI + API)
Este comando lanza la interfaz de escritorio y el servidor FastAPI simultáneamente:
```bash
python main.py
```
> [!NOTE]
> El servidor API escuchará en el puerto **8000** por defecto.

---

## 📱 2. Mobile App (Flutter)
La aplicación para Android/iOS con sincronización de Bóveda y 2FA.

**Requisitos**: Flutter SDK instalado y un emulador (Android/iOS) o dispositivo físico conectado.

### Preparación
```bash
cd mobile-flutter
flutter pub get
```

### Ejecutar en Emulador/Dispositivo
```bash
flutter run
```

### Ejecutar en la Web (Modo Debug)
Si prefieres probar la interfaz móvil en el navegador:
```bash
flutter run -d chrome
```

---

## 🌐 3. Interfaz Web (Native Python)
Una versión ligera de la suite accesible desde cualquier navegador, servida directamente por el Backend.

**Instrucciones**:
1. Asegúrate de que el **Backend (Python)** esté corriendo.
2. Abre tu navegador favorito.
3. Ingresa a la siguiente dirección:
   
👉 **[http://localhost:8000](http://localhost:8000)**

---

## 🛠️ Resumen de Puertos y Servicios

| Servicio | Comando | URL / Acceso |
| :--- | :--- | :--- |
| **API & Web** | `python main.py` | `http://localhost:8000` |
| **Escritorio** | `python main.py` | (Ventana Nativa CTK) |
| **Móvil** | `flutter run` | (Dispositivo / Emulador) |

> [!IMPORTANT]
> Para que la **Sincronización** funcione, el Backend debe estar activo antes de intentar desbloquear la Bóveda en el Móvil.
