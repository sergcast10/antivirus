@echo off
title AI TOTAL SECURITY SUITE - PANEL DE CONTROL
chcp 65001 > nul
cls

:menu
echo ====================================================
echo 🛡️ AI TOTAL SECURITY SUITE - ARQUITECTURA HÍBRIDA
echo ====================================================
echo.
echo --- STACK RECOMENDADO (FRONTEND + BACKEND) ---
echo 1. Python Backend (API & IA) + Next.js Web Dashboard
echo 2. Python Backend (API & IA) + Flutter Web (Chrome)
echo 3. Python Backend (API & IA) + C# WPF Desktop
echo.
echo --- BACKENDS ---
echo 4. Python Backend (FastAPI API & IA - Puerto 8000)
echo 5. Python Desktop GUI (CustomTkinter)
echo 6. Rust High-Speed Scan Engine (CLI)
echo.
echo --- FRONTENDS ---
echo 7. Next.js Web Dashboard
echo 8. C# WPF Windows Desktop
echo 9. Flutter Mobile / Web App
echo.
echo 0. Salir
echo ====================================================
set /p opcion="Selecciona una opción [0-9]: "

if "%opcion%"=="1" (
    echo Iniciando Python Backend + Next.js Web...
    start "Python Backend API & IA" cmd /k "cd backend-python && python main.py"
    start "Next.js Web Dashboard" cmd /k "cd frontend && npm run dev"
    goto exit
)
if "%opcion%"=="2" (
    echo Iniciando Python Backend + Flutter Web...
    start "Python Backend API & IA" cmd /k "cd backend-python && python main.py"
    start "Flutter Web App" cmd /k "cd mobile-flutter && flutter run -d chrome"
    goto exit
)
if "%opcion%"=="3" (
    echo Iniciando Python Backend + C# WPF Desktop...
    start "Python Backend API & IA" cmd /k "cd backend-python && python main.py"
    start "C# WPF Desktop App" cmd /k "cd frontend-csharp && dotnet run"
    goto exit
)
if "%opcion%"=="4" (
    start "Python Backend API & IA" cmd /k "cd backend-python && python main.py"
    goto exit
)
if "%opcion%"=="5" (
    start "Python Desktop GUI" cmd /k "cd backend-python && python gui.py"
    goto exit
)
if "%opcion%"=="6" (
    start "Rust Scan Engine CLI" cmd /k "cd backend-rust && cargo run -- --scan ./"
    goto exit
)
if "%opcion%"=="7" (
    start "Next.js Web Dashboard" cmd /k "cd frontend && npm run dev"
    goto exit
)
if "%opcion%"=="8" (
    start "C# WPF Desktop App" cmd /k "cd frontend-csharp && dotnet run"
    goto exit
)
if "%opcion%"=="9" (
    start "Flutter Mobile App" cmd /k "cd mobile-flutter && flutter run"
    goto exit
)
if "%opcion%"=="0" goto exit

echo Opción inválida. Intenta de nuevo.
pause
goto menu

:exit
echo ¡Listo!
