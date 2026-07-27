import time, threading
from gui import AntivirusApp
import traceback

print("Initializing GUI loop test...")
app = AntivirusApp()

def simulate():
    try:
        print("Waiting for splash screen to finish...")
        time.sleep(5)
        print(f"Current view is: {getattr(app, 'current_view', 'NOT FOUND')}")
        
        print("Switching to sec_dash...")
        app.show_view("sec_dash")
        time.sleep(2)
        print(f"Current view after sec_dash: {app.current_view}")
        
        print("Switching to fw...")
        app.show_view("fw")
        time.sleep(2)
        print(f"Current view after fw: {app.current_view}")
        
        print("Loaded views in dict:", list(app.views.keys()))
        
        # Comprobar la estructura del objeto FirewallView en pantalla
        if "fw" in app.views:
            w = app.views["fw"].winfo_width()
            h = app.views["fw"].winfo_height()
            ismap = app.views["fw"].winfo_ismapped()
            print(f"FW Geometry: {w}x{h}, IsMapped: {ismap}")
        else:
            print("FW is NOT IN VIEWS!")
            
    except Exception as e:
        print("EXCEPTION IN SIMULATOR:")
        traceback.print_exc()
    finally:
        import os
        print("Done. Exiting.")
        os._exit(0)

threading.Thread(target=simulate, daemon=True).start()
app.mainloop()
