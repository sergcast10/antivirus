import sys
import traceback

def run_test():
    try:
        from gui import AntivirusApp
        
        print("[TEST] Initializing AntivirusApp...")
        app = AntivirusApp()
        
        print("[TEST] App initialized. current_view =", app.current_view)
        
        print("\n[TEST] Simulating click on 'sec_dash'...")
        app.show_view("sec_dash")
        print("[TEST] sec_dash packed. current_view =", app.current_view)
        
        print("\n[TEST] Simulating click on 'fw' (Firewall Avanzado) tile...")
        app.show_view("fw")
        print("[TEST] fw packed. current_view =", app.current_view)
        print("[TEST] SUCCESS! No exceptions thrown.")
        
    except Exception as e:
        print("[TEST] CRITICAL EXCEPTION CAUGHT!")
        traceback.print_exc()

if __name__ == "__main__":
    run_test()
