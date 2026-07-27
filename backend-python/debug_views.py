import customtkinter as ctk
import sys
import traceback

# Mock the master/controller for views
class MockMaster:
    def __init__(self):
        self.cont = self
        self.master = self
        self.realtime_enabled = True

def test_imports():
    try:
        from gui_views import (
            ScannerView, FirewallView, StartupView, ShredderView, VaultView, 
            GameModeView, SmartHomeView, PasswordVaultView, GhostModeView, 
            SystemCleanerView, HardeningView, VMGuardView, WindowsRepairView, 
            IdentityView, EmailShieldView, PrivacyShieldView, AntiRansomView, 
            HIPSView, WebDeviceView, VulnerabilityView, SandboxView, 
            NetStatView, PrivacyCleanerView
        )
        print("All imports successful.")
        
        root = ctk.CTk()
        master = MockMaster()
        
        views = {
            "ScannerView": ScannerView, "FirewallView": FirewallView, "StartupView": StartupView,
            "ShredderView": ShredderView, "VaultView": VaultView, "GameModeView": GameModeView,
            "SmartHomeView": SmartHomeView, "PasswordVaultView": PasswordVaultView,
            "GhostModeView": GhostModeView, "SystemCleanerView": SystemCleanerView,
            "HardeningView": HardeningView, "VMGuardView": VMGuardView,
            "WindowsRepairView": WindowsRepairView, "IdentityView": IdentityView,
            "EmailShieldView": EmailShieldView, "PrivacyShieldView": PrivacyShieldView,
            "AntiRansomView": AntiRansomView, "HIPSView": HIPSView,
            "WebDeviceView": WebDeviceView, "VulnerabilityView": VulnerabilityView,
            "SandboxView": SandboxView, "NetStatView": NetStatView,
            "PrivacyCleanerView": PrivacyCleanerView
        }
        
        for name, cls in views.items():
            try:
                print(f"Testing {name}...")
                if name == "GameModeView":
                   # GameModeView expects nav_btn
                   cls(root, nav_btn=ctk.CTkButton(root))
                else:
                   cls(root)
                print(f"  [OK] {name}")
            except Exception as e:
                print(f"  [FAIL] {name}: {e}")
                traceback.print_exc()
                
    except Exception as e:
        print(f"Import failed: {e}")
        traceback.print_exc()

if __name__ == "__main__":
    test_imports()
