import customtkinter as ctk
try:
    obj = ctk.CTk()
    btn = ctk.CTkButton(obj, text="Test", font=ctk.CTkFont(size=12))
    print("Standard font OK")
    btn2 = ctk.CTkButton(obj, text="Inter Test", font=ctk.CTkFont(family="Inter", size=12))
    print("Inter font OK")
except Exception as e:
    print(f"Caught error: {e}")
