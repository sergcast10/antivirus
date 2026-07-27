import customtkinter as ctk
print("Imported ctk")
try:
    app = ctk.CTk()
    print("Created app")
    app.after(1000, lambda: (print("Closing"), app.destroy()))
    app.mainloop()
    print("Done")
except Exception as e:
    print(f"Error: {e}")
