import psutil
print("Interfaces detectadas:")
for iface, addrs in psutil.net_if_addrs().items():
    stats = psutil.net_if_stats().get(iface)
    is_up = stats.isup if stats else False
    print(f"- {iface} (Up: {is_up})")
    for addr in addrs:
        print(f"  {addr.family}: {addr.address}")
