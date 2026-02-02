import os
import sys
import psutil
from scapy.all import get_if_list

def is_admin():
    """Check if the script is running with root/admin privileges."""
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Windows
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0

def get_interfaces():
    """Get list of available network interfaces."""
    try:
        # Combine psutil and scapy logic if needed, but scapy's get_if_list is robust
        return get_if_list()
    except Exception as e:
        return [f"Error listing interfaces: {e}"]

def get_default_interface():
    """Try to determine the default interface."""
    # Simple heuristic or scapy's conf.iface
    from scapy.all import conf
    return conf.iface

class Constants:
    DEMO_MODE_WARNING = "⚠️ Running in Demo Mode (No Root Access). Displaying simulated traffic."
    ROOT_REQUIRED_WARNING = "⚠️ Root privileges required for live capture."
