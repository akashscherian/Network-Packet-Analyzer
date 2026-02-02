import sys
import os
sys.path.append(os.getcwd())

from src.capture import PacketCapture
from src.analysis import parse_packet_data
from src.visualization import create_protocol_chart
from src.utils import is_admin

print("Modules imported successfully.")

pc = PacketCapture()
print("PacketCapture initialized.")
if not is_admin():
    print("Running in non-admin mode (expected).")
else:
    print("Running in admin mode.")

print("Test Passed.")
