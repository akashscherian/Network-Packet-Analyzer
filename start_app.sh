#!/bin/bash
echo "Installing dependencies..."
pip install -r requirements.txt || pip3 install -r requirements.txt

echo "Starting Network Packet Analyzer..."
echo "If you want to capture live packets, you might need to run this script with sudo."
streamlit run app.py
