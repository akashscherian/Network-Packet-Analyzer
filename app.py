import streamlit as st
import pandas as pd
import time
import os
from scapy.utils import wrpcap

from src.capture import PacketCapture
from src.analysis import parse_packet_data, run_security_analysis
from src.visualization import create_protocol_chart, create_traffic_timeline, create_top_talkers_chart, create_port_usage_chart
from src.utils import is_admin, Constants

# Page Configuration
st.set_page_config(
    page_title="Network Packet Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for aesthetics
st.markdown("""
<style>
    .reportview-container {
        background: #0e1117;
    }
    .main {
        background-color: #0e1117;
    }
    h1 {
        color: #00ff41;
        font-family: 'Courier New', Courier, monospace;
    }
    .stButton>button {
        color: #00ff41;
        border-color: #00ff41;
        background-color: transparent;
    }
    .stButton>button:hover {
        background-color: #00ff41;
        color: black;
    }
    .metric-card {
        background-color: #262730;
        padding: 15px;
        border-radius: 5px;
        border: 1px solid #444;
    }
</style>
""", unsafe_allow_html=True)

# Initialize Session State
if 'capture' not in st.session_state:
    st.session_state.capture = PacketCapture()

if 'packet_data' not in st.session_state:
    st.session_state.packet_data = pd.DataFrame()

capture = st.session_state.capture

# Sidebar Controls
st.sidebar.title("🛡️ Control Panel")

# Interface Selection (Mock or Real)
if is_admin():
    from src.utils import get_interfaces
    ifaces = get_interfaces()
    selected_iface = st.sidebar.selectbox("Select Interface", ifaces)
else:
    st.sidebar.warning(Constants.DEMO_MODE_WARNING)
    selected_iface = None

# Filters
st.sidebar.subheader("Filters")
filter_proto = st.sidebar.multiselect(
    "Protocol", ["TCP", "UDP", "ICMP", "DNS", "HTTP"], default=["TCP", "UDP", "DNS", "HTTP"]
)

# Actions
col1, col2 = st.sidebar.columns(2)
with col1:
    if st.button("▶ START", use_container_width=True):
        capture.start(interface=selected_iface)
with col2:
    if st.button("⏹ STOP", use_container_width=True):
        capture.stop()

if st.sidebar.button("🗑️ CLEAR DATA", use_container_width=True):
    capture.clear()
    st.session_state.packet_data = pd.DataFrame()

# Export
st.sidebar.markdown("---")
st.sidebar.subheader("Export")
if st.sidebar.button("Generate Pcap"):
    packets = capture.get_packets()
    if packets:
        # Save to temp
        tmp_path = "capture.pcap"
        wrpcap(tmp_path, packets)
        with open(tmp_path, "rb") as f:
            pcap_data = f.read()
        st.sidebar.download_button(
            label="Download .pcap",
            data=pcap_data,
            file_name="network_traffic.pcap",
            mime="application/vnd.tcpdump.pcap"
        )
        os.remove(tmp_path)
    else:
        st.sidebar.error("No packets to export.")

# Main Display
st.title("Network Packet Analyzer")

# Status Bar
if capture.running:
    st.success(f"Running... Capturing on {selected_iface if selected_iface else 'Simulated Network'}")
else:
    st.info("Stopped. Ready to capture.")

# Data Processing
packets = capture.get_packets()
if packets:
    # Convert new packets to DF
    # Optimization: Only parse if count changed significantly or simple full re-parse for MVP
    # For performance, we might want to optimize this, but for <5000 packets it's okay.
    df = pd.DataFrame([parse_packet_data(p) for p in packets])
    st.session_state.packet_data = df
else:
    df = st.session_state.packet_data

# Dashboard
if not df.empty:
    # Filter DF based on sidebar
    # Note: Scapy filter is applied at capture, but we can do post-filter
    if filter_proto:
        # A simple string match on Protocol column
        df_filtered = df[df['Protocol'].isin(filter_proto)]
    else:
        df_filtered = df

    # KPIS
    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    kpi1.metric("Total Packets", len(df))
    kpi2.metric("Displayed", len(df_filtered))
    kpi3.metric("Duration", f"{(df['Timestamp'].max() - df['Timestamp'].min()).seconds}s" if len(df) > 1 else "0s")
    
    # Security Alerts
    alerts = run_security_analysis(df_filtered)
    kpi4.metric("Security Alerts", len(alerts), delta_color="inverse")

    if alerts:
        st.error(f"Security Alerts Detected: {len(alerts)}")
        with st.expander("View Security Alerts"):
            for alert in alerts:
                st.write(f"⚠️ {alert}")

    # Visualizations
    st.markdown("### Traffic Overview")
    chart1, chart2 = st.columns(2)
    
    with chart1:
        st.plotly_chart(create_protocol_chart(df_filtered), use_container_width=True)
    with chart2:
        st.plotly_chart(create_traffic_timeline(df_filtered), use_container_width=True)
        
    chart3, chart4 = st.columns(2)
    with chart3:
        st.plotly_chart(create_top_talkers_chart(df_filtered), use_container_width=True)
    with chart4:
        st.plotly_chart(create_port_usage_chart(df_filtered), use_container_width=True)

    # Packet Table
    st.markdown("### Live Packet Stream")
    
    # Show dataframe
    st.dataframe(
        df_filtered[['Timestamp', 'Source', 'Destination', 'Protocol', 'Length', 'Info', 'Flag', 'Encrypted']],
        use_container_width=True,
        height=300
    )

    # Detailed Inspection
    st.markdown("### Packet Inspector")
    selected_packet_idx = st.number_input("Select Packet ID (Index)", min_value=0, max_value=len(df_filtered)-1 if not df_filtered.empty else 0, step=1)
    
    if not df_filtered.empty and selected_packet_idx < len(df_filtered):
        row = df_filtered.iloc[selected_packet_idx]
        
        tab1, tab2 = st.tabs(["Details", "Payload"])
        
        with tab1:
            st.json({
                "Timestamp": str(row['Timestamp']),
                "Source": row['Source'],
                "Destination": row['Destination'],
                "Protocol": row['Protocol'],
                "SrcPort": row['SrcPort'],
                "DstPort": row['DstPort'],
                "Flags": row['Flag']
            })
            
        with tab2:
            st.code(row['Payload'])
            
else:
    st.info("No packets captured yet. Click START to begin.")
    if not is_admin():
         st.markdown(f"*{Constants.DEMO_MODE_WARNING}*")

# Auto-refresh mechanism
if capture.running:
    time.sleep(1)
    st.rerun()
