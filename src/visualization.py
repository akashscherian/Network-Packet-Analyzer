import plotly.express as px
import pandas as pd

def create_protocol_chart(df):
    if df.empty:
        return None
    counts = df['Protocol'].value_counts().reset_index()
    counts.columns = ['Protocol', 'Count']
    fig = px.pie(counts, values='Count', names='Protocol', title='Protocol Distribution', hole=0.4)
    fig.update_layout(height=300, margin=dict(l=20, r=20, t=40, b=20))
    return fig

def create_traffic_timeline(df):
    if df.empty:
        return None
    # Resample by second if possible
    # Ensure Timestamp is datetime
    df['Timestamp'] = pd.to_datetime(df['Timestamp'])
    # Group by second
    timeline = df.set_index('Timestamp').resample('1s').size().reset_index(name='Packets/Sec')
    fig = px.line(timeline, x='Timestamp', y='Packets/Sec', title='Network Traffic (Packets/s)')
    fig.update_layout(height=300, margin=dict(l=20, r=20, t=40, b=20))
    return fig

def create_top_talkers_chart(df):
    if df.empty:
        return None
    counts = df['Source'].value_counts().head(10).reset_index()
    counts.columns = ['Source IP', 'Packets']
    fig = px.bar(counts, x='Source IP', y='Packets', title='Top Source IPs')
    fig.update_layout(height=300, margin=dict(l=20, r=20, t=40, b=20))
    return fig

def create_port_usage_chart(df):
    if df.empty:
        return None
    # Filter out 0/None ports
    valid_ports = df[df['DstPort'] > 0]['DstPort']
    counts = valid_ports.value_counts().head(10).reset_index()
    counts.columns = ['Port', 'Count']
    # Convert port to string for categorical axis
    counts['Port'] = counts['Port'].astype(str)
    fig = px.bar(counts, x='Port', y='Count', title='Top Destination Ports')
    fig.update_layout(height=300, margin=dict(l=20, r=20, t=40, b=20))
    return fig
