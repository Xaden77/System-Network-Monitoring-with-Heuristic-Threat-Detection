from flask import Flask, render_template, jsonify
import threading
import time
import psutil
from datetime import datetime
import socket

app = Flask(__name__)
# Global state
network_stats = {
    'inbound_traffic': 0,
    'outbound_traffic': 0,
    'packet_loss': 0,
    'latency': 0,
    'active_threats': 0
}

recent_alerts = []
system_health = {
    'cpu': 0,
    'memory': 0,
    'disk': 0
}

# Configuration for Anomalies
THRESHOLDS = {
    'CPU_HIGH': 80.0,
    'MEM_HIGH': 85.0,
    'NET_OUT_HIGH': 10.0, # Mbps
    'NET_IN_HIGH': 50.0   # Mbps
}

# Track previous network counters
prev_net_io = psutil.net_io_counters()
prev_time = time.time()

def get_ip_address():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"

HOST_IP = get_ip_address()

def generate_alert(alert_type, severity, description):
    # Avoid duplicate alerts in short succession
    if recent_alerts and recent_alerts[0]['type'] == alert_type and \
       (datetime.now() - datetime.strptime(recent_alerts[0]['timestamp'], '%H:%M:%S')).seconds < 10:
        return

    alert = {
        'id': len(recent_alerts) + 1,
        'timestamp': datetime.now().strftime('%H:%M:%S'),
        'type': alert_type,
        'source_ip': HOST_IP,
        'severity': severity,
        'description': description
    }
    recent_alerts.insert(0, alert)
    if len(recent_alerts) > 50:
        recent_alerts.pop()
    
    # Update active threat count
    network_stats['active_threats'] = len([a for a in recent_alerts[:10] if a['severity'] in ['High', 'Critical']])

def monitor_system():
    global prev_net_io, prev_time
    while True:
        # --- Real System Metrics ---
        cpu_usage = psutil.cpu_percent(interval=1) # Blocking call, replaces time.sleep(1)
        mem_usage = psutil.virtual_memory().percent
        disk_usage = psutil.disk_usage('/').percent
        
        system_health['cpu'] = cpu_usage
        system_health['memory'] = mem_usage
        system_health['disk'] = disk_usage

        # --- Real Network Traffic ---
        current_net_io = psutil.net_io_counters()
        current_time = time.time()
        elapsed = current_time - prev_time
        
        sent_mbps = 0
        recv_mbps = 0

        if elapsed > 0:
            sent_mbps = (current_net_io.bytes_sent - prev_net_io.bytes_sent) * 8 / 1_000_000 / elapsed
            recv_mbps = (current_net_io.bytes_recv - prev_net_io.bytes_recv) * 8 / 1_000_000 / elapsed
            
            network_stats['outbound_traffic'] = round(sent_mbps, 2)
            network_stats['inbound_traffic'] = round(recv_mbps, 2)
            
            prev_net_io = current_net_io
            prev_time = current_time

        # --- Heuristic Anomaly Detection ---
        
        # 1. CPU Anomaly
        if cpu_usage > THRESHOLDS['CPU_HIGH']:
            generate_alert("High CPU Load", "Warning", f"CPU usage spiked to {cpu_usage}%")
        
        # 2. Memory Anomaly
        if mem_usage > THRESHOLDS['MEM_HIGH']:
            generate_alert("Memory Saturation", "Medium", f"Memory usage is high: {mem_usage}%")

        # 3. Suspicious Network Outflow (Possible Exfiltration)
        if sent_mbps > THRESHOLDS['NET_OUT_HIGH']:
            generate_alert("High Outbound Traffic", "High", f"Unusual upload speed: {round(sent_mbps, 2)} Mbps")

        # 4. High Inbound Traffic (Possible DoS)
        if recv_mbps > THRESHOLDS['NET_IN_HIGH']:
            generate_alert("High Inbound Traffic", "Medium", f"High download speed detected: {round(recv_mbps, 2)} Mbps")

        # 5. Packet Errors (Real check)
        if current_net_io.errin > 0 or current_net_io.errout > 0:
             # Only alert if errors increase
             pass 

        time.sleep(0.5)

# Start Background Thread
monitor_thread = threading.Thread(target=monitor_system, daemon=True)
monitor_thread.start()

@app.route('/')
def index():
    return render_template('index.html', page='overview')

@app.route('/network')
def network():
    return render_template('network.html', page='network')

@app.route('/threats')
def threats():
    return render_template('threats.html', page='threats')

@app.route('/health')
def health():
    return render_template('health.html', page='health')

@app.route('/settings')
def settings():
    return render_template('settings.html', page='settings')

@app.route('/behavior')
def behavior():
    return render_template('behavior.html', page='behavior')

@app.route('/api/stats')
def get_stats():
    return jsonify({
        'network': network_stats,
        'system': system_health
    })

@app.route('/api/alerts')
def get_alerts():
    return jsonify(recent_alerts[:20])

@app.route('/api/processes')
def get_processes():
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent']):
        try:
            pinfo = proc.info
            # Filter out low usage processes to keep it clean
            if pinfo['cpu_percent'] > 0.1 or pinfo['memory_percent'] > 0.1:
                processes.append(pinfo)
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
    
    # Sort by CPU usage
    processes = sorted(processes, key=lambda p: p['cpu_percent'], reverse=True)[:20]
    return jsonify(processes)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
