import sqlite3
from flask import Flask, render_template_string

app = Flask(__name__)
DB_FILE = "monitor.db"

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="refresh" content="30">
    <title>Network Monitor Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 2rem; }
        h1, h2 { color: #f8fafc; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; margin-bottom: 2rem; }
        .card { background: #1e293b; padding: 1.25rem; border-radius: 10px; border-left: 5px solid #64748b; }
        .card.UP { border-left-color: #22c55e; }
        .card.DOWN { border-left-color: #ef4444; }
        .status { font-weight: bold; font-size: 0.9rem; }
        .UP .status { color: #22c55e; }
        .DOWN .status { color: #ef4444; }
        .panel { background: #1e293b; padding: 1.5rem; border-radius: 10px; max-width: 900px; margin-bottom: 2rem; }
        table { width: 100%; border-collapse: collapse; margin-top: 1rem; }
        th, td { text-align: left; padding: 0.75rem; border-bottom: 1px solid #334155; }
        th { color: #94a3b8; font-size: 0.85rem; text-transform: uppercase; }
        .badge { padding: 0.25rem 0.6rem; border-radius: 999px; font-size: 0.8rem; font-weight: bold; }
        .badge.known { background: rgba(34, 197, 94, 0.15); color: #22c55e; }
        .badge.unknown { background: rgba(239, 68, 68, 0.15); color: #ef4444; }
    </style>
</head>
<body>
    <h1>Network Monitor Dashboard</h1>
    <p>Auto-refreshes every 30 seconds.</p>

    <div class="grid">
        {% for row in latest_status %}
        <div class="card {{ row[2] }}">
            <h3>{{ row[0] }}</h3>
            <p>{{ row[1] }}</p>
            <p class="status">{{ row[2] }} {% if row[3] is not none %} — {{ row[3] }} ms {% endif %}</p>
            <small>Last check: {{ row[4] }}</small>
        </div>
        {% endfor %}
    </div>

    <div class="panel">
        <h2>Recent Bandwidth (kbps)</h2>
        <canvas id="bwChart"></canvas>
    </div>

    <div class="panel">
        <h2>Discovered Subnet Devices ({{ devices | length }})</h2>
        <table>
            <thead>
                <tr>
                    <th>IP Address</th>
                    <th>MAC Address</th>
                    <th>Trust Status</th>
                    <th>First Seen</th>
                    <th>Last Seen</th>
                </tr>
            </thead>
            <tbody>
                {% for dev in devices %}
                <tr>
                    <td>{{ dev[0] }}</td>
                    <td><code>{{ dev[1] }}</code></td>
                    <td>
                        {% if dev[2] == 1 %}
                            <span class="badge known">KNOWN</span>
                        {% else %}
                            <span class="badge unknown">UNKNOWN</span>
                        {% endif %}
                    </td>
                    <td>{{ dev[3] }}</td>
                    <td>{{ dev[4] }}</td>
                </tr>
                {% else %}
                <tr>
                    <td colspan="5">No ARP scan results recorded yet. Make sure monitor.py is running as Administrator.</td>
                </tr>
                {% endfor %}
            </tbody>
        </table>
    </div>

    <script>
        const ctx = document.getElementById('bwChart').getContext('2d');
        new Chart(ctx, {
            type: 'line',
            data: {
                labels: {{ bw_labels | tojson }},
                datasets: [
                    { label: 'Download (kbps)', data: {{ bw_rx | tojson }}, borderColor: '#38bdf8', tension: 0.3 },
                    { label: 'Upload (kbps)', data: {{ bw_tx | tojson }}, borderColor: '#a855f7', tension: 0.3 }
                ]
            },
            options: { scales: { y: { beginAtZero: true } } }
        });
    </script>
</body>
</html>
"""

@app.route("/")
def index():
    conn = sqlite3.connect(DB_FILE)
    latest_status = conn.execute("""
        SELECT name, ip, status, latency_ms, timestamp
        FROM ping_logs
        WHERE id IN (SELECT MAX(id) FROM ping_logs GROUP BY ip)
    """).fetchall()

    bw_rows = conn.execute("""
        SELECT timestamp, rx_kbps, tx_kbps
        FROM bandwidth_logs
        ORDER BY id DESC LIMIT 20
    """).fetchall()

    # Sort unknown devices first, then by most recently seen
    devices = conn.execute("""
        SELECT ip, mac, is_known, first_seen, last_seen
        FROM discovered_devices
        ORDER BY is_known ASC, last_seen DESC
    """).fetchall()
    conn.close()

    bw_rows.reverse()
    bw_labels = [r[0].split(" ")[1] for r in bw_rows]
    bw_rx = [r[1] for r in bw_rows]
    bw_tx = [r[2] for r in bw_rows]

    return render_template_string(
        HTML_TEMPLATE,
        latest_status=latest_status,
        bw_labels=bw_labels,
        bw_rx=bw_rx,
        bw_tx=bw_tx,
        devices=devices
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)