import json
import logging
import socket
import sqlite3
import time
import psutil
import requests
from ping3 import ping
from scapy.all import ARP, Ether, srp

DB_FILE = "monitor.db"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("network_monitor.log"),
        logging.StreamHandler()
    ]
)

def init_db():
    """Create SQLite tables if they don't exist yet."""
    conn = sqlite3.connect(DB_FILE)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ping_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            name TEXT NOT NULL,
            ip TEXT NOT NULL,
            status TEXT NOT NULL,
            latency_ms REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS bandwidth_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            rx_kbps REAL NOT NULL,
            tx_kbps REAL NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS discovered_devices (
            mac TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            is_known INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def log_ping_db(name, ip, status, latency):
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.execute(
        "INSERT INTO ping_logs (timestamp, name, ip, status, latency_ms) VALUES (datetime('now', 'localtime'), ?, ?, ?, ?)",
        (name, ip, status, latency)
    )
    conn.commit()
    conn.close()

def log_bandwidth_db(rx_kbps, tx_kbps):
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.execute(
        "INSERT INTO bandwidth_logs (timestamp, rx_kbps, tx_kbps) VALUES (datetime('now', 'localtime'), ?, ?)",
        (rx_kbps, tx_kbps)
    )
    conn.commit()
    conn.close()

def upsert_device_db(mac, ip, is_known):
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.execute("""
        INSERT INTO discovered_devices (mac, ip, is_known, first_seen, last_seen)
        VALUES (?, ?, ?, datetime('now', 'localtime'), datetime('now', 'localtime'))
        ON CONFLICT(mac) DO UPDATE SET
            ip = excluded.ip,
            is_known = excluded.is_known,
            last_seen = datetime('now', 'localtime')
    """, (mac, ip, 1 if is_known else 0))
    conn.commit()
    conn.close()

def load_config(filepath="config.json"):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)

def check_tcp(ip, port, timeout=2):
    """Measure TCP handshake latency to a specific port."""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return {"status": "UP", "latency_ms": latency_ms}
    except OSError:
        return {"status": "DOWN", "latency_ms": None}

def check_host(target):
    """Use TCP check if 'port' is set, otherwise ICMP ping."""
    ip = target["ip"]
    port = target.get("port")

    if port:
        return check_tcp(ip, port)

    try:
        response = ping(ip, timeout=2)
    except Exception as e:
        logging.error(f"Ping error for {ip}: {e}")
        return {"status": "DOWN", "latency_ms": None}

    if response is None or response is False:
        return {"status": "DOWN", "latency_ms": None}

    return {"status": "UP", "latency_ms": round(response * 1000, 2)}

def scan_subnet_arp(subnet):
    """Broadcast ARP requests across the subnet and return active IP/MAC pairs."""
    devices = []
    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)
        answered, _ = srp(packet, timeout=2, verbose=False)
        for _, received in answered:
            devices.append({
                "ip": received.psrc,
                "mac": received.hwsrc.lower()
            })
    except Exception as e:
        logging.error(f"ARP scan failed (are you running as Admin with Npcap?): {e}")
    return devices

def get_bandwidth_kbps(interval=1):
    before = psutil.net_io_counters()
    time.sleep(interval)
    after = psutil.net_io_counters()
    rx_kbps = ((after.bytes_recv - before.bytes_recv) * 8) / (interval * 1000)
    tx_kbps = ((after.bytes_sent - before.bytes_sent) * 8) / (interval * 1000)
    return round(rx_kbps, 2), round(tx_kbps, 2)

def send_alert(webhook_url, message):
    if not webhook_url:
        return
    try:
        resp = requests.post(webhook_url, json={"content": message}, timeout=5)
        resp.raise_for_status()
    except requests.RequestException as e:
        logging.error(f"Failed to send webhook alert: {e}")

def main():
    init_db()
    config = load_config()
    targets = config.get("targets", [])
    interval = config.get("check_interval_sec", 30)
    fail_threshold = config.get("fail_threshold", 3)
    webhook_url = config.get("webhook_url", "").strip()
    subnet = config.get("subnet", "").strip()
    known_macs = {mac.lower() for mac in config.get("known_macs", [])}

    confirmed_state = {}
    fail_counts = {}
    alerted_unknown_macs = set()

    logging.info(f"Starting Network Monitor ({len(targets)} targets, {fail_threshold}-strike threshold)...")

    while True:
        rx_kbps, tx_kbps = get_bandwidth_kbps(interval=1)
        log_bandwidth_db(rx_kbps, tx_kbps)
        logging.info(f"Bandwidth | Download: {rx_kbps} kbps | Upload: {tx_kbps} kbps")

        for target in targets:
            name = target["name"]
            ip = target["ip"]
            port = target.get("port")
            key = f"{ip}:{port}" if port else ip
            max_latency = target.get("max_latency_ms", 100)

            result = check_host(target)
            status = result["status"]
            latency = result["latency_ms"]

            log_ping_db(name, key, status, latency)

            if status == "UP":
                fail_counts[key] = 0
                logging.info(f"{name} ({key}) is UP - {latency} ms")

                if latency > max_latency:
                    warn_msg = f"⚠️ HIGH LATENCY: {name} ({key}) is at {latency} ms (limit: {max_latency} ms)"
                    logging.warning(warn_msg)
                    send_alert(webhook_url, warn_msg)

                if confirmed_state.get(key) == "DOWN":
                    send_alert(webhook_url, f"✅ RECOVERED: {name} ({key}) is back UP ({latency} ms).")
                confirmed_state[key] = "UP"

            else:
                fail_counts[key] = fail_counts.get(key, 0) + 1
                logging.warning(f"{name} ({key}) FAILED check ({fail_counts[key]}/{fail_threshold})")

                if fail_counts[key] >= fail_threshold and confirmed_state.get(key) != "DOWN":
                    confirmed_state[key] = "DOWN"
                    send_alert(webhook_url, f"🚨 ALERT: {name} ({key}) is DOWN after {fail_threshold} failed checks!")

        if subnet:
            active_devices = scan_subnet_arp(subnet)
            for dev in active_devices:
                mac = dev["mac"]
                ip = dev["ip"]
                is_known = mac in known_macs
                upsert_device_db(mac, ip, is_known)

                if not is_known and mac not in alerted_unknown_macs:
                    alerted_unknown_macs.add(mac)
                    msg = f"🕵️ UNKNOWN DEVICE DETECTED: IP {ip} | MAC {mac}"
                    logging.warning(msg)
                    send_alert(webhook_url, msg)

        time.sleep(max(1, interval - 1))

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        logging.info("Network Monitor stopped by user.")