A lightweight, Windows-friendly network monitoring and analysis tool. It sniffs packets from your Wi-Fi adapter, stores recent activity in SQLite, pushes live logs and alerts to a web UI via Server-Sent Events (SSE), and renders a simple traffic chart. Built for learning networking and Python while ending with a functional demo.

Features

Live traffic feed (src → dst, protocol) and simple rate-based alerts
Traffic chart (packets per 5s) and summary stats (totals, distinct IPs, active alerts)
Export logs to Excel
SQLite persistence for recent events and alerts
Plain HTML/CSS/JS frontend with Chart.js; Flask + Scapy backend
Windows friendly (Npcap; run as Administrator)

Architecture

Sniffer: Scapy AsyncSniffer on the selected interface (Wi-Fi), ignores loopback
Storage: SQLite tables events and alerts
API (Flask):
SSE: /stream for realtime logs and alerts
REST: /stats, /logs_recent, /alerts, /start, /stop, /block, /health
Frontend: static files (index.html, style.css, script.js) consuming the API

Requirements

Windows 10/11
Python 3.10+
Npcap installed
Administrator shell to allow packet capture
