from flask import Flask, jsonify, request, Response, stream_with_context
from flask_cors import CORS, cross_origin
from monitor import Monitor
import json, time

app = Flask(__name__)
CORS(app)

monitor = Monitor()

@app.get("/health")
def health():
    return jsonify({"status":"ok"}), 200

@app.post("/start")
def start():
    data = request.get_json() or {}
    monitor.start(
        threshold=data.get("threshold", 50),
        window=data.get("window", 60),
        autoblock=bool(data.get("auto_block", False)),
    )
    return jsonify({"started": True})

@app.post("/stop")
def stop():
    monitor.stop()
    return jsonify({"stopped": True})

@app.get("/alerts")
def alerts():
    return jsonify(monitor.get_alerts())

@app.get("/logs")
def logs():
    return jsonify(monitor.get_logs())

@app.get("/logs_recent")
def logs_recent():
    limit = int(request.args.get("limit", 200))
    since = int(request.args.get("since", 600))  # last 10 min = 600
    return jsonify(monitor.db.recent_events(limit=limit, since=since))


@app.post("/block")
def block():
    ip = (request.get_json() or {}).get("ip")
    if not ip: return jsonify({"error":"missing ip"}), 400
    return jsonify({"blocked": monitor.block_ip(ip)})

# -------- New: stats API (aggregated series for chart & summary) --------
@app.get("/stats")
def stats():
    rng  = int(request.args.get("range", 600))   # seconds (default 10m)
    step = int(request.args.get("step", 5))      # bucket size (s)
    return jsonify(monitor.get_stats(rng, step))

@app.get("/stream")
@cross_origin()  # ensure Access-Control-Allow-Origin is on the streaming response
def stream():
    q = monitor.bus.subscribe()

    @stream_with_context
    def event_gen():
        heartbeat_at = time.time()
        try:
            while True:
                try:
                    msg = q.get(timeout=10.0)   # wait for an event
                    yield f"data: {json.dumps(msg)}\n\n"
                except Exception:
                    # heartbeat so proxies keep connection alive
                    now = time.time()
                    if now - heartbeat_at >= 10:
                        heartbeat_at = now
                        yield 'data: {"type":"ping"}\n\n'
        finally:
            monitor.bus.unsubscribe(q)

    resp = Response(event_gen(), mimetype="text/event-stream")
    # extra headers some browsers/reverse proxies like to see:
    resp.headers["Cache-Control"] = "no-cache"
    resp.headers["X-Accel-Buffering"] = "no"
    resp.headers["Connection"] = "keep-alive"
    return resp


if __name__ == "__main__":
    # Set debug=False for a stable demo (no auto-reloader refreshing the page)
    app.run(host="0.0.0.0", port=5000, debug=True)
