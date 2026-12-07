import os, tempfile
from flask import Flask, jsonify, request, send_from_directory
from analyzer import analyze
from generate_sample import make_sample

app = Flask(__name__, static_folder="../frontend", static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB

@app.get("/")
def index(): return send_from_directory(app.static_folder, "index.html")

@app.post("/api/analyze")
def api_analyze():
    f = request.files.get("file")
    if not f or not f.filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        return jsonify(error="Upload a .pcap or .pcapng file"), 400
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp: f.save(tmp.name)
    try: return jsonify(analyze(tmp.name))
    except Exception as e: return jsonify(error=f"Could not parse capture: {e}"), 422
    finally: os.unlink(tmp.name)

@app.get("/api/sample")
def api_sample():
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp: pass
    try: make_sample(tmp.name); return jsonify(analyze(tmp.name))
    finally: os.unlink(tmp.name)

if __name__ == "__main__": app.run(debug=True, port=5000)
