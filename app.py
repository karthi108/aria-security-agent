import os
import sys
import json
import threading
import queue
import datetime
import subprocess
from flask import Flask, request, jsonify, render_template, Response, stream_with_context
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)

# Global state for SSE progress streaming
investigation_progress = {}
investigation_results = {}


# ── SSE helpers ──────────────────────────────────────────────────────────────

def get_progress_queue(session_id):
    if session_id not in investigation_progress:
        investigation_progress[session_id] = queue.Queue()
    return investigation_progress[session_id]


# ── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/investigate", methods=["POST"])
def investigate():
    from agent import run_investigation

    data = request.get_json(force=True)
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "No target provided"}), 400

    session_id = data.get("session_id", "default")
    q = get_progress_queue(session_id)

    def progress_callback(tool_name, status, result=None):
        q.put({"tool": tool_name, "status": status, "result": result})

    try:
        result = run_investigation(target, progress_callback=progress_callback)
        q.put({"done": True, "result": result})
        investigation_results[session_id] = result
        return jsonify(result)
    except Exception as e:
        q.put({"done": True, "error": str(e)})
        return jsonify({"error": str(e)}), 500


@app.route("/progress")
def progress_stream():
    """SSE endpoint — streams tool progress events to the UI."""
    session_id = request.args.get("session_id", "default")
    q = get_progress_queue(session_id)

    def generate():
        while True:
            try:
                item = q.get(timeout=60)
                yield f"data: {json.dumps(item)}\n\n"
                if item.get("done"):
                    break
            except queue.Empty:
                yield "data: {\"keepalive\": true}\n\n"

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/listen", methods=["POST"])
def listen():
    try:
        import speech_recognition as sr
        recognizer = sr.Recognizer()
        with sr.Microphone() as source:
            recognizer.adjust_for_ambient_noise(source, duration=0.5)
            audio = recognizer.listen(source, timeout=8, phrase_time_limit=8)
        transcript = recognizer.recognize_google(audio, language="en-US")
        return jsonify({"transcript": transcript})
    except ImportError:
        return jsonify({"error": "SpeechRecognition not installed"}), 500
    except Exception as e:
        err = str(e)
        if "Microphone" in err or "PyAudio" in err or "No Default" in err.replace(" ", ""):
            return jsonify({"error": "Microphone not found. Check your audio device."}), 500
        return jsonify({"error": f"Speech recognition failed: {err}"}), 500


_tts_proc = None
_tts_proc_lock = threading.Lock()


@app.route("/speak", methods=["POST"])
def speak():
    global _tts_proc
    data = request.get_json(force=True)
    text = data.get("text", "")
    if not text:
        return jsonify({"status": "ok", "note": "Empty text"})

    # Kill any existing TTS process before starting a new one
    with _tts_proc_lock:
        if _tts_proc and _tts_proc.poll() is None:
            _tts_proc.terminate()

    script = (
        "import pyttsx3\n"
        "engine = pyttsx3.init()\n"
        "engine.setProperty('rate', 155)\n"
        "voices = engine.getProperty('voices')\n"
        "for v in voices:\n"
        "    if 'english' in v.name.lower():\n"
        "        engine.setProperty('voice', v.id)\n"
        "        break\n"
        f"engine.say({repr(text)})\n"
        "engine.runAndWait()\n"
    )

    try:
        proc = subprocess.Popen([sys.executable, "-c", script])
        with _tts_proc_lock:
            _tts_proc = proc
        return jsonify({"status": "ok"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/speak/stop", methods=["POST"])
def speak_stop():
    global _tts_proc
    with _tts_proc_lock:
        proc = _tts_proc
        _tts_proc = None
    if proc and proc.poll() is None:
        proc.terminate()
    return jsonify({"status": "stopped"})


@app.route("/report", methods=["POST"])
def report():
    try:
        data = request.get_json(force=True)
        findings = data.get("findings", {})
        target = data.get("target", "unknown")
        summary = data.get("summary", "")
        mitre = data.get("mitre", [])

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"aria_report_{timestamp}.txt"
        filepath = os.path.join(os.path.dirname(__file__), filename)

        lines = [
            "=" * 70,
            "  ARIA - Autonomous Reconnaissance & Intelligence Agent",
            "  Security Recon Report",
            "=" * 70,
            f"Target      : {target}",
            f"Generated   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 70,
            "",
            "EXECUTIVE SUMMARY",
            "-" * 40,
            summary,
            "",
            "TOOL FINDINGS",
            "-" * 40,
        ]

        tool_labels = {
            "subdomain_enum": "Subdomain Enumeration",
            "tech_fingerprint": "Technology Fingerprinting",
            "ssl_inspector": "SSL/TLS Inspection",
            "cve_lookup": "CVE Lookup",
            "breach_check": "Breach Check",
            "mitre_mapper": "MITRE ATT&CK Mapping",
        }

        for tool_name, label in tool_labels.items():
            result = findings.get(tool_name, {})
            lines.append(f"\n[{label}]")
            if isinstance(result, dict) and "error" in result:
                lines.append(f"  Status: {result['error']}")
            else:
                lines.append(json.dumps(result, indent=2))

        lines += [
            "",
            "MITRE ATT&CK TECHNIQUES",
            "-" * 40,
        ]
        for t in mitre:
            if isinstance(t, dict):
                lines.append(
                    f"  {t.get('technique_id','?')} | {t.get('name','?')} | "
                    f"{t.get('tactic','?')}"
                )
                lines.append(f"    -> {t.get('reason','')}")

        lines += [
            "",
            "=" * 70,
            "  Report generated by ARIA v1.0",
            "=" * 70,
        ]

        with open(filepath, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))

        return jsonify({"filename": filename, "path": filepath})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    api_key = os.getenv("ANTHROPIC_API_KEY", "")
    if not api_key:
        print("WARNING: ANTHROPIC_API_KEY is not set in .env")
        print("Please edit .env and add your key before running an investigation.")
    else:
        print("ARIA Security Agent starting...")
    print("Open http://localhost:5000 in your browser.")
    app.run(debug=False, host="0.0.0.0", port=5000, threaded=True)
