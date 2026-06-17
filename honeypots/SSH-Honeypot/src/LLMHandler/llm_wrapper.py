"""
This is the file that takes in requests
from honeypots and then passes them along to the
llm_handler which communicates with the respective LLM API
"""
import secrets
import os
import traceback

from flask import Flask, request, jsonify

from llm_handler import LLMHandler

PROTO_PROMPTS = {
    "ssh": "ssh_prompt.txt"

}

MODEL = os.getenv("MODEL", "gpt-4o-mini")
PROVIDER = os.getenv("PROVIDER", "openrouter")

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

READY = False
READY_EXCEPTION = None
try:
    llm_handler = LLMHandler(PROTO_PROMPTS, MODEL, PROVIDER)
    READY = True
except Exception:
    exc = traceback.format_exc()
    print("Error during init of llm handler")
    READY_EXCEPTION = exc


@app.route("/is_ready", methods=["GET"])
def is_ready():
    if READY:
        return_val = {"ready": True, "Exception-Info": "N/A"}
    else:
        return_val = {"ready": False, "Exception-Info": READY_EXCEPTION}
    return jsonify(return_val), 200


@app.route("/get_response", methods=["POST"])
def get_response():
    try:
        if not READY:
            return jsonify({"ready": False}), 500

        data = request.get_json(force=True) or {}

        missing_keys = [k for k in ("protocol","input","session_id","username") if k not in data]
        if missing_keys:
            return jsonify({"Missing keys": missing_keys}), 400

        real_ip = data.get("client_ip") or data.get("ip") or request.remote_addr
        
        
        timing_data = data.get("timing")

        response = llm_handler.get_response(
            protocol=data["protocol"],
            user_in=data["input"],
            session_id=data["session_id"],
            username=data["username"],
            client_ip=real_ip,
            timing=timing_data 
        )
        return jsonify({"response": response}), 200

    except Exception:
        return jsonify({"Exception-Info": traceback.format_exc()}), 500