"""
The Internet Printing Protocol (IPP) Honeypot.
This version safely handles raw binary IPP data.
"""

import secrets
import traceback
import binascii

from flask import request, Response, Flask
from base_honeypot import BaseHoneypot


class IPPPot(BaseHoneypot):
    """
    Honeypot for the Internet Printing Protocol (IPP)
    """

    def __init__(self, server_header, download_urls):
        self.__server_header = server_header
        super().__init__(download_urls)
        self.log("IPPPot class successfully initialized")

    def bind_service(self):
        # not needed for flask
        pass

    def handle_connections(self, path="/"):
        """
        Handles incoming IPP POST requests safely.
        """

        # Ignore browser favicon probes
        if path == "favicon.ico":
            return "", 404

        ip = request.remote_addr

        # --- NOT to decode raw IPP ---
        raw_data = request.data               # bytes
        request_hex = raw_data.hex()          # safe text
        # ------------------------------------------

        # Get session ID
        s_id = self.get_id(ip, "ipp")

        # Log hex safely
        log_content = f"{request.method} -> /{path}: {request_hex}"
        self.session_log(s_id, log_content, "CLIENT", "ipp", ip)

        # Feed safe hex into LLM
        user_input = f"{request.method} /{path}\nHEX:{request_hex}"

        try:
            response_text = self.get_llm_response(user_input, "ipp", s_id)
            self.session_log(s_id, response_text, "SERVER", "ipp", ip)

            # Wrap LLM text in a clean HTTP response
            # Clean LLM hex output
            clean_hex = "".join(c for c in response_text if c in "0123456789abcdefABCDEF")

            # Convert hex -> binary
            try:
                ipp_bytes = bytes.fromhex(clean_hex)
            except ValueError:
                ipp_bytes = b""  # fallback for garbage LLM output

            resp = Response(ipp_bytes)

            resp.headers["Server"] = self.__server_header
            resp.content_type = "application/ipp"
            return resp, 200

        except Exception:
            self.log(
                f"Could not get LLM response for: '{log_content}' [{s_id} - ipp]",
                "ERROR",
            )
            self.log(traceback.format_exc(), "ERROR")
            return "", 500


# --- Flask app wrapper ---
app = Flask(__name__)
ipp = IPPPot("IPP-Print-Server/1.0", download_urls=False)

# set the secret key upon startup
app.secret_key = secrets.token_hex(32)

# Only POST is valid for IPP
@app.route("/", defaults={"path": ""}, methods=["POST"])
@app.route("/<path:path>", methods=["POST"])
def catch_all(path):
    return ipp.handle_connections(path)
