import os
import secrets
from pathlib import Path

from flask import request, jsonify, Response
from waitress import serve

from run import app
from engine import audit_engine
from engine.decision_engine import load_model

ROOT = Path(__file__).resolve().parent

audit_engine.DB_PATH = (
    ROOT / "instance" / "cloud_demo.db"
)

DEMO_USER = os.environ.get("DEMO_USER", "judge")
DEMO_PASSWORD = os.environ.get("DEMO_PASSWORD", "")

if len(DEMO_PASSWORD) < 12:
    raise RuntimeError(
        "Set DEMO_PASSWORD to at least 12 characters."
    )

app.config["MAX_CONTENT_LENGTH"] = 65536

# Limit numerical-library worker threads on small instances.
# Set corresponding environment variables in Render.

@app.before_request
def protect_cloud_demo():

    if (
        request.path == "/api/health"
        and request.method in ("GET", "HEAD")
    ):
        return None

    auth = request.authorization

    valid = (
        auth is not None
        and auth.type.lower() == "basic"
        and secrets.compare_digest(
            (auth.username or "").encode("utf-8"),
            DEMO_USER.encode("utf-8")
        )
        and secrets.compare_digest(
            (auth.password or "").encode("utf-8"),
            DEMO_PASSWORD.encode("utf-8")
        )
    )

    if not valid:
        return Response(
            "TrustChain AI - Authorized demo access required.",
            status=401,
            headers={
                "WWW-Authenticate":
                    'Basic realm="TrustChain AI Demo"',
                "Cache-Control": "no-store"
            }
        )

    if request.method not in ("GET", "HEAD", "OPTIONS"):

        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            return jsonify({
                "error": "Cross-site request rejected."
            }), 403

        origin = request.headers.get("Origin")

        hostname = os.environ.get(
            "RENDER_EXTERNAL_HOSTNAME"
        )

        expected_origin = (
            "https://" + hostname
            if hostname
            else request.host_url.rstrip("/")
        )

        if origin and origin != expected_origin:
            return jsonify({
                "error": "Origin not allowed."
            }), 403

    return None


@app.after_request
def cloud_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response


if __name__ == "__main__":

    print("Loading TrustChain AI model...", flush=True)

    load_model()
    audit_engine.initialize_database()

    port = int(os.environ.get("PORT", "10000"))

    print(
        f"TrustChain AI cloud server ready on port {port}",
        flush=True
    )

    serve(
        app,
        host="0.0.0.0",
        port=port,
        threads=4
    )
