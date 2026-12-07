"""Small Flask app used as the target of the supply-chain demo."""
import requests
from flask import Flask, jsonify

app = Flask(__name__)


@app.route("/")
def index():
    return jsonify(status="ok", message="Supply-chain lab app is running")


@app.route("/health")
def health():
    # Uses the requests library so the dependency is real, not decorative.
    return jsonify(requests_version=requests.__version__)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
