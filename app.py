from flask import Flask

app = Flask(__name__)

@app.route("/")
def home():
    return "<h1>Secure File Sharing</h1><p>Flask is working.</p>"
