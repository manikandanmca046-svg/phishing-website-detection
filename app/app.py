import os
from flask import Flask, request, render_template_string

from predict import load_model, predict_url

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "..", "model", "phishing_model.joblib")

print("Loading model...")
MODEL, FEATURE_NAMES = load_model(MODEL_PATH)
print("Model loaded successfully.")

PAGE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SafeLink | Phishing URL Detector</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Segoe UI', Roboto, Arial, sans-serif;
      background: #f6eef4;
      color: #2b0e29;
      min-height: 100vh;
    }

    nav {
      background: #35063E;
      color: #fff;
      padding: 14px 28px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      box-shadow: 0 2px 8px rgba(0,0,0,0.25);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-size: 1.3rem; font-weight: 700; letter-spacing: 0.5px; }
    .brand .logo-box {
      background: #fff;
      color: #35063E; width: 34px; height: 34px; border-radius: 8px;
      display: flex; align-items: center; justify-content: center; font-size: 0.8rem; font-weight: 800;
    }
    .brand-sub { font-size: 0.7rem; font-weight: 400; font-style: italic; color: #e8b8dd; margin-left: 4px; }
    .nav-tag { font-size: 0.8rem; background: rgba(255,255,255,0.15); padding: 6px 14px; border-radius: 20px; }

    .hero {
      background: linear-gradient(135deg, #5c0e6b 0%, #35063E 60%, #200226 100%);
      padding: 40px 20px 70px;
      text-align: center;
      color: #fff;
    }
    .hero h1 { font-size: 1.8rem; margin-bottom: 8px; }
    .hero p { font-size: 0.95rem; opacity: 0.88; }

    .wrapper { max-width: 640px; margin: -45px auto 40px; padding: 0 20px; }
    .check-card {
      background: #ffffff;
      border-radius: 10px;
      box-shadow: 0 8px 24px rgba(53,6,62,0.22);
      padding: 28px 26px;
    }
    .check-card h2 { font-size: 1.05rem; margin-bottom: 4px; color: #2b0e29; }
    .check-card .desc { font-size: 0.82rem; color: #8a6b85; margin-bottom: 18px; }

    label { display: block; font-size: 0.8rem; font-weight: 600; color: #5c1a54; margin-bottom: 6px; }
    .input-row { display: flex; gap: 10px; }
    input[type=text] {
      flex: 1;
      padding: 12px 14px;
      font-size: 0.9rem;
      border: 1.5px solid #ecd6e8;
      border-radius: 8px;
      outline: none;
    }
    input[type=text]:focus { border-color: #35063E; }

    button {
      padding: 0 26px;
      font-size: 0.9rem;
      font-weight: 700;
      letter-spacing: 0.4px;
      color: #fff;
      background: #35063E;
      border: none;
      border-radius: 8px;
      cursor: pointer;
      text-transform: uppercase;
      transition: background 0.15s;
    }
    button:hover { background: #4a0857; }

    .result { margin-top: 22px; border-radius: 8px; padding: 18px 20px; animation: fadeIn 0.25s ease-in; }
    @keyframes fadeIn { from { opacity: 0; transform: translateY(-6px); } to { opacity: 1; transform: translateY(0); } }
    .phishing { background: #fdf1f6; border: 1px solid #f0aed0; }
    .legit { background: #f6eef4; border: 1px solid #d9aad0; }

    .verdict-row { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }
    .badge {
      font-size: 0.7rem; font-weight: 700; padding: 4px 10px; border-radius: 20px;
      color: #fff; text-transform: uppercase; letter-spacing: 0.4px;
    }
    .phishing .badge { background: #db2777; }
    .legit .badge { background: #35063E; }
    .verdict-text { font-size: 1rem; font-weight: 700; }
    .phishing .verdict-text { color: #be185d; }
    .legit .verdict-text { color: #5c0e6b; }

    .prob-label { font-size: 0.8rem; color: #7d5c78; margin-bottom: 6px; }
    .bar { height: 8px; background: #ecd6e8; border-radius: 4px; overflow: hidden; }
    .fill { height: 100%; border-radius: 4px; transition: width 0.4s ease; }
    .phishing .fill { background: #db2777; }
    .legit .fill { background: #35063E; }

    .checked-url {
      margin-top: 12px; font-size: 0.78rem; color: #7d5c78; word-break: break-all;
      background: #f6eef4; padding: 8px 10px; border-radius: 6px;
    }

    .features {
      max-width: 640px; margin: 0 auto 40px; padding: 0 20px;
      display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px;
    }
    .feature-box {
      background: #ffffff; border-radius: 10px; box-shadow: 0 2px 8px rgba(53,6,62,0.14);
      padding: 16px 12px; text-align: center;
    }
    .feature-box .f-icon { font-size: 1.4rem; margin-bottom: 6px; }
    .feature-box .f-title { font-size: 0.78rem; font-weight: 700; color: #2b0e29; }
    .feature-box .f-sub { font-size: 0.7rem; color: #8a6b85; margin-top: 2px; }

    footer {
      background: #200226; color: #cf9dc3; text-align: center;
      padding: 22px 20px; font-size: 0.75rem;
    }
    footer strong { color: #fff; }

    @media (max-width: 480px) {
      .features { grid-template-columns: 1fr; }
      .input-row { flex-direction: column; }
      button { padding: 12px; }
    }
  </style>
</head>
<body>

  <nav>
    <div class="brand">
      <div class="logo-box">SL</div>
      SafeLink <span class="brand-sub">Detect. Protect.</span>
    </div>
    <div class="nav-tag">AI-Powered URL Scanner</div>
  </nav>

  <div class="hero">
    <h1>Check Any Link Before You Click</h1>
    <p>Instantly scan URLs for phishing and scam signals using machine learning</p>
  </div>

  <div class="wrapper">
    <div class="check-card">
      <h2>URL Safety Check</h2>
      <p class="desc">Paste a website link below to see if it looks safe or suspicious.</p>

      <form method="POST">
        <label for="url">Website URL</label>
        <div class="input-row">
          <input type="text" id="url" name="url" placeholder="https://example.com/login"
                 value="{{ url or '' }}" autofocus>
          <button type="submit">Check</button>
        </div>
      </form>

      {% if result %}
      <div class="result {{ 'phishing' if result.prediction == 'phishing' else 'legit' }}">
        <div class="verdict-row">
          <span class="badge">{{ 'Risk' if result.prediction == 'phishing' else 'Safe' }}</span>
          <span class="verdict-text">
            {% if result.prediction == 'phishing' %}
              Likely Phishing Website
            {% else %}
              Looks Legitimate
            {% endif %}
          </span>
        </div>
        <div class="prob-label">Phishing probability: {{ (result.phishing_probability * 100) | round(1) }}%</div>
        <div class="bar"><div class="fill" style="width: {{ (result.phishing_probability * 100) | round(1) }}%"></div></div>
        <div class="checked-url">{{ result.url }}</div>
      </div>
      {% endif %}
    </div>
  </div>

  <div class="features">
    <div class="feature-box">
      <div class="f-icon">⚡</div>
      <div class="f-title">Instant Scan</div>
      <div class="f-sub">Results in milliseconds</div>
    </div>
    <div class="feature-box">
      <div class="f-icon">🤖</div>
      <div class="f-title">ML Powered</div>
      <div class="f-sub">RandomForest classifier</div>
    </div>
    <div class="feature-box">
      <div class="f-icon">🔒</div>
      <div class="f-title">100% Offline</div>
      <div class="f-sub">No data leaves your device</div>
    </div>
  </div>

  <footer>
    <strong>SafeLink</strong> - Machine Learning based Phishing URL Detector<br>
    Built for educational purposes
  </footer>

</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    url = None
    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if url:
            result = predict_url(url, MODEL, FEATURE_NAMES)
    return render_template_string(PAGE, result=result, url=url)


if __name__ == "__main__":
    print("Starting Flask server on http://127.0.0.1:5000 ...")
    app.run(host="127.0.0.1", port=5000, debug=False)