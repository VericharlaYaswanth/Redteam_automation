from flask import Flask, render_template, request, redirect, url_for, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user
from datetime import timedelta, datetime
from io import BytesIO
import random
import json

from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.pagesizes import letter
from reportlab.lib.units import inch

# ---------------- APP SETUP ----------------
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///scans.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.permanent_session_lifetime = timedelta(minutes=15)

db = SQLAlchemy(app)

# ---------------- LOGIN SETUP ----------------
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"

# ---------------- USER CLASS ----------------
class User(UserMixin):
    def __init__(self, id):
        self.id = id

@login_manager.user_loader
def load_user(user_id):
    return User(user_id)

# ---------------- DATABASE MODEL ----------------
class Scan(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    target = db.Column(db.String(200), nullable=False)
    risk_level = db.Column(db.String(50), nullable=False)
    time = db.Column(db.String(100), nullable=False)
    issues = db.Column(db.Text, nullable=False)  # JSON string

# ---------------- LOGIN ROUTE ----------------
@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        if username == "admin" and password == "admin":
            user = User(id=1)
            login_user(user)
            return redirect(url_for("index"))
        else:
            return render_template("login.html", error="Invalid Credentials")
    return render_template("login.html")

# ---------------- INDEX (SCAN PAGE) ----------------
@app.route("/index", methods=["GET", "POST"])
@login_required
def index():
    if request.method == "POST":
        target = request.form.get("target")
        risk = random.choice(["High", "Medium", "Low"])

        # Sample issues
        sample_issues = []
        ports = [22, 80, 443, 3389]
        for port in ports:
            if random.choice([True, False]):
                severity = random.choice(["High", "Medium", "Low"])
                sample_issues.append({
                    "name": f"Port {port} Open",
                    "severity": severity,
                    "recommendation": f"Check service on port {port} and secure it"
                })

        # Weakness example
        sample_issues.append({
            "name": "Weak Password",
            "severity": random.choice(["High", "Medium", "Low"]),
            "recommendation": "Enforce strong password policies"
        })

        new_scan = Scan(
            target=target,
            risk_level=risk,
            time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            issues=json.dumps(sample_issues)
        )
        db.session.add(new_scan)
        db.session.commit()
        return redirect(url_for("dashboard"))

    return render_template("index.html")

# ---------------- DASHBOARD ----------------
@app.route("/dashboard")
@login_required
def dashboard():
    scans = Scan.query.all()

    # Fill dummy issues if missing
    for scan in scans:
        if not scan.issues:
            scan.issues = json.dumps([{
                "name": "Unknown",
                "severity": "Low",
                "recommendation": "No data available"
            }])
    db.session.commit()

    total = len(scans)
    high = sum(1 for s in scans if s.risk_level == "High")
    medium = sum(1 for s in scans if s.risk_level == "Medium")
    low = sum(1 for s in scans if s.risk_level == "Low")

    # Convert JSON string to list for template
    history = []
    for scan in scans:
        history.append({
            "target": scan.target,
            "risk": scan.risk_level,
            "time": scan.time,
            "issues": json.loads(scan.issues)
        })

    return render_template(
        "dashboard.html",
        total=total,
        high=high,
        medium=medium,
        low=low,
        history=history
    )

# ---------------- EXPORT PDF ----------------
@app.route("/export_pdf")
@login_required
def export_pdf():
    scans = Scan.query.all()
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []

    styles = getSampleStyleSheet()
    elements.append(Paragraph("Red Team Automation Report", styles["Title"]))
    elements.append(Spacer(1, 0.5 * inch))

    for scan in scans:
        elements.append(Paragraph(f"Target: {scan.target}", styles["Heading3"]))
        elements.append(Paragraph(f"Risk Level: {scan.risk_level}", styles["Normal"]))
        elements.append(Paragraph(f"Time: {scan.time}", styles["Normal"]))
        elements.append(Spacer(1, 0.2 * inch))

        issues = json.loads(scan.issues)
        for issue in issues:
            elements.append(Paragraph(f"Issue: {issue['name']}", styles["Normal"]))
            elements.append(Paragraph(f"Severity: {issue['severity']}", styles["Normal"]))
            elements.append(Paragraph(f"Recommendation: {issue['recommendation']}", styles["Normal"]))
            elements.append(Spacer(1, 0.1 * inch))

        elements.append(Spacer(1, 0.2 * inch))
        elements.append(Paragraph("---------------------------", styles["Normal"]))
        elements.append(Spacer(1, 0.2 * inch))

    doc.build(elements)
    buffer.seek(0)
    return send_file(
        buffer,
        as_attachment=True,
        download_name="Red_Team_Report.pdf",
        mimetype="application/pdf"
    )

# ---------------- LOGOUT ----------------
@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("login"))

# ---------------- MAIN ----------------
if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
