import os
import random
from datetime import datetime, timedelta

from flask import Flask, render_template, request, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from twilio.rest import Client
from twilio.base.exceptions import TwilioRestException
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-secret-key")

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "project.db")

app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

RISK_THRESHOLD = 50
OTP_EXPIRE_MINUTES = 5


class User(db.Model):
    __tablename__ = "user"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    failed_attempts = db.Column(db.Integer, default=0, nullable=False)
    last_login_ip = db.Column(db.String(45), nullable=True)


def calculate_risk_score(user, request_ip):
    score = 0

    if not user.last_login_ip:
        score += 50
    elif user.last_login_ip != request_ip:
        score += 40

    if user.failed_attempts >= 3:
        score += 40

    hour = datetime.utcnow().hour
    if hour < 6 or hour > 22:
        score += 20

    return score


def generate_otp():
    return str(random.randint(100000, 999999))


def send_whatsapp_message(message_text):
    account_sid = os.environ.get("TWILIO_ACCOUNT_SID")
    auth_token = os.environ.get("TWILIO_AUTH_TOKEN")
    from_whatsapp = os.environ.get("TWILIO_WHATSAPP_FROM")
    to_whatsapp = os.environ.get("ALERT_TO_WHATSAPP")

    if not all([account_sid, auth_token, from_whatsapp, to_whatsapp]):
        print("Twilio WhatsApp env vars are missing")
        return False

    try:
        client = Client(account_sid, auth_token)
        message = client.messages.create(
            body=message_text,
            from_=from_whatsapp,
            to=to_whatsapp
        )
        print("WhatsApp message sent:", message.sid)
        print("WhatsApp body:", message_text)
        return True
    except TwilioRestException as e:
        print("Twilio error code:", getattr(e, "code", None))
        print("Twilio error:", e)
        return False
    except Exception as e:
        print("Unexpected WhatsApp error:", e)
        return False


def run_simulation_demo():
    print("SEC-PRJ Adaptive MFA Simulation")
    print("Scenario 1: Safe login -> score 0 -> LOGIN_SUCCESS")
    print("Scenario 2: New IP -> score 40 -> MONITOR")
    print("Scenario 3: High-risk login -> score 100 -> OTP_REQUIRED")
    print("Simulation environment ready")


with app.app_context():
    db.create_all()


@app.route("/")
def home():
    if session.get("user"):
        return render_template("home.html", username=session["user"])
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        confirm_password = request.form.get("confirm_password", "").strip()

        if not username or not password or not confirm_password:
            message = "All fields are required"
            return render_template("register.html", message=message)

        if password != confirm_password:
            message = "Passwords do not match"
            return render_template("register.html", message=message)

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            message = "Username already exists"
            return render_template("register.html", message=message)

        new_user = User(
            username=username,
            password_hash=generate_password_hash(password),
            failed_attempts=0,
            last_login_ip=None
        )

        db.session.add(new_user)
        db.session.commit()

        return redirect(url_for("login"))

    return render_template("register.html", message=message)


@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        user = User.query.filter_by(username=username).first()

        if not user or not check_password_hash(user.password_hash, password):
            if user:
                user.failed_attempts += 1
                db.session.commit()
            message = "Invalid username or password"
            return render_template("login.html", message=message)

        request_ip = request.remote_addr or "unknown"
        score = calculate_risk_score(user, request_ip)

        if score < RISK_THRESHOLD:
            user.failed_attempts = 0
            user.last_login_ip = request_ip
            db.session.commit()
            session["user"] = user.username
            return redirect(url_for("home"))

        otp_code = generate_otp()
        expires_at = datetime.utcnow() + timedelta(minutes=OTP_EXPIRE_MINUTES)

        session["pending_user_id"] = user.id
        session["risk_score"] = score
        session["otp_code"] = otp_code
        session["otp_expires_at"] = expires_at.isoformat()

        whatsapp_text = (
            f"High-risk login detected for user: {user.username}. "
            f"Risk score: {score}. "
            f"Your OTP code is: {otp_code}. "
            f"This code expires in {OTP_EXPIRE_MINUTES} minutes."
        )

        send_whatsapp_message(whatsapp_text)

        return redirect(url_for("verify_otp"))

    return render_template("login.html", message=message)


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    if "pending_user_id" not in session:
        return redirect(url_for("login"))

    message = ""
    risk_score = session.get("risk_score", 0)
    user = db.session.get(User, session["pending_user_id"])

    if not user:
        session.clear()
        return redirect(url_for("login"))

    if request.method == "POST":
        otp_input = request.form.get("otp", "").strip()
        saved_otp = session.get("otp_code")
        expires_at_str = session.get("otp_expires_at")

        if not saved_otp or not expires_at_str:
            session.clear()
            return redirect(url_for("login"))

        expires_at = datetime.fromisoformat(expires_at_str)

        if datetime.utcnow() > expires_at:
            session.clear()
            return redirect(url_for("login"))

        if otp_input == saved_otp:
            user.failed_attempts = 0
            user.last_login_ip = request.remote_addr or "unknown"
            db.session.commit()

            session.pop("pending_user_id", None)
            session.pop("risk_score", None)
            session.pop("otp_code", None)
            session.pop("otp_expires_at", None)
            session["user"] = user.username
            return redirect(url_for("home"))

        message = "Invalid OTP code"

    return render_template("verify_otp.html", message=message, risk_score=risk_score)


@app.route("/simulation")
def simulation():
    scenarios = [
        {
            "name": "Scenario 1: Safe Login",
            "description": "Usual IP address, daytime login, no failed attempts.",
            "score": 0,
            "risk": "Low",
            "action": "Allow login with password only"
        },
        {
            "name": "Scenario 2: New IP Address",
            "description": "New IP address, daytime login, no failed attempts.",
            "score": 40,
            "risk": "Low",
            "action": "Allow login, but monitor activity"
        },
        {
            "name": "Scenario 3: Repeated Failed Attempts",
            "description": "Usual IP address, daytime login, 3 failed attempts.",
            "score": 40,
            "risk": "Low",
            "action": "Allow login, but monitor activity"
        },
        {
            "name": "Scenario 4: Suspicious Login",
            "description": "New IP address, late-night login, 3 failed attempts.",
            "score": 100,
            "risk": "High",
            "action": "Require OTP verification"
        }
    ]

    return render_template("simulation.html", scenarios=scenarios)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    run_simulation_demo()
    app.run(host="127.0.0.1", port=8000, debug=True)