import os

from flask import Flask, render_template, redirect, url_for, request, flash, abort
from flask_login import LoginManager, login_user, logout_user, login_required, current_user

from models import db, User, ScanResult
from scanner import run_full_scan
from risk_engine import compute_risk
from compliance_mapping import full_compliance_mapping, CATEGORY_LABELS
from ai_remediation import generate_remediation


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-this-in-production")
    basedir = os.path.abspath(os.path.dirname(__file__))
    app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{os.path.join(basedir, 'instance', 'risklens.db')}"
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

    db.init_app(app)

    login_manager = LoginManager()
    login_manager.login_view = "login"
    login_manager.login_message = "Please log in to access RiskLens."
    login_manager.init_app(app)

    @login_manager.user_loader
    def load_user(user_id):
        return db.session.get(User, int(user_id))

    with app.app_context():
        os.makedirs(os.path.join(basedir, "instance"), exist_ok=True)
        db.create_all()

    @app.context_processor
    def inject_globals():
        return {"category_labels": CATEGORY_LABELS}

    # ---------- Auth ----------

    @app.route("/")
    def index():
        return redirect(url_for("dashboard") if current_user.is_authenticated else url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            confirm = request.form.get("confirm_password", "")

            if not name or not email or not password:
                flash("All fields are required.", "error")
            elif password != confirm:
                flash("Passwords do not match.", "error")
            elif len(password) < 8:
                flash("Password must be at least 8 characters.", "error")
            elif User.query.filter_by(email=email).first():
                flash("An account with that email already exists.", "error")
            else:
                user = User(name=name, email=email)
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
                flash("Account created successfully. Please log in.", "success")
                return redirect(url_for("login"))

        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            remember = bool(request.form.get("remember"))

            user = User.query.filter_by(email=email).first()
            if user and user.check_password(password):
                login_user(user, remember=remember)
                next_url = request.args.get("next")
                return redirect(next_url or url_for("dashboard"))

            flash("Invalid email or password.", "error")

        return render_template("login.html")

    @app.route("/logout")
    @login_required
    def logout():
        logout_user()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    # ---------- Core app ----------

    @app.route("/dashboard")
    @login_required
    def dashboard():
        scans = (
            ScanResult.query.filter_by(user_id=current_user.id)
            .order_by(ScanResult.created_at.desc())
            .all()
        )
        return render_template("dashboard.html", scans=scans)

    @app.route("/scan", methods=["POST"])
    @login_required
    def scan():
        domain = request.form.get("domain", "").strip()
        if not domain:
            flash("Please enter a domain to scan.", "error")
            return redirect(url_for("dashboard"))

        raw_scan = run_full_scan(domain)
        risk_result = compute_risk(raw_scan)
        compliance = full_compliance_mapping()
        remediation = generate_remediation(risk_result)

        result = ScanResult(
            user_id=current_user.id,
            domain=raw_scan["domain"],
            raw_scan=raw_scan,
            risk_result=risk_result,
            remediation=remediation,
            compliance=compliance,
        )
        db.session.add(result)
        db.session.commit()
        return redirect(url_for("report", scan_id=result.id))

    @app.route("/report/<int:scan_id>")
    @login_required
    def report(scan_id):
        scan_obj = db.session.get(ScanResult, scan_id)
        if scan_obj is None or scan_obj.user_id != current_user.id:
            abort(404)
        return render_template("report.html", scan=scan_obj, print_mode=False)

    @app.route("/report/<int:scan_id>/print")
    @login_required
    def report_print(scan_id):
        scan_obj = db.session.get(ScanResult, scan_id)
        if scan_obj is None or scan_obj.user_id != current_user.id:
            abort(404)
        return render_template("report.html", scan=scan_obj, print_mode=True)

    @app.route("/report/<int:scan_id>/delete", methods=["POST"])
    @login_required
    def delete_report(scan_id):
        scan_obj = db.session.get(ScanResult, scan_id)
        if scan_obj is None or scan_obj.user_id != current_user.id:
            abort(404)
        db.session.delete(scan_obj)
        db.session.commit()
        flash("Scan report deleted.", "success")
        return redirect(url_for("dashboard"))

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
