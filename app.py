import secrets
import string
from functools import wraps

from flask import Flask, render_template, redirect, url_for, request, session, flash

from config import get_config
from database import db, init_db, User, Password
from crypto_utils import get_encryption_manager


app = Flask(__name__)
app.config.from_object(get_config())

init_db(app)
encryption_manager = get_encryption_manager(app.config["ENCRYPTION_KEY_FILE"])


def login_required(route):
    @wraps(route)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return route(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_user():
    user = None
    if "user_id" in session:
        user = User.query.get(session["user_id"])
    return {"current_user": user}


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password or not confirm_password:
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return redirect(url_for("register"))

        if User.query.filter_by(username=username).first():
            flash("Username already exists.", "danger")
            return redirect(url_for("register"))

        if User.query.filter_by(email=email).first():
            flash("Email already registered.", "danger")
            return redirect(url_for("register"))

        user = User(username=username, email=email)
        user.set_password(password)

        db.session.add(user)
        db.session.commit()

        flash("Account created successfully. Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            session["user_id"] = user.id
            session["username"] = user.username
            flash("Login successful.", "success")
            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    search_query = request.args.get("search", "").strip()

    query = Password.query.filter_by(user_id=session["user_id"])

    if search_query:
        query = query.filter(
            Password.website.ilike(f"%{search_query}%")
            | Password.account_username.ilike(f"%{search_query}%")
        )

    passwords = query.order_by(Password.created_at.desc()).all()

    password_list = []

    for item in passwords:
        password_list.append({
            "id": item.id,
            "website": item.website,
            "account_username": item.account_username,
            "created_at": item.created_at.strftime("%Y-%m-%d %H:%M")
        })

    return render_template(
        "dashboard.html",
        passwords=password_list,
        password_count=len(password_list),
        search_query=search_query
    )


@app.route("/add-password", methods=["GET", "POST"])
@login_required
def add_password():
    if request.method == "POST":
        website = request.form.get("website", "").strip()
        account_username = request.form.get("account_username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        if not website or not account_username or not password:
            flash("Website, username, and password are required.", "danger")
            return redirect(url_for("add_password"))

        encrypted_password = encryption_manager.encrypt(password)

        entry = Password(
            user_id=session["user_id"],
            website=website,
            account_username=account_username,
            encrypted_password=encrypted_password,
            notes=notes
        )

        db.session.add(entry)
        db.session.commit()

        flash("Password saved successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("add_password.html")


@app.route("/view-password/<int:password_id>")
@login_required
def view_password(password_id):
    entry = Password.query.filter_by(
        id=password_id,
        user_id=session["user_id"]
    ).first()

    if not entry:
        flash("Password entry not found.", "danger")
        return redirect(url_for("dashboard"))

    password_data = {
        "id": entry.id,
        "website": entry.website,
        "account_username": entry.account_username,
        "decrypted_password": encryption_manager.decrypt(entry.encrypted_password),
        "notes": entry.notes,
        "created_at": entry.created_at.strftime("%Y-%m-%d %H:%M"),
        "updated_at": entry.created_at.strftime("%Y-%m-%d %H:%M")
    }

    return render_template("view_password.html", password=password_data)


@app.route("/edit-password/<int:password_id>", methods=["GET", "POST"])
@login_required
def edit_password(password_id):
    entry = Password.query.filter_by(
        id=password_id,
        user_id=session["user_id"]
    ).first()

    if not entry:
        flash("Password entry not found.", "danger")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        website = request.form.get("website", "").strip()
        account_username = request.form.get("account_username", "").strip()
        password = request.form.get("password", "")
        notes = request.form.get("notes", "").strip()

        if not website or not account_username or not password:
            flash("Website, username, and password are required.", "danger")
            return redirect(url_for("edit_password", password_id=password_id))

        entry.website = website
        entry.account_username = account_username
        entry.encrypted_password = encryption_manager.encrypt(password)
        entry.notes = notes

        db.session.commit()

        flash("Password updated successfully.", "success")
        return redirect(url_for("dashboard"))

    decrypted_password = encryption_manager.decrypt(entry.encrypted_password)

    return render_template(
        "edit_password.html",
        password=entry,
        decrypted_password=decrypted_password
    )


@app.route("/delete-password/<int:password_id>", methods=["POST", "GET"])
@login_required
def delete_password(password_id):
    entry = Password.query.filter_by(
        id=password_id,
        user_id=session["user_id"]
    ).first()

    if entry:
        db.session.delete(entry)
        db.session.commit()
        flash("Password deleted successfully.", "success")
    else:
        flash("Password entry not found.", "danger")

    return redirect(url_for("dashboard"))


@app.route("/generate-password", methods=["GET", "POST"])
@login_required
def generate_password():
    generated_password = None

    if request.method == "POST":
        length = int(request.form.get("length", 16))
        chars = ""

        if request.form.get("uppercase"):
            chars += string.ascii_uppercase

        if request.form.get("lowercase"):
            chars += string.ascii_lowercase

        if request.form.get("digits"):
            chars += string.digits

        if request.form.get("symbols"):
            chars += string.punctuation

        if not chars:
            flash("Please select at least one character type.", "warning")
        else:
            generated_password = "".join(
                secrets.choice(chars)
                for _ in range(length)
            )

    return render_template(
        "generate_password.html",
        generated_password=generated_password
    )


@app.errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(error):
    return render_template("500.html"), 500


if __name__ == "__main__":
    app.run(debug=True, port=5005)