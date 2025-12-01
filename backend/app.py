import os
import datetime
from functools import wraps
from dotenv import load_dotenv
from flask import Flask, request, jsonify, g
from flask_cors import CORS
import pymysql
import jwt
from werkzeug.security import generate_password_hash, check_password_hash

load_dotenv()

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_USER = os.getenv("DB_USER", "root")
DB_PASS = os.getenv("DB_PASS", "mysql_password")
DB_NAME = os.getenv("DB_NAME", "event_management")
JWT_SECRET = os.getenv("JWT_SECRET", "change_this_secret")
JWT_ALGORITHM = "HS256"
JWT_EXP_HOURS = int(os.getenv("JWT_EXP_HOURS", "24"))

app = Flask(__name__)
CORS(app, supports_credentials=True)
app.config["JSON_SORT_KEYS"] = False


# -------------------- DB CONNECTION --------------------
def get_db_connection():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        db=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )


# -------------------- TOKEN MANAGEMENT --------------------
def create_token(user):
    payload = {
        "sub": str(user["id"]),
        "email": str(user["email"]),
        "role": str(user["role"]),
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=JWT_EXP_HOURS),
        "iat": datetime.datetime.utcnow()
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


# ----------- FIXED DECORATOR (FINAL WORKING VERSION) ------------
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"message": "Token is missing"}), 401

        token = auth.split(" ", 1)[1].strip()
        if not token:
            return jsonify({"message": "Token is missing"}), 401

        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            g.user = {
                "id": int(payload["sub"]),
                "email": payload.get("email"),
                "role": payload.get("role")
            }
        except jwt.ExpiredSignatureError:
            return jsonify({"message": "Token expired"}), 401
        except Exception as e:
            print("JWT decode error:", e)
            return jsonify({"message": "Invalid token"}), 401

        return f(*args, **kwargs)

    return decorated


# --------------------- HELPERS ---------------------
def fetchone(q, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(q, params)
            return cur.fetchone()
    finally:
        conn.close()


def fetchall(q, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(q, params)
            return cur.fetchall()
    finally:
        conn.close()


def execute(q, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(q, params)
            return cur.lastrowid
    finally:
        conn.close()


# ---------------- AUTH ROUTES ----------------
@app.route("/api/auth/signup", methods=["POST"])
def signup():
    data = request.get_json() or {}
    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role", "student")
    dept = data.get("dept")

    if not name or not email or not password:
        return jsonify({"message": "name, email and password required"}), 400

    exists = fetchone("SELECT id FROM users WHERE email=%s", (email,))
    if exists:
        return jsonify({"message": "Email already registered"}), 409

    password_hash = generate_password_hash(password)

    user_id = execute(
        """INSERT INTO users (name,email,password_hash,role,dept)
           VALUES (%s,%s,%s,%s,%s)""",
        (name, email, password_hash, role, dept)
    )

    user = fetchone("SELECT id,name,email,role,dept,created_at FROM users WHERE id=%s", (user_id,))
    token = create_token(user)

    return jsonify({"user": user, "token": token}), 201


@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"message": "email and password required"}), 400

    user = fetchone("SELECT * FROM users WHERE email=%s", (email,))
    if not user:
        return jsonify({"message": "Invalid credentials"}), 401

    if not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid credentials"}), 401

    user_public = {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "role": user["role"]
    }

    token = create_token(user_public)

    return jsonify({"user": user_public, "token": token}), 200


# ---------------- USER ROUTES ----------------
@app.route("/api/auth/me", methods=["GET"])
@token_required
def auth_me():
    u = fetchone("SELECT id,name,email,role,dept,created_at FROM users WHERE id=%s", (g.user["id"],))
    return jsonify({"user": u})


# ---------------- EVENTS ROUTES ----------------
@app.route("/api/events", methods=["GET"])
@token_required
def list_events():
    status = request.args.get("status")
    q = "SELECT * FROM events"
    params = []

    if status:
        q += " WHERE status=%s"
        params.append(status)

    q += " ORDER BY start_datetime ASC"
    rows = fetchall(q, params)
    return jsonify({"events": rows})


@app.route("/api/events", methods=["POST"])
@token_required
def create_event():
    data = request.get_json() or {}
    title = data.get("title")
    start = data.get("start_datetime")
    end = data.get("end_datetime")

    if not title or not start or not end:
        return jsonify({"message": "title, start_datetime, end_datetime required"}), 400

    event_id = execute(
        """INSERT INTO events (title,description,start_datetime,end_datetime,
                               venue,capacity,price,status,image_url,created_by)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (title, data.get("description"), start, end,
         data.get("venue"), data.get("capacity"), data.get("price", 0),
         data.get("status", "draft"), data.get("image_url"), g.user["id"])
    )

    ev = fetchone("SELECT * FROM events WHERE id=%s", (event_id,))
    return jsonify({"event": ev}), 201


@app.route("/api/events/<int:event_id>", methods=["GET"])
@token_required
def get_event(event_id):
    ev = fetchone("SELECT * FROM events WHERE id=%s", (event_id,))
    if not ev:
        return jsonify({"message": "Event not found"}), 404
    return jsonify({"event": ev})


@app.route("/api/events/<int:event_id>", methods=["PUT"])
@token_required
def update_event(event_id):
    data = request.get_json() or {}

    execute(
        """UPDATE events SET title=%s,description=%s,start_datetime=%s,end_datetime=%s,
                             venue=%s,capacity=%s,price=%s,status=%s,image_url=%s
           WHERE id=%s""",
        (
            data.get("title"), data.get("description"), data.get("start_datetime"),
            data.get("end_datetime"), data.get("venue"), data.get("capacity"),
            data.get("price"), data.get("status"), data.get("image_url"), event_id
        )
    )

    ev = fetchone("SELECT * FROM events WHERE id=%s", (event_id,))
    return jsonify({"event": ev})


@app.route("/api/events/<int:event_id>", methods=["DELETE"])
@token_required
def delete_event(event_id):
    execute("DELETE FROM events WHERE id=%s", (event_id,))
    return jsonify({"message": "Event deleted"})


# -------------- ENROLLMENTS (GET ONLY FOR NOW) ----------------
@app.route("/api/enrollments", methods=["GET"])
@token_required
def list_enrollments():
    status = request.args.get("status")
    q = "SELECT * FROM enrollments"
    params = []

    if status:
        q += " WHERE status=%s"
        params.append(status)

    rows = fetchall(q, params)
    return jsonify({"enrollments": rows})


# --------------------- PING ---------------------
@app.route("/api/ping")
def ping():
    return jsonify({"message": "pong"})


# --------------------- ERROR HANDLERS ---------------------
@app.errorhandler(404)
def not_found(e):
    return jsonify({"message": "Not found"}), 404


@app.errorhandler(500)
def server_error(e):
    return jsonify({"message": "Server error", "detail": str(e)}), 500


# ---------------- RUN SERVER ---------------------
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
