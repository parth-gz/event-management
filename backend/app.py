# app.py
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
CORS(
    app,
    supports_credentials=True,
    resources={
        r"/api/*": {
            "origins": "*",
            "allow_headers": ["Content-Type", "Authorization"],
            "expose_headers": ["Authorization"],
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        }
    },
)


app.config["JSON_SORT_KEYS"] = False

def get_db_connection():
    conn = pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASS,
        db=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )
    return conn

def create_token(user):
    payload = {
        "sub": user["id"],
        "email": user["email"],
        "role": user["role"],
        "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=JWT_EXP_HOURS),
        "iat": datetime.datetime.utcnow()
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token

def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        auth = request.headers.get("Authorization", None)
        if auth and auth.startswith("Bearer "):
            token = auth.split(" ", 1)[1].strip()
        if not token:
            return jsonify({"message": "Token is missing"}), 401
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            g.user = {"id": payload["sub"], "email": payload["email"], "role": payload.get("role")}
        except jwt.ExpiredSignatureError:
            return jsonify({"message": "Token expired"}), 401
        except Exception:
            return jsonify({"message": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated

# ---------- Utility helpers ----------
def fetchone(query, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return cur.fetchone()
    finally:
        conn.close()

def fetchall(query, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return cur.fetchall()
    finally:
        conn.close()

def execute(query, params=()):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            return cur.lastrowid
    finally:
        conn.close()

# ---------- Auth routes ----------
@app.route("/api/auth/signup", methods=["POST"])
def signup():
    data = request.get_json() or {}
    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    role = data.get("role", "student")
    dept = data.get("dept")

    if not name or not email or not password:
        return jsonify({"message": "name, email and password are required"}), 400

    # check existing
    existing = fetchone("SELECT id FROM users WHERE email=%s", (email,))
    if existing:
        return jsonify({"message": "Email already registered"}), 409

    password_hash = generate_password_hash(password)
    user_id = execute(
        "INSERT INTO users (name, email, password_hash, role, dept) VALUES (%s,%s,%s,%s,%s)",
        (name, email, password_hash, role, dept),
    )

    user = fetchone("SELECT id, name, email, role, dept, created_at FROM users WHERE id=%s", (user_id,))
    token = create_token(user)
    return jsonify({"user": user, "token": token}), 201

@app.route("/api/auth/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    email = data.get("email")
    password = data.get("password")
    if not email or not password:
        return jsonify({"message": "email and password required"}), 400

    user = fetchone("SELECT id, name, email, password_hash, role FROM users WHERE email=%s", (email,))
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid credentials"}), 401

    user_public = {k: user[k] for k in ("id", "name", "email", "role")}
    token = create_token(user_public)
    return jsonify({"user": user_public, "token": token}), 200

# ---------- User routes ----------
@app.route("/api/users/me", methods=["GET"])
@token_required
def get_me():
    user = fetchone("SELECT id, name, email, role, dept, created_at FROM users WHERE id=%s", (g.user["id"],))
    if not user:
        return jsonify({"message": "User not found"}), 404
    profile = fetchone("SELECT phone, roll_no, avatar_url, bio FROM profiles WHERE user_id=%s", (user["id"],))
    user["profile"] = profile or {}
    return jsonify({"user": user})

@app.route("/api/users/me/profile", methods=["PUT"])
@token_required
def update_profile():
    data = request.get_json() or {}
    phone = data.get("phone")
    roll_no = data.get("roll_no")
    avatar_url = data.get("avatar_url")
    bio = data.get("bio")

    # upsert profile
    existing = fetchone("SELECT id FROM profiles WHERE user_id=%s", (g.user["id"],))
    if existing:
        execute(
            "UPDATE profiles SET phone=%s, roll_no=%s, avatar_url=%s, bio=%s WHERE user_id=%s",
            (phone, roll_no, avatar_url, bio, g.user["id"]),
        )
    else:
        execute(
            "INSERT INTO profiles (user_id, phone, roll_no, avatar_url, bio) VALUES (%s,%s,%s,%s,%s)",
            (g.user["id"], phone, roll_no, avatar_url, bio),
        )
    profile = fetchone("SELECT phone, roll_no, avatar_url, bio FROM profiles WHERE user_id=%s", (g.user["id"],))
    return jsonify({"profile": profile})

# ---------- Events ----------
@app.route("/api/events", methods=["GET", "POST"])
@token_required
def events_collection():
    if request.method == "GET":
        # simple listing with optional status, pagination, date filters
        status = request.args.get("status")
        q = "SELECT * FROM events"
        params = []
        if status:
            q += " WHERE status=%s"
            params.append(status)
        q += " ORDER BY start_datetime ASC"
        events = fetchall(q, params)
        return jsonify({"events": events})

    # POST -> create event
    body = request.get_json() or {}
    title = body.get("title")
    start = body.get("start_datetime")
    end = body.get("end_datetime")
    if not title or not start or not end:
        return jsonify({"message": "title, start_datetime and end_datetime required"}), 400

    ev_id = execute(
        """INSERT INTO events
           (title, description, start_datetime, end_datetime, venue, capacity, price, status, image_url, created_by)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            title,
            body.get("description"),
            start,
            end,
            body.get("venue"),
            body.get("capacity"),
            body.get("price", 0),
            body.get("status", "draft"),
            body.get("image_url"),
            g.user["id"],
        ),
    )

    event = fetchone("SELECT * FROM events WHERE id=%s", (ev_id,))
    return jsonify({"event": event}), 201

@app.route("/api/events/<int:event_id>", methods=["GET", "PUT", "DELETE"])
@token_required
def event_item(event_id):
    if request.method == "GET":
        event = fetchone("SELECT * FROM events WHERE id=%s", (event_id,))
        if not event:
            return jsonify({"message": "Event not found"}), 404
        return jsonify({"event": event})

    if request.method == "PUT":
        body = request.get_json() or {}
        # allow updating selected fields
        execute(
            """UPDATE events SET title=%s, description=%s, start_datetime=%s, end_datetime=%s,
               venue=%s, capacity=%s, price=%s, status=%s, image_url=%s WHERE id=%s""",
            (
                body.get("title"),
                body.get("description"),
                body.get("start_datetime"),
                body.get("end_datetime"),
                body.get("venue"),
                body.get("capacity"),
                body.get("price"),
                body.get("status"),
                body.get("image_url"),
                event_id,
            ),
        )
        event = fetchone("SELECT * FROM events WHERE id=%s", (event_id,))
        return jsonify({"event": event})

    if request.method == "DELETE":
        execute("DELETE FROM events WHERE id=%s", (event_id,))
        return jsonify({"message": "Event deleted"}), 200

# ---------- Enrollments ----------
@app.route("/api/enrollments", methods=["GET", "POST"])
@token_required
def enrollments_collection():
    if request.method == "GET":
        # allow query by status or event_id
        status = request.args.get("status")
        event_id = request.args.get("event_id")
        q = "SELECT e.*, u.name as user_name, u.email as user_email FROM enrollments e JOIN users u ON e.user_id=u.id"
        clauses = []
        params = []
        if status:
            clauses.append("e.status=%s"); params.append(status)
        if event_id:
            clauses.append("e.event_id=%s"); params.append(event_id)
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY e.applied_at DESC"
        rows = fetchall(q, tuple(params))
        return jsonify({"enrollments": rows})

    # POST -> create enrollment for current user
    body = request.get_json() or {}
    event_id = body.get("event_id")
    if not event_id:
        return jsonify({"message": "event_id required"}), 400

    # prevent duplicate enrollment
    existing = fetchone("SELECT id FROM enrollments WHERE event_id=%s AND user_id=%s", (event_id, g.user["id"]))
    if existing:
        return jsonify({"message": "Already applied"}), 409

    enrollment_id = execute(
        "INSERT INTO enrollments (event_id, user_id, ticket_id, payment_status) VALUES (%s,%s,%s,%s)",
        (event_id, g.user["id"], body.get("ticket_id"), body.get("payment_status", "unpaid")),
    )
    enrollment = fetchone("SELECT * FROM enrollments WHERE id=%s", (enrollment_id,))
    return jsonify({"enrollment": enrollment}), 201

@app.route("/api/enrollments/<int:enroll_id>/status", methods=["PUT"])
@token_required
def change_enrollment_status(enroll_id):
    # only faculty/committee allowed typically. Minimal check:
    if g.user.get("role") not in ("faculty", "committee"):
        return jsonify({"message": "Forbidden"}), 403
    body = request.get_json() or {}
    status = body.get("status")
    note = body.get("approval_note")
    approved_by = g.user["id"]
    if status not in ("approved", "rejected", "cancelled", "pending"):
        return jsonify({"message": "Invalid status"}), 400
    execute(
        "UPDATE enrollments SET status=%s, approved_by=%s, approval_note=%s WHERE id=%s",
        (status, approved_by, note, enroll_id),
    )
    enr = fetchone("SELECT * FROM enrollments WHERE id=%s", (enroll_id,))
    return jsonify({"enrollment": enr})

# ---------- Facilities ----------
@app.route("/api/facilities", methods=["GET", "POST"])
@token_required
def facilities_collection():
    if request.method == "GET":
        rows = fetchall("SELECT * FROM facilities ORDER BY name")
        return jsonify({"facilities": rows})
    body = request.get_json() or {}
    name = body.get("name")
    if not name:
        return jsonify({"message": "name required"}), 400
    fid = execute(
        "INSERT INTO facilities (name, description, capacity, location, owner_id) VALUES (%s,%s,%s,%s,%s)",
        (name, body.get("description"), body.get("capacity"), body.get("location"), g.user["id"]),
    )
    facility = fetchone("SELECT * FROM facilities WHERE id=%s", (fid,))
    return jsonify({"facility": facility}), 201

@app.route("/api/facilities/<int:fid>", methods=["GET", "PUT", "DELETE"])
@token_required
def facility_item(fid):
    if request.method == "GET":
        f = fetchone("SELECT * FROM facilities WHERE id=%s", (fid,))
        if not f: return jsonify({"message":"Not found"}), 404
        return jsonify({"facility": f})
    if request.method == "PUT":
        body = request.get_json() or {}
        execute("UPDATE facilities SET name=%s, description=%s, capacity=%s, location=%s WHERE id=%s",
                (body.get("name"), body.get("description"), body.get("capacity"), body.get("location"), fid))
        return jsonify({"facility": fetchone("SELECT * FROM facilities WHERE id=%s", (fid,))})
    if request.method == "DELETE":
        execute("DELETE FROM facilities WHERE id=%s", (fid,))
        return jsonify({"message":"Deleted"})

# ---------- Facility bookings ----------
@app.route("/api/facility-bookings", methods=["POST", "GET"])
@token_required
def facility_bookings():
    if request.method == "GET":
        rows = fetchall("SELECT * FROM facility_bookings ORDER BY created_at DESC")
        return jsonify({"bookings": rows})
    body = request.get_json() or {}
    start = body.get("start_datetime"); end = body.get("end_datetime"); facility_id = body.get("facility_id")
    if not facility_id or not start or not end:
        return jsonify({"message":"facility_id, start_datetime and end_datetime required"}), 400
    bid = execute(
        "INSERT INTO facility_bookings (facility_id, user_id, event_id, start_datetime, end_datetime, status) VALUES (%s,%s,%s,%s,%s,%s)",
        (facility_id, g.user["id"], body.get("event_id"), start, end, "pending")
    )
    booking = fetchone("SELECT * FROM facility_bookings WHERE id=%s", (bid,))
    return jsonify({"booking": booking}), 201

# ---------- Payments (simple) ----------
@app.route("/api/payments", methods=["GET", "POST"])
@token_required
def payments_collection():
    if request.method == "GET":
        rows = fetchall("SELECT p.*, u.email as user_email FROM payments p JOIN users u ON p.user_id=u.id ORDER BY p.created_at DESC")
        return jsonify({"payments": rows})
    body = request.get_json() or {}
    enrollment_id = body.get("enrollment_id")
    amount = body.get("amount")
    if not enrollment_id or amount is None:
        return jsonify({"message":"enrollment_id and amount required"}), 400
    pid = execute(
        "INSERT INTO payments (enrollment_id, user_id, amount, gateway, gateway_payment_id, status) VALUES (%s,%s,%s,%s,%s,%s)",
        (enrollment_id, g.user["id"], amount, body.get("gateway"), body.get("gateway_payment_id"), "initiated")
    )
    payment = fetchone("SELECT * FROM payments WHERE id=%s", (pid,))
    return jsonify({"payment": payment}), 201

# ---------- Reports ----------
@app.route("/api/reports", methods=["GET", "POST"])
@token_required
def reports_collection():
    if request.method == "GET":
        rows = fetchall("SELECT r.*, u.name as generated_by_name FROM reports r LEFT JOIN users u ON r.generated_by=u.id ORDER BY r.created_at DESC")
        return jsonify({"reports": rows})
    # POST -> generate (store) a report
    body = request.get_json() or {}
    rtype = body.get("report_type")
    content = body.get("content", "")
    event_id = body.get("event_id")
    if not rtype:
        return jsonify({"message":"report_type required"}), 400
    rid = execute("INSERT INTO reports (event_id, generated_by, report_type, content) VALUES (%s,%s,%s,%s)",
                  (event_id, g.user["id"], rtype, content))
    report = fetchone("SELECT * FROM reports WHERE id=%s", (rid,))
    return jsonify({"report": report}), 201

# ---------- Notifications ----------
@app.route("/api/notifications", methods=["GET", "POST"])
@token_required
def notifications_collection():
    if request.method == "GET":
        rows = fetchall("SELECT * FROM notifications WHERE user_id=%s OR role='all' ORDER BY created_at DESC", (g.user["id"],))
        return jsonify({"notifications": rows})
    body = request.get_json() or {}
    title = body.get("title"); message = body.get("message"); role = body.get("role", None)
    nid = execute("INSERT INTO notifications (user_id, role, title, message) VALUES (%s,%s,%s,%s)",
                  (body.get("user_id"), role, title, message))
    note = fetchone("SELECT * FROM notifications WHERE id=%s", (nid,))
    return jsonify({"notification": note}), 201

# ---------- Utility health route ----------
@app.route("/api/ping")
def ping():
    return jsonify({"message": "pong", "ts": datetime.datetime.utcnow().isoformat()})

# ---------- Error handlers ----------
@app.errorhandler(404)
def not_found(e):
    return jsonify({"message":"Not found"}), 404

@app.errorhandler(500)
def server_error(e):
    return jsonify({"message":"Server error", "detail": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=os.getenv("FLASK_DEBUG", "0") == "1")
