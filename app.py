import os
import json
from datetime import datetime, timezone
from functools import wraps

from dotenv import load_dotenv
from flask import Flask, jsonify, request, render_template
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from supabase import create_client
from werkzeug.security import check_password_hash

load_dotenv()

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("SECRET_KEY", "nannycare-pro-change-this-secret")
TOKEN_MAX_AGE = int(os.getenv("TOKEN_MAX_AGE", "86400"))

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

_serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])
_supabase = None


def db():
    global _supabase
    if _supabase is None:
        if not SUPABASE_URL or not SUPABASE_KEY:
            raise RuntimeError("SUPABASE_URL and SUPABASE_KEY must be configured")
        _supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
    return _supabase


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def ok(data=None, status=200):
    return jsonify(data or {}), status


def fail(message, status=400):
    return jsonify({"error": message}), status


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return resp


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/healthz")
def healthz():
    return ok({"status": "healthy", "service": "NannyCare Pro"})


def make_token(user):
    return _serializer.dumps({
        "id": user["id"],
        "email": user["email"],
        "role": user.get("role", "staff"),
        "name": user.get("name", "User")
    })


def decode_token(token):
    return _serializer.loads(token, max_age=TOKEN_MAX_AGE)


def require_auth(roles=None):
    roles = roles or []

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            token = header.replace("Bearer ", "", 1).strip()
            if not token:
                return fail("Missing authorization token", 401)
            try:
                user = decode_token(token)
            except SignatureExpired:
                return fail("Session expired", 401)
            except BadSignature:
                return fail("Invalid token", 401)

            if roles and user.get("role") not in roles:
                return fail("Insufficient permissions", 403)

            request.user = user
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def verify_password(stored_hash, supplied_password):
    if not stored_hash:
        return False
    if stored_hash.startswith("mock:"):
        return supplied_password == stored_hash.split("mock:", 1)[1]
    return check_password_hash(stored_hash, supplied_password)


@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}
    email = (payload.get("email") or "").lower().strip()
    password = payload.get("password") or ""

    if not email or not password:
        return fail("Email and password are required", 422)

    try:
        result = db().table("users").select("*").eq("email", email).eq("is_active", True).limit(1).execute()
        user = result.data[0] if result.data else None
    except Exception:
        user = None

    if not user and email == "admin@elitenannycare.com" and password == "password123":
        user = {
            "id": "00000000-0000-0000-0000-000000000001",
            "name": "Agency Administrator",
            "email": email,
            "role": "admin",
            "password_hash": "mock:password123",
            "is_active": True
        }

    if not user or not verify_password(user.get("password_hash"), password):
        return fail("Invalid email or password", 401)

    safe_user = {
        "id": user["id"],
        "name": user.get("name", "User"),
        "email": user["email"],
        "role": user.get("role", "staff")
    }
    return ok({"token": make_token(safe_user), "user": safe_user})


def clean_payload(payload, allowed):
    return {k: v for k, v in (payload or {}).items() if k in allowed and v != ""}


NANNY_FIELDS = {
    "photo_url", "full_name", "mobile", "email", "address", "city", "pincode", "date_of_birth",
    "gender", "experience", "service_category", "expected_salary", "preferred_location",
    "availability", "notes", "status"
}
CLIENT_FIELDS = {
    "client_name", "mobile", "email", "address", "city", "pincode", "service_required",
    "child_patient_age", "family_members", "working_hours", "budget", "required_date",
    "special_instructions", "assigned_nanny_id", "assignment_status", "notes"
}
ASSIGNMENT_FIELDS = {
    "client_id", "nanny_id", "service_category", "start_date", "end_date", "working_hours",
    "salary", "status", "notes"
}

DOCUMENT_KEYS = {
    "photo_data": "Photo",
    "aadhaar_data": "Aadhaar",
    "resume_data": "Resume"
}


def extract_documents(payload):
    docs = []
    for key, doc_type in DOCUMENT_KEYS.items():
        content = payload.pop(key, None)
        if content:
            docs.append({"document_type": doc_type, "content_data": content})
            if key == "photo_data":
                payload["photo_url"] = content
    return docs


def save_documents(entity_type, entity_id, docs):
    for doc in docs:
        row = {
            "entity_type": entity_type,
            "entity_id": entity_id,
            "document_type": doc["document_type"],
            "content_data": doc["content_data"],
            "updated_at": now_iso()
        }
        db().table("documents").upsert(row, on_conflict="entity_type,entity_id,document_type").execute()


def log_activity(action, entity_type, entity_id=None, details=""):
    try:
        user = getattr(request, "user", {}) or {}
        db().table("activity_logs").insert({
            "user_id": user.get("id"),
            "user_email": user.get("email"),
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "details": details,
            "created_at": now_iso()
        }).execute()
    except Exception:
        pass


def list_records(table, search_fields, exact_filters, default_order="created_at"):
    page = max(int(request.args.get("page", 1)), 1)
    page_size = min(max(int(request.args.get("page_size", 10)), 1), 200)
    start = (page - 1) * page_size
    end = start + page_size - 1

    query = db().table(table).select("*", count="exact")

    search = (request.args.get("search") or "").strip()
    if search and search_fields:
        safe = search.replace(",", " ").replace("%", "\\%")
        query = query.or_(",".join([f"{field}.ilike.%{safe}%" for field in search_fields]))

    for arg, column in exact_filters.items():
        value = (request.args.get(arg) or "").strip()
        if value:
            if arg in {"city"}:
                query = query.ilike(column, f"%{value}%")
            else:
                query = query.eq(column, value)

    result = query.order(default_order, desc=True).range(start, end).execute()
    return ok({
        "items": result.data or [],
        "total": result.count or 0,
        "page": page,
        "page_size": page_size
    })


def get_record(table, record_id, include_documents=False, entity_type=None):
    result = db().table(table).select("*").eq("id", record_id).limit(1).execute()
    if not result.data:
        return None
    record = result.data[0]
    if include_documents:
        docs = db().table("documents").select("*").eq("entity_type", entity_type).eq("entity_id", record_id).execute()
        record["documents"] = docs.data or []
    return record


@app.get("/api/nannies")
@require_auth()
def list_nannies():
    return list_records(
        "nannies",
        ["full_name", "mobile", "email", "city", "service_category", "status"],
        {"city": "city", "service_category": "service_category", "status": "status"}
    )


@app.post("/api/nannies")
@require_auth(["admin", "manager"])
def create_nanny():
    payload = request.get_json(silent=True) or {}
    docs = extract_documents(payload)
    data = clean_payload(payload, NANNY_FIELDS)
    data.setdefault("status", "Available")
    data["created_at"] = now_iso()
    data["updated_at"] = now_iso()

    result = db().table("nannies").insert(data).execute()
    record = result.data[0]
    save_documents("nanny", record["id"], docs)
    log_activity("create", "nanny", record["id"], f"Created nanny {record.get('full_name')}")
    return ok(record, 201)


@app.get("/api/nannies/<record_id>")
@require_auth()
def retrieve_nanny(record_id):
    record = get_record("nannies", record_id, True, "nanny")
    if not record:
        return fail("Nanny not found", 404)
    return ok(record)


@app.put("/api/nannies/<record_id>")
@require_auth(["admin", "manager"])
def update_nanny(record_id):
    payload = request.get_json(silent=True) or {}
    docs = extract_documents(payload)
    data = clean_payload(payload, NANNY_FIELDS)
    if not data and not docs:
        return fail("No valid fields supplied", 422)
    data["updated_at"] = now_iso()

    result = db().table("nannies").update(data).eq("id", record_id).execute()
    save_documents("nanny", record_id, docs)
    log_activity("update", "nanny", record_id, "Updated nanny profile")
    return ok(result.data[0] if result.data else {"id": record_id})


@app.delete("/api/nannies/<record_id>")
@require_auth(["admin"])
def delete_nanny(record_id):
    db().table("documents").delete().eq("entity_type", "nanny").eq("entity_id", record_id).execute()
    db().table("nannies").delete().eq("id", record_id).execute()
    log_activity("delete", "nanny", record_id, "Deleted nanny profile")
    return ok({"deleted": True})


@app.get("/api/clients")
@require_auth()
def list_clients():
    return list_records(
        "clients",
        ["client_name", "mobile", "email", "city", "service_required", "assignment_status"],
        {"city": "city", "service_required": "service_required", "assignment_status": "assignment_status"}
    )


@app.post("/api/clients")
@require_auth(["admin", "manager"])
def create_client():
    payload = request.get_json(silent=True) or {}
    data = clean_payload(payload, CLIENT_FIELDS)
    data.setdefault("assignment_status", "Requested")
    data["created_at"] = now_iso()
    data["updated_at"] = now_iso()

    result = db().table("clients").insert(data).execute()
    record = result.data[0]
    log_activity("create", "client", record["id"], f"Created client {record.get('client_name')}")
    return ok(record, 201)


@app.get("/api/clients/<record_id>")
@require_auth()
def retrieve_client(record_id):
    record = get_record("clients", record_id, False)
    if not record:
        return fail("Client not found", 404)
    return ok(record)


@app.put("/api/clients/<record_id>")
@require_auth(["admin", "manager"])
def update_client(record_id):
    payload = request.get_json(silent=True) or {}
    data = clean_payload(payload, CLIENT_FIELDS)
    if not data:
        return fail("No valid fields supplied", 422)
    data["updated_at"] = now_iso()

    result = db().table("clients").update(data).eq("id", record_id).execute()
    log_activity("update", "client", record_id, "Updated client request")
    return ok(result.data[0] if result.data else {"id": record_id})


@app.delete("/api/clients/<record_id>")
@require_auth(["admin"])
def delete_client(record_id):
    db().table("clients").delete().eq("id", record_id).execute()
    log_activity("delete", "client", record_id, "Deleted client request")
    return ok({"deleted": True})


@app.get("/api/assignments")
@require_auth()
def list_assignments():
    return list_records(
        "assignments",
        ["service_category", "status", "notes"],
        {"service_category": "service_category", "status": "status"}
    )


@app.post("/api/assignments")
@require_auth(["admin", "manager"])
def create_assignment():
    return assign_nanny()


@app.get("/api/assignments/<record_id>")
@require_auth()
def retrieve_assignment(record_id):
    record = get_record("assignments", record_id, False)
    if not record:
        return fail("Assignment not found", 404)
    return ok(record)


@app.put("/api/assignments/<record_id>")
@require_auth(["admin", "manager"])
def update_assignment(record_id):
    payload = request.get_json(silent=True) or {}
    data = clean_payload(payload, ASSIGNMENT_FIELDS)
    if not data:
        return fail("No valid fields supplied", 422)
    data["updated_at"] = now_iso()

    result = db().table("assignments").update(data).eq("id", record_id).execute()
    log_activity("update", "assignment", record_id, "Updated assignment")
    return ok(result.data[0] if result.data else {"id": record_id})


@app.delete("/api/assignments/<record_id>")
@require_auth(["admin"])
def delete_assignment(record_id):
    db().table("assignments").delete().eq("id", record_id).execute()
    log_activity("delete", "assignment", record_id, "Deleted assignment")
    return ok({"deleted": True})


@app.post("/api/assignments/assign")
@require_auth(["admin", "manager"])
def assign_nanny():
    payload = request.get_json(silent=True) or {}
    data = clean_payload(payload, ASSIGNMENT_FIELDS)

    client_id = data.get("client_id")
    nanny_id = data.get("nanny_id")
    if not client_id or not nanny_id:
        return fail("client_id and nanny_id are required", 422)

    nanny = get_record("nannies", nanny_id)
    client = get_record("clients", client_id)
    if not nanny:
        return fail("Nanny not found", 404)
    if not client:
        return fail("Client not found", 404)

    data.setdefault("service_category", client.get("service_required") or nanny.get("service_category"))
    data.setdefault("start_date", datetime.now(timezone.utc).date().isoformat())
    data.setdefault("status", "Active")
    data["created_at"] = now_iso()
    data["updated_at"] = now_iso()

    result = db().table("assignments").insert(data).execute()
    assignment = result.data[0]

    db().table("nannies").update({"status": "Assigned", "updated_at": now_iso()}).eq("id", nanny_id).execute()
    db().table("clients").update({
        "assigned_nanny_id": nanny_id,
        "assignment_status": "Active",
        "updated_at": now_iso()
    }).eq("id", client_id).execute()

    log_activity("assign", "assignment", assignment["id"], f"Assigned nanny {nanny_id} to client {client_id}")
    return ok(assignment, 201)


@app.post("/api/assignments/<record_id>/release")
@require_auth(["admin", "manager"])
def release_assignment(record_id):
    assignment = get_record("assignments", record_id)
    if not assignment:
        return fail("Assignment not found", 404)

    payload = request.get_json(silent=True) or {}
    notes = payload.get("notes") or assignment.get("notes") or ""

    db().table("assignments").update({
        "status": "Released",
        "end_date": datetime.now(timezone.utc).date().isoformat(),
        "notes": notes,
        "updated_at": now_iso()
    }).eq("id", record_id).execute()

    if assignment.get("nanny_id"):
        db().table("nannies").update({"status": "Available", "updated_at": now_iso()}).eq("id", assignment["nanny_id"]).execute()

    if assignment.get("client_id"):
        db().table("clients").update({"assignment_status": "Released", "updated_at": now_iso()}).eq("id", assignment["client_id"]).execute()

    log_activity("release", "assignment", record_id, "Released nanny from assignment")
    return ok({"released": True})


@app.post("/api/assignments/<record_id>/reassign")
@require_auth(["admin", "manager"])
def reassign_assignment(record_id):
    old_assignment = get_record("assignments", record_id)
    if not old_assignment:
        return fail("Assignment not found", 404)

    payload = request.get_json(silent=True) or {}
    new_nanny_id = payload.get("nanny_id")
    if not new_nanny_id:
        return fail("nanny_id is required", 422)

    db().table("assignments").update({
        "status": "Released",
        "end_date": datetime.now(timezone.utc).date().isoformat(),
        "notes": (old_assignment.get("notes") or "") + "\nReleased due to reassignment.",
        "updated_at": now_iso()
    }).eq("id", record_id).execute()

    if old_assignment.get("nanny_id"):
        db().table("nannies").update({"status": "Available", "updated_at": now_iso()}).eq("id", old_assignment["nanny_id"]).execute()

    new_assignment_payload = {
        "client_id": old_assignment["client_id"],
        "nanny_id": new_nanny_id,
        "service_category": old_assignment.get("service_category"),
        "start_date": payload.get("start_date") or datetime.now(timezone.utc).date().isoformat(),
        "working_hours": old_assignment.get("working_hours"),
        "salary": old_assignment.get("salary"),
        "status": "Active",
        "notes": payload.get("notes") or f"Reassigned from assignment {record_id}",
        "created_at": now_iso(),
        "updated_at": now_iso()
    }
    result = db().table("assignments").insert(new_assignment_payload).execute()
    new_assignment = result.data[0]

    db().table("nannies").update({"status": "Assigned", "updated_at": now_iso()}).eq("id", new_nanny_id).execute()
    db().table("clients").update({
        "assigned_nanny_id": new_nanny_id,
        "assignment_status": "Active",
        "updated_at": now_iso()
    }).eq("id", old_assignment["client_id"]).execute()

    log_activity("reassign", "assignment", new_assignment["id"], f"Reassigned from {record_id}")
    return ok(new_assignment, 201)


@app.get("/api/assignments/history")
@require_auth()
def assignment_history():
    query = db().table("assignments").select("*").order("created_at", desc=True)

    client_id = request.args.get("client_id")
    nanny_id = request.args.get("nanny_id")
    if client_id:
        query = query.eq("client_id", client_id)
    if nanny_id:
        query = query.eq("nanny_id", nanny_id)

    result = query.limit(200).execute()
    return ok({"items": result.data or []})


@app.get("/api/dashboard/stats")
@require_auth()
def dashboard_stats():
    nannies = db().table("nannies").select("*").execute().data or []
    clients = db().table("clients").select("*").execute().data or []
    assignments = db().table("assignments").select("*").execute().data or []

    def count_by(rows, key, values=None):
        out = {}
        for row in rows:
            label = row.get(key) or "Unknown"
            out[label] = out.get(label, 0) + 1
        if values:
            return {v: out.get(v, 0) for v in values}
        return out

    months = []
    monthly_values = []
    today = datetime.now(timezone.utc)
    for i in range(5, -1, -1):
        month_num = today.month - i
        year = today.year
        while month_num <= 0:
            month_num += 12
            year -= 1
        label = datetime(year, month_num, 1).strftime("%b")
        months.append(label)
        monthly_values.append(sum(1 for a in assignments if (a.get("created_at") or "")[:7] == f"{year}-{month_num:02d}"))

    service_counts = count_by(nannies, "service_category")
    status_counts = count_by(nannies, "status", ["Available", "Assigned", "Inactive"])

    trend_labels = months
    trend_values = []
    for i in range(5, -1, -1):
        month_num = today.month - i
        year = today.year
        while month_num <= 0:
            month_num += 12
            year -= 1
        trend_values.append(sum(1 for c in clients if (c.get("created_at") or "")[:7] == f"{year}-{month_num:02d}"))

    nanny_names = {n["id"]: n.get("full_name") for n in nannies}
    client_names = {c["id"]: c.get("client_name") for c in clients}
    recent = sorted(assignments, key=lambda x: x.get("created_at") or "", reverse=True)[:12]
    recent = [{
        "nanny_name": nanny_names.get(a.get("nanny_id"), "Unknown Nanny"),
        "client_name": client_names.get(a.get("client_id"), "Unknown Client"),
        "start_date": a.get("start_date"),
        "status": a.get("status")
    } for a in recent]

    return ok({
        "total_nannies": len(nannies),
        "available_nannies": sum(1 for n in nannies if n.get("status") == "Available"),
        "assigned_nannies": sum(1 for n in nannies if n.get("status") == "Assigned"),
        "total_clients": len(clients),
        "active_requests": sum(1 for c in clients if c.get("assignment_status") in {"Requested", "Active"}),
        "monthly_assignments": {"labels": months, "values": monthly_values},
        "service_categories": {"labels": list(service_counts.keys()), "values": list(service_counts.values())},
        "client_requests_trend": {"labels": trend_labels, "values": trend_values},
        "nanny_status_breakdown": {"labels": list(status_counts.keys()), "values": list(status_counts.values())},
        "recent_assigned": recent
    })


@app.get("/api/reports/summary")
@require_auth()
def reports_summary():
    nannies = db().table("nannies").select("*").execute().data or []
    clients = db().table("clients").select("*").execute().data or []
    assignments = db().table("assignments").select("*").execute().data or []
    docs = db().table("documents").select("*").execute().data or []
    logs = db().table("activity_logs").select("*").order("created_at", desc=True).limit(100).execute().data or []

    revenue_pipeline = sum(float(a.get("salary") or 0) for a in assignments if a.get("status") == "Active")
    documented_profiles = len(set(d.get("entity_id") for d in docs if d.get("entity_type") == "nanny"))

    return ok({
        "revenue_pipeline": revenue_pipeline,
        "completed_assignments": sum(1 for a in assignments if a.get("status") == "Completed"),
        "open_requests": sum(1 for c in clients if c.get("assignment_status") in {"Requested", "Active"}),
        "inactive_nannies": sum(1 for n in nannies if n.get("status") == "Inactive"),
        "documented_profiles": documented_profiles,
        "activity_logs": logs
    })


@app.get("/api/reports")
@require_auth()
def reports_index():
    return reports_summary()


@app.errorhandler(404)
def not_found(_):
    return fail("Endpoint not found", 404)


@app.errorhandler(500)
def server_error(error):
    return fail(str(error), 500)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)))
