import io
import os
import re
import tempfile
from pathlib import Path


def extract_csrf(html_bytes):
    m = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert m, "CSRF token not found in HTML response"
    return m.group(1).decode("utf-8")


with tempfile.TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    os.environ.pop("S3_BUCKET", None)
    os.environ["DATABASE_URL"] = f"sqlite:///{(tmp_path / 'demo.db').as_posix()}"

    import app
    import storage
    from models import FileRecord, User, db

    storage.root = tmp_path / "uploads"
    storage.root.mkdir(parents=True, exist_ok=True)
    app.app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["DATABASE_URL"]

    with app.app.app_context():
        db.create_all()
        student = User(username="demo_student", email="student@demo.local", role="student", department="IT")
        student.set_password("DemoStudentPass1!")
        db.session.add(student)
        db.session.commit()

    client = app.app.test_client()

    # Unauthenticated access rejected
    assert client.get("/").status_code == 302
    assert client.post("/upload").status_code == 403

    # Authenticate user
    login_page = client.get("/login")
    assert login_page.status_code == 200
    login_csrf = extract_csrf(login_page.data)
    login_resp = client.post(
        "/login",
        data={"csrf_token": login_csrf, "username": "demo_student", "password": "DemoStudentPass1!"},
    )
    assert login_resp.status_code == 302

    home_resp = client.get("/")
    assert home_resp.status_code == 200
    csrf_tok = extract_csrf(home_resp.data)

    # Missing CSRF blocked even while authenticated
    assert client.post("/upload").status_code == 403

    for _ in range(2):
        result = client.post(
            "/upload",
            data=dict(
                csrf_token=csrf_tok,
                department="IT",
                semester="5",
                file=(io.BytesIO(b"hello"), "Cloud.txt"),
            ),
        )
        assert result.status_code == 302

    assert b"Cloud.txt" in client.get("/?q=Sem5").data
    assert b"Cloud.txt" not in client.get("/?q=Sem6").data

    with app.app.app_context():
        records = FileRecord.query.order_by(FileRecord.id.asc()).all()
        assert len(records) == 2
        file_id = records[0].id

    with client.get(f"/download/{file_id}") as response:
        assert response.status_code == 200
        assert response.data == b"hello"

    assert client.post(f"/delete/{file_id}", data=dict(csrf_token=csrf_tok)).status_code == 302

    with app.app.app_context():
        assert FileRecord.query.count() == 1
        db.session.remove()
        db.engine.dispose()

    print("Local demo passed")
