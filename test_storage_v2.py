import io
import os
import re
import tempfile
from pathlib import Path
from unittest.mock import patch

from sqlalchemy.exc import SQLAlchemyError


def extract_csrf(html_bytes: bytes) -> str:
    m = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert m, "CSRF token not found in HTML"
    return m.group(1).decode("utf-8")


def login_as(flask_app, limiter, username: str, password: str):
    limiter.reset()
    client = flask_app.test_client()
    tok = extract_csrf(client.get("/login").data)
    resp = client.post("/login", data={"csrf_token": tok, "username": username, "password": password})
    assert resp.status_code == 302
    dash = client.get("/")
    assert dash.status_code == 200
    return client, extract_csrf(dash.data)


def run_storage_v2_tests():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        db_file = tmp_path / "storage_v2.db"
        uploads_dir = tmp_path / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)

        os.environ.pop("S3_BUCKET", None)
        os.environ["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"

        import app as app_module
        import storage
        from auth import limiter
        from models import AuditLog, FileRecord, User, db
        from scripts.migrate_v1_s3_to_v2 import build_migration_plan

        flask_app = app_module.app
        storage.root = uploads_dir
        storage.bucket = None
        flask_app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{db_file.as_posix()}"

        with flask_app.app_context():
            db.create_all()
            ua = User(username="user_a", email="a@example.com", role="student", department="IT")
            ua.set_password("UserAPass123!")
            ub = User(username="user_b", email="b@example.com", role="student", department="CSE")
            ub.set_password("UserBPass123!")
            adm = User(username="adm_u", email="adm@example.com", role="admin", department="ECE")
            adm.set_password("AdminPass123!")
            db.session.add_all([ua, ub, adm])
            db.session.commit()
            ua_id, ub_id, adm_id = ua.id, ub.id, adm.id

        try:
            client_a, csrf_a = login_as(flask_app, limiter, "user_a", "UserAPass123!")
            client_b, csrf_b = login_as(flask_app, limiter, "user_b", "UserBPass123!")
            client_adm, csrf_adm = login_as(flask_app, limiter, "adm_u", "AdminPass123!")

            # 1. User A and User B file isolation + identical filename safety + duplicate UUID handling
            pdf_bytes_a1 = b"%PDF-1.4\n%User A copy 1\n"
            pdf_bytes_a2 = b"%PDF-1.4\n%User A copy 2\n"
            pdf_bytes_b = b"%PDF-1.4\n%User B copy\n"

            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "5",
                        "user_id": str(ub_id),  # tampered client user_id must be ignored!
                        "file": (io.BytesIO(pdf_bytes_a1), "syllabus.pdf"),
                    },
                ).status_code
                == 302
            )
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "5",
                        "file": (io.BytesIO(pdf_bytes_a2), "syllabus.pdf"),
                    },
                ).status_code
                == 302
            )
            assert (
                client_b.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_b,
                        "department": "CSE",
                        "semester": "3",
                        "file": (io.BytesIO(pdf_bytes_b), "syllabus.pdf"),
                    },
                ).status_code
                == 302
            )
            assert (
                client_b.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_b,
                        "department": "CSE",
                        "semester": "3",
                        "file": (io.BytesIO(b"secret user b text"), "only_b_notes.txt"),
                    },
                ).status_code
                == 302
            )

            with flask_app.app_context():
                a_recs = FileRecord.query.filter_by(user_id=ua_id).all()
                b_recs = FileRecord.query.filter_by(user_id=ub_id).all()
                assert len(a_recs) == 2 and len(b_recs) == 2
                assert all(r.storage_key.startswith(f"notes/users/{ua_id}/IT/Sem5/") for r in a_recs)
                assert all(r.storage_key.startswith(f"notes/users/{ub_id}/CSE/Sem3/") for r in b_recs)
                assert a_recs[0].storage_key != a_recs[1].storage_key
                b_pdf_id = [r.id for r in b_recs if r.original_filename == "syllabus.pdf"][0]
                a_pdf_id = a_recs[0].id

            # Dashboard and search isolation
            dash_a = client_a.get("/")
            assert b"syllabus.pdf" in dash_a.data
            assert b"only_b_notes.txt" not in dash_a.data
            assert b"notes/users/" not in dash_a.data  # Raw S3/storage key never leaked in HTML
            assert b"only_b_notes.txt" not in client_a.get("/?q=only_b_notes").data
            assert b"only_b_notes.txt" in client_b.get("/?q=only_b_notes").data
            print("[PASS] User A/B isolation, identical filenames, UUID keys, and scoped search verified")

            # 2. Cross-user access, file-ID & storage-key tampering blocked
            assert client_a.get(f"/download/{b_pdf_id}").status_code == 403
            assert client_a.post(f"/delete/{b_pdf_id}", data={"csrf_token": csrf_a}).status_code == 403
            assert client_a.get("/download/999999").status_code == 404
            assert client_a.post("/delete/999999", data={"csrf_token": csrf_a}).status_code == 404
            assert client_a.get(f"/download/notes/users/{ub_id}/CSE/Sem3/abc_x.pdf").status_code == 404
            assert client_a.post(
                f"/delete/notes/users/{ub_id}/CSE/Sem3/abc_x.pdf", data={"csrf_token": csrf_a}
            ).status_code == 404

            # User B still has their file intact and can download it
            with client_b.get(f"/download/{b_pdf_id}") as dl_b:
                assert dl_b.status_code == 200 and dl_b.data == pdf_bytes_b
            print("[PASS] Ownership enforcement and file-ID/storage-key tampering blocked")

            # 3. Upload content validation, invalid magic bytes, oversized files, and path traversal
            bad_payloads = [
                ("disguised.pdf", b"MZ\x90\x00fake_exe"),
                ("disguised.png", b"<html>not png</html>"),
                ("disguised.jpg", b"not jpeg bytes"),
                ("binary.txt", b"hello\x00world"),
                ("empty.txt", b""),
                ("script.py", b"print('bad')"),
            ]
            for fname, content in bad_payloads:
                resp = client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "5",
                        "file": (io.BytesIO(content), fname),
                    },
                )
                assert resp.status_code == 400, f"Expected 400 for {fname}, got {resp.status_code}"

            # Valid PNG and JPG accepted
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "2",
                        "file": (io.BytesIO(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"), "chart.png"),
                    },
                ).status_code
                == 302
            )
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "2",
                        "file": (io.BytesIO(b"\xff\xd8\xff\xe0\x00\x10JFIF"), "scan.jpg"),
                    },
                ).status_code
                == 302
            )

            # Oversized (> 5 MiB) rejected with 413
            oversized = b"A" * (5 * 1024 * 1024 + 1)
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "5",
                        "file": (io.BytesIO(oversized), "huge.txt"),
                    },
                ).status_code
                == 413
            )

            # Path traversal stripped by secure_filename, stays inside notes/users/<ua_id>/
            trav_resp = client_a.post(
                "/upload",
                data={
                    "csrf_token": csrf_a,
                    "department": "IT",
                    "semester": "1",
                    "file": (io.BytesIO(b"safe text"), "../../etc/passwd.txt"),
                },
            )
            assert trav_resp.status_code == 302
            with flask_app.app_context():
                trav_rec = FileRecord.query.filter_by(user_id=ua_id, original_filename="etc_passwd.txt").first()
                assert trav_rec is not None
                assert ".." not in trav_rec.storage_key
                assert (uploads_dir / trav_rec.storage_key).resolve().is_relative_to(uploads_dir.resolve())

            # Invalid department/semester rejected
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "BIO",
                        "semester": "1",
                        "file": (io.BytesIO(b"hi"), "a.txt"),
                    },
                ).status_code
                == 400
            )
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "9",
                        "file": (io.BytesIO(b"hi"), "a.txt"),
                    },
                ).status_code
                == 400
            )
            print("[PASS] Content magic-byte validation, 5 MiB limit, and path traversal defenses verified")

            # 4. Initial per-user quota check
            with flask_app.app_context():
                ua_obj = db.session.get(User, ua_id)
                used_now = ua_obj.used_bytes()
                ua_obj.storage_quota_bytes = used_now + 20
                db.session.commit()

            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "1",
                        "file": (io.BytesIO(b"1234567890"), "fits.txt"),
                    },
                ).status_code
                == 302
            )
            assert (
                client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "1",
                        "file": (io.BytesIO(b"123456789012345"), "over_quota.txt"),
                    },
                ).status_code
                == 413
            )
            with flask_app.app_context():
                ua_obj = db.session.get(User, ua_id)
                ua_obj.storage_quota_bytes = flask_app.config["DEFAULT_USER_QUOTA_BYTES"]
                db.session.commit()
                assert AuditLog.query.filter_by(user_id=ua_id, action="QUOTA_EXCEEDED").count() >= 1
            print("[PASS] Initial per-user quota enforcement verified")

            # 5. Safe failure recovery (storage error & DB rollback compensating delete)
            with flask_app.app_context():
                before_count = FileRecord.query.filter_by(user_id=ua_id).count()
            disk_files_before = set(p for p in uploads_dir.rglob("*") if p.is_file())

            # Case A: storage upload fails -> no DB record, reservation released
            with patch.object(storage, "write_reserved_user_bytes", side_effect=RuntimeError("S3 unavailable")):
                err_up = client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "4",
                        "file": (io.BytesIO(b"recover"), "fail_store.txt"),
                    },
                )
                assert err_up.status_code == 502

            # Case B: DB commit fails after storage upload -> compensating delete removes orphan file
            orig_commit = db.session.commit
            commit_state = {"calls": 0}

            def fail_on_finalize_commit():
                commit_state["calls"] += 1
                # Call 1 = Phase 1 reservation commit; Call 2 = Phase 3 finalization commit
                if commit_state["calls"] == 2:
                    raise SQLAlchemyError("Simulated DB failure on finalize")
                return orig_commit()

            with patch.object(db.session, "commit", side_effect=fail_on_finalize_commit):
                err_db = client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "IT",
                        "semester": "4",
                        "file": (io.BytesIO(b"orphan test"), "orphan.txt"),
                    },
                )
                assert err_db.status_code == 500

            disk_files_after = set(p for p in uploads_dir.rglob("*") if p.is_file())
            assert disk_files_before == disk_files_after, "Orphan file left on disk after DB failure!"
            with flask_app.app_context():
                assert FileRecord.query.filter_by(user_id=ua_id).count() == before_count

            # Case C: storage delete failure keeps FileRecord intact
            with patch.object(storage, "delete_user_file", side_effect=RuntimeError("S3 delete failed")):
                err_del = client_a.post(f"/delete/{a_pdf_id}", data={"csrf_token": csrf_a})
                assert err_del.status_code == 502
            with flask_app.app_context():
                assert db.session.get(FileRecord, a_pdf_id) is not None
            print("[PASS] Safe upload/delete failure recovery (zero orphan files or broken DB records) verified")

            # 6. Mocked/Stubbed AWS S3 operations & presigned URL security
            s3_calls = {"uploads": [], "presigns": [], "deletes": []}

            class FakeS3Client:
                def upload_fileobj(self, stream, bkt, key):
                    s3_calls["uploads"].append((bkt, key, stream.read()))

                def generate_presigned_url(self, op, Params, ExpiresIn):
                    s3_calls["presigns"].append((op, Params, ExpiresIn))
                    return f"https://s3.ap-south-1.amazonaws.com/{Params['Bucket']}/{Params['Key']}?X-Amz-Signature=mock"

                def delete_object(self, Bucket, Key):
                    s3_calls["deletes"].append((Bucket, Key))

            with patch.object(storage, "bucket", "mock-cloudvault-bucket"), patch.object(
                storage, "s3", FakeS3Client()
            ):
                s3_up = client_a.post(
                    "/upload",
                    data={
                        "csrf_token": csrf_a,
                        "department": "EE",
                        "semester": "6",
                        "file": (io.BytesIO(b"s3 mock text"), "s3_notes.txt"),
                    },
                )
                assert s3_up.status_code == 302
                assert len(s3_calls["uploads"]) == 1
                assert s3_calls["uploads"][0][0] == "mock-cloudvault-bucket"
                assert s3_calls["uploads"][0][1].startswith(f"notes/users/{ua_id}/EE/Sem6/")

                with flask_app.app_context():
                    s3_rec = FileRecord.query.filter_by(user_id=ua_id, original_filename="s3_notes.txt").first()
                    assert s3_rec is not None and s3_rec.storage_backend == "s3"
                    s3_id = s3_rec.id

                # User B cannot trigger presigned URL generation for User A's S3 file
                assert client_b.get(f"/download/{s3_id}").status_code == 403
                assert len(s3_calls["presigns"]) == 0

                # User A receives 302 presigned redirect with 60s expiry
                s3_dl = client_a.get(f"/download/{s3_id}")
                assert s3_dl.status_code == 302
                assert "X-Amz-Signature=mock" in s3_dl.headers["Location"]
                assert len(s3_calls["presigns"]) == 1 and s3_calls["presigns"][0][2] == 60

                # User A deletes S3 object
                assert client_a.post(f"/delete/{s3_id}", data={"csrf_token": csrf_a}).status_code == 302
                assert len(s3_calls["deletes"]) == 1

            # Ensure AuditLog never stores presigned URLs or signatures
            with flask_app.app_context():
                logs = AuditLog.query.all()
                assert any(l.action == "UPLOAD" for l in logs)
                assert any(l.action == "DOWNLOAD" for l in logs)
                assert any(l.action == "DELETE" for l in logs)
                for l in logs:
                    assert "X-Amz-Signature" not in (l.detail or "")
                    assert "https://" not in (l.detail or "")
            print("[PASS] Mocked S3 upload/presigned download/delete and secret-free AuditLogs verified")

            # 7. Legacy V1 admin-only namespace & dry-run migration plan
            leg_key = storage.upload("IT", "1", "legacy_v1.txt", io.BytesIO(b"legacy v1 content"))
            assert client_a.get("/legacy/files").status_code == 403
            assert client_a.get("/legacy/download/" + leg_key).status_code == 403
            assert client_adm.get("/legacy/files").status_code == 200
            with client_adm.get("/legacy/download/" + leg_key) as leg_dl:
                assert leg_dl.data == b"legacy v1 content"

            plan = build_migration_plan(owner_id=adm_id)
            assert len(plan) == 1
            assert plan[0]["source_key"] == leg_key
            assert plan[0]["target_key"].startswith(f"notes/users/{adm_id}/IT/Sem1/")
            assert (uploads_dir / leg_key).is_file()  # Dry-run never moves or deletes legacy object
            print("[PASS] Legacy admin-only namespace and non-destructive dry-run migration plan verified")
        finally:
            with flask_app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    run_storage_v2_tests()
    print("Storage V2 tests passed")
