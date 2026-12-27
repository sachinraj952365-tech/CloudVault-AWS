import io, os, tempfile
from pathlib import Path
os.environ.pop("S3_BUCKET", None)
import app, storage
with tempfile.TemporaryDirectory() as tmp:
    storage.root = Path(tmp)
    client = app.app.test_client()
    assert client.get("/").status_code == 200
    assert client.post("/upload").status_code == 403
    for i in range(2):
        result = client.post("/upload", data=dict(token=app.token,department="IT",semester="5",file=(io.BytesIO(b"hello"),"Cloud.txt")))
        assert result.status_code == 302
    assert len(storage.files("cloud")) == 2
    assert b"Cloud.txt" in client.get("/?q=Sem5").data
    assert b"Cloud.txt" not in client.get("/?q=Sem6").data
    key = storage.files("IT")[0][0]
    with client.get("/download/"+key) as response:
        assert response.data == b"hello"
    assert client.post("/delete/"+key,data=dict(token=app.token)).status_code == 302
    assert len(storage.files("")) == 1
    print("Local demo passed")
