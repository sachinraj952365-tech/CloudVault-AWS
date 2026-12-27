import secrets
from flask import Flask, request, render_template, redirect, send_file, abort
from werkzeug.utils import secure_filename
import storage

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=5*1024*1024, TRUSTED_HOSTS=["127.0.0.1", "localhost"])
token = secrets.token_hex(32)

@app.before_request
def protect_forms():
    if request.method == "POST" and request.form.get("token") != token:
        abort(403)

@app.get("/")
def index():
    q = request.args.get("q", "").strip()
    rows = storage.files(q)
    return render_template("index.html", rows=rows, q=q, total=sum(r[4] for r in rows),
                           token=token, departments=storage.departments,
                           mode="AWS S3" if storage.bucket else "Local disk")

@app.post("/upload")
def upload():
    item = request.files["file"]
    name = secure_filename(item.filename or "")
    if not name.lower().endswith((".txt", ".pdf", ".png", ".jpg", ".jpeg")):
        abort(400, "Choose a TXT, PDF, PNG or JPG file.")
    storage.upload(request.form["department"], request.form["semester"], name, item.stream)
    return redirect("/")

@app.get("/download/<path:key>")
def download(key):
    target = storage.download(key)
    if storage.bucket:
        return redirect(target)
    return send_file(target, as_attachment=True, download_name=target.name[33:])

@app.post("/delete/<path:key>")
def delete(key):
    storage.delete(key)
    return redirect("/")

@app.errorhandler(ValueError)
def invalid(error):
    return "Invalid category or filename. Use a short filename.", 400

if __name__ == "__main__":
    app.run(host="127.0.0.1")
