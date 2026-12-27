import os
import re
from pathlib import Path
from uuid import uuid4

root = Path(__file__).parent / "uploads"
bucket = os.getenv("S3_BUCKET")
departments = ["IT", "CSE", "ECE", "EE", "ME", "CE", "Other"]
pattern = re.compile(r"notes/(" + "|".join(departments) + r")/Sem[1-8]/[a-f0-9]{32}_[a-zA-Z0-9_.-]{1,120}")

if bucket:
    import boto3
    from botocore.config import Config
    region = os.environ["AWS_REGION"]
    s3 = boto3.client(
        "s3",
        region_name=region,
        endpoint_url=f"https://s3.{region}.amazonaws.com",
        config=Config(signature_version="s3v4"),
    )
else:
    root.mkdir(exist_ok=True)

def check(key):
    if not pattern.fullmatch(key):
        raise ValueError("Invalid file or category")

def upload(dept, sem, name, stream):
    key = f"notes/{dept}/Sem{sem}/{uuid4().hex}_{name}"
    check(key)
    if bucket:
        s3.upload_fileobj(stream, bucket, key)
    else:
        path = root / key
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(stream.read())
    return key

def entries():
    if bucket:
        pages = s3.get_paginator("list_objects_v2")
        for page in pages.paginate(Bucket=bucket, Prefix="notes/"):
            for obj in page.get("Contents", []):
                yield obj["Key"], obj["Size"]
    else:
        for path in root.rglob("*"):
            if path.is_file():
                yield path.relative_to(root).as_posix(), path.stat().st_size

def files(query):
    rows = []
    for key, size in entries():
        if pattern.fullmatch(key):
            _, department, semester, filename = key.split("/")
            name = filename[33:]
            if query.casefold() in f"{department} {semester} {name}".casefold():
                rows.append((key, department, semester, name, size))
    return sorted(rows, key=lambda row: row[1:4])

def download(key):
    check(key)
    if bucket:
        return s3.generate_presigned_url("get_object", Params={
            "Bucket": bucket, "Key": key,
            "ResponseContentDisposition": 'attachment; filename="' + key.split("/")[-1][33:] + '"'
        }, ExpiresIn=60)
    return root / key

def delete(key):
    check(key)
    if bucket:
        s3.delete_object(Bucket=bucket, Key=key)
    else:
        (root / key).unlink()
