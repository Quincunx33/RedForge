"""Sample service used to exercise source audit. It is never started by RedForge."""

import os
import pickle
import subprocess

import yaml
from flask import request


def lookup(cursor):
    uid = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {uid}"
    cursor.execute(query)
    os.system(request.args.get("cmd"))
    subprocess.run(request.args.get("cmd"), shell=True)
    pickle.loads(request.data)
    yaml.load(request.data)
    return "ok"


def benign(cursor):
    cursor.execute("SELECT 1")
