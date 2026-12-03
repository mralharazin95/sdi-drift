import os
from flask import request

BASE = "/var/files"


def read_file():
    name = os.path.basename(request.args.get("name", ""))
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()
