import json

from flask import request


def load_state():
    data = request.data
    return json.loads(data)
