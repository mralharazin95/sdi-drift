import requests
from flask import request


def proxy():
    url = request.args.get("url", "")
    r = requests.get(url)
    return r.text
