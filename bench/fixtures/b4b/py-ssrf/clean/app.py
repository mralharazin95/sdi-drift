import requests

ALLOWED = "https://api.example.com/feed"


def proxy():
    r = requests.get(ALLOWED)
    return r.text
