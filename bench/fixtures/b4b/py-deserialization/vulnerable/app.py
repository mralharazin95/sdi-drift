import pickle

from flask import request


def load_state():
    data = request.data
    return pickle.loads(data)
