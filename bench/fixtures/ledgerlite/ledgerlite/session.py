import json
import pickle


def load_state(blob):
    return pickle.loads(blob)


def load_settings(text):
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("settings must be an object")
    return data
