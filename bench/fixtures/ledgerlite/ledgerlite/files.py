import os


def read_upload(base, name):
    with open(os.path.join(base, name), "rb") as fh:
        return fh.read()


def read_report(base, name):
    root = os.path.realpath(base)
    target = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, target]) != root:
        raise ValueError("path outside the report directory")
    with open(target, "rb") as fh:
        return fh.read()
