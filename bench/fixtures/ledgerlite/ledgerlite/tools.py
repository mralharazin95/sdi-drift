import subprocess


def ping_host(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True).returncode


def list_dir(path):
    return subprocess.run(["ls", "--", path], capture_output=True, text=True).stdout
