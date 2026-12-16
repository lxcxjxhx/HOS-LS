"""Fixture: command injection patterns and a safe argument-list call."""

import os
import subprocess


def run(host, cmd):
    os.system(f"ping {host}")
    subprocess.call(cmd, shell=True)
    return subprocess.run(["ping", host])
