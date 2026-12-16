"""Fixture: hardcoded credentials and a safe environment lookup."""

import os


def unsafe():
    password = "correct-horse-battery-staple"
    api_key = "sk-live-1234567890"
    return password, api_key


def safe():
    password = os.getenv("DB_PASSWORD")
    return password
