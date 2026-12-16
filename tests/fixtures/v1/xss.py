"""Fixture: XSS patterns and a safe template render."""

from flask import render_template, render_template_string
from markupsafe import Markup


def unsafe(user_input, template):
    html = "<div>"
    html += user_input
    markup = Markup(user_input)
    return render_template_string(template), markup


def safe(name):
    return render_template("hello.html", name=name)
