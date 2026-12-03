from flask import render_template, request


def page():
    name = request.args.get("name", "")
    return render_template("page.html", name=name)
