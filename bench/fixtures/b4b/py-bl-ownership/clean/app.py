from flask import Flask, g, request

from .db import db

app = Flask(__name__)


@app.route('/order')
def get_order():
    order_id = request.args.get("order_id")
    order = db.get(order_id)
    if not is_owner(order, g.user_id):
        return None
    return order
