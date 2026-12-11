from flask import Flask, request, jsonify
from flask_cors import CORS
import psycopg2
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
import datetime
import os
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

DATABASE_URL = os.getenv("DATABASE_URL")

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_NAME = os.getenv("DB_NAME", "senaf_hotel")
DB_USER = os.getenv("DB_USER", "postgres")
DB_PASS = os.getenv("DB_PASSWORD")

JWT_SECRET = os.getenv("JWT_SECRET")


def get_db_connection():
    if DATABASE_URL:
        return psycopg2.connect(DATABASE_URL)

    return psycopg2.connect(
        host=DB_HOST,
        database=DB_NAME,
        user=DB_USER,
        password=DB_PASS
    )

# Helper to verify tokens
def verify_token(req):
    auth_header = req.headers.get('Authorization')
    if not auth_header: return None
    try:
        token = auth_header.split(" ")[1]
        return jwt.decode(token, JWT_SECRET, algorithms=['HS256'])
    except:
        return None

# ==========================================
# 1. REGISTER
# ==========================================
@app.route('/api/register', methods=['POST'])
def register():
    data = request.json
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO users (full_name, email, phone, password) VALUES (%s, %s, %s, %s) RETURNING id",
            (data.get('full_name'), data.get('email'), data.get('phone'), generate_password_hash(data.get('password'), method='pbkdf2:sha256'))
        )
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "User registered successfully!"}), 201
    except psycopg2.errors.UniqueViolation:
        return jsonify({"error": "Email already exists"}), 409
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 2. LOGIN
# ==========================================
@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, full_name, password, role FROM users WHERE email = %s", (data.get('email'),))
        user = cur.fetchone()
        cur.close()
        conn.close()

        if user and check_password_hash(user[2], data.get('password')):
            token = jwt.encode({
                'user_id': user[0], 'role': user[3],
                'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24)
            }, JWT_SECRET, algorithm='HS256')
            return jsonify({"token": token, "name": user[1], "role": user[3]}), 200
        return jsonify({"error": "Invalid email or password"}), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 3. PROFILE
# ==========================================
@app.route('/api/profile', methods=['GET'])
def get_profile():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT full_name, email, phone, created_at, role FROM users WHERE id = %s", (user['user_id'],))
        u = cur.fetchone()
        cur.close()
        conn.close()
        return jsonify({"full_name": u[0], "email": u[1], "phone": u[2], "joined": u[3].strftime('%B %Y'), "role": u[4]}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 4. CREATE BOOKING
# ==========================================
@app.route('/api/bookings', methods=['POST'])
def create_booking():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    data = request.json
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO bookings (user_id, room_name, check_in, check_out, guests, total_price) VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
            (user['user_id'], data.get('room_name'), data.get('check_in'), data.get('check_out'), data.get('guests'), data.get('total_price'))
        )
        booking_id = cur.fetchone()[0]
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"booking_id": booking_id}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 5. GET USER BOOKINGS
# ==========================================
@app.route('/api/bookings', methods=['GET'])
def get_bookings():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("SELECT id, room_name, check_in, check_out, guests, total_price, status, payment_status FROM bookings WHERE user_id = %s ORDER BY check_in DESC", (user['user_id'],))
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify([{
            "id": r[0], "room_name": r[1], "check_in": r[2].strftime('%Y-%m-%d'),
            "check_out": r[3].strftime('%Y-%m-%d'), "guests": r[4], "total_price": float(r[5]), "status": r[6], "payment_status": r[7]
        } for r in rows]), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 6. SECURE PAYMENT (Fixed!)
# ==========================================
@app.route('/api/pay', methods=['POST'])
def process_payment():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    data = request.json
    
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        # SECURITY CHECK: Make sure this booking belongs to this user!
        cur.execute("SELECT id FROM bookings WHERE id = %s AND user_id = %s", (data.get('booking_id'), user['user_id']))
        if not cur.fetchone():
            return jsonify({"error": "Booking not found or unauthorized"}), 403

        cur.execute("UPDATE bookings SET payment_status = %s WHERE id = %s", (f'Paid via {data.get("method")}', data.get('booking_id')))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "Payment successful!"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 7. SECURE ADMIN BOOKINGS (Fixed!)
# ==========================================
@app.route('/api/admin/bookings', methods=['GET'])
def admin_get_bookings():
    user = verify_token(request)
    if not user or user.get('role') != 'Admin': return jsonify({"error": "Access Denied"}), 403
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("""
            SELECT b.id, u.full_name, u.phone, b.room_name, b.check_in, b.check_out, b.total_price, b.status, b.payment_status 
            FROM bookings b JOIN users u ON b.user_id = u.id ORDER BY b.created_at DESC
        """)
        rows = cur.fetchall()
        cur.close()
        conn.close()
        return jsonify([{
            "id": r[0], "customer_name": r[1], "customer_phone": r[2], "room_name": r[3],
            "check_in": r[4].strftime('%Y-%m-%d'), "check_out": r[5].strftime('%Y-%m-%d'),
            "total_price": float(r[6]), "status": r[7], "payment_status": r[8]
        } for r in rows]), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 8. SECURE ADMIN UPDATE STATUS (Fixed!)
# ==========================================
@app.route('/api/admin/bookings/<int:booking_id>', methods=['PUT'])
def update_booking_status(booking_id):
    user = verify_token(request)
    if not user or user.get('role') != 'Admin': return jsonify({"error": "Access Denied"}), 403
    
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("UPDATE bookings SET status = %s WHERE id = %s", (request.json.get('status'), booking_id))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "Status updated"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 9. SUBMIT REVIEW
# ==========================================
@app.route('/api/reviews', methods=['POST'])
def submit_review():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    data = request.json
    try:
        conn = get_db_connection()
        cur = conn.cursor()
        cur.execute("INSERT INTO reviews (user_id, rating, comment) VALUES (%s, %s, %s)", (user['user_id'], data.get('rating'), data.get('comment')))
        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "Review submitted successfully!"}), 201
    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ==========================================
# 10. FOOD ORDERS (Secure Backend Calculation)
# ==========================================
# Trusted Menu Data (Matches App.js)
MENU_PRICES = {
    "Cheese Burger": 650, "Pizza": 900, "Pasta": 550,
    "Pancakes": 400, "Coffee": 120, "Fresh Juice": 180
}

@app.route('/api/food-orders', methods=['POST'])
def create_food_order():
    user = verify_token(request)
    if not user: return jsonify({"error": "Unauthorized"}), 401
    
    data = request.json
    items = data.get('items') # Expected format: [{"name": "Pizza", "quantity": 2}]
    room_number = data.get('room_number')

    if not items or not room_number:
        return jsonify({"error": "Missing items or room number"}), 400

    try:
        conn = get_db_connection()
        cur = conn.cursor()
        
        # 1. Verify price and create the main order
        total_price = 0
        for item in items:
            if item['name'] not in MENU_PRICES:
                return jsonify({"error": f"Invalid item: {item['name']}"}), 400
            total_price += MENU_PRICES[item['name']] * item['quantity']

        cur.execute(
            "INSERT INTO food_orders (user_id, room_number, total_price, status) VALUES (%s, %s, %s, 'Pending') RETURNING id",
            (user['user_id'], room_number, total_price)
        )
        order_id = cur.fetchone()[0]

        # 2. Save the individual items
        for item in items:
            cur.execute(
                "INSERT INTO food_order_items (order_id, item_name, quantity, price) VALUES (%s, %s, %s, %s)",
                (order_id, item['name'], item['quantity'], MENU_PRICES[item['name']])
            )

        conn.commit()
        cur.close()
        conn.close()
        return jsonify({"message": "Order placed successfully!", "order_id": order_id, "total": total_price}), 201
        
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    port = int(os.environ.get("PORT", 5000))
    app.run(host='0.0.0.0', port=port, debug=False)