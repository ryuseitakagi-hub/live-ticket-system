from flask import Flask, render_template, jsonify, request, session, redirect, url_for
import mysql.connector
from mysql.connector import Error
import html  # XSS対策用
import os

app = Flask(__name__)
app.secret_key = 'your_secret_key_2026_final'

ADMIN_SECRET_KEY = 'ryusei3223' 

db_config = {
    'host': 'localhost',
    'user': 'root',
    'password': '', 
    'database': 'live_ticket_db'
}

def get_db_connection():
    try:
        return mysql.connector.connect(**db_config)
    except Error as e:
        print(f"DB接続エラー: {e}")
        return None

@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response

# ユーザーが一人もいないかチェックする（初回登録用）
def get_user_count():
    conn = get_db_connection()
    if not conn: return 0
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    count = cursor.fetchone()[0]
    cursor.close()
    conn.close()
    return count

@app.route('/login', methods=['GET', 'POST'])
def login():
    user_count = get_user_count()
    is_first_time = (user_count == 0)

    if request.method == 'POST':
        entered_id = request.form.get('user_id')
        entered_pw = request.form.get('password')
        
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        if is_first_time:
            # 初回：入力されたIDとパスワードを登録
            cursor.execute("INSERT INTO users (username, password) VALUES (%s, %s)", (entered_id, entered_pw))
            conn.commit()
            session['is_logged_in'] = True
            session['username'] = entered_id
            cursor.close()
            conn.close()
            return redirect(url_for('index'))
        else:
            # 2回目以降：IDとパスワードの両方を照合
            cursor.execute("SELECT * FROM users WHERE username = %s AND password = %s", (entered_id, entered_pw))
            user = cursor.fetchone()
            cursor.close()
            conn.close()
            
            if user:
                session['is_logged_in'] = True
                session['username'] = user['username']
                return redirect(url_for('index'))
            return '<script>alert("IDまたはパスワードが違います"); window.location.href="/login";</script>'

    title = "アカウント初期設定" if is_first_time else "ログイン"
    desc = "最初のユーザーを作成してください。" if is_first_time else "ユーザーIDとパスワードを入力してください"
    btn_text = "登録してログイン" if is_first_time else "ログイン"

    return f'''
    <body style="font-family:sans-serif; background:#f0f2f5; display:flex; justify-content:center; align-items:center; height:100vh;">
        <div style="background:#fff; padding:40px; border-radius:12px; text-align:center; box-shadow:0 4px 12px rgba(0,0,0,0.1); width:320px;">
            <h2>{title}</h2><p style="font-size:0.9rem; color:#666;">{desc}</p>
            <form method="post">
                <input type="text" name="user_id" placeholder="ユーザーID" required style="width:100%; padding:12px; margin-bottom:10px; border:1px solid #ddd; border-radius:6px; box-sizing:border-box;">
                <input type="password" name="password" placeholder="パスワード" required style="width:100%; padding:12px; margin-bottom:15px; border:1px solid #ddd; border-radius:6px; box-sizing:border-box;">
                <input type="submit" value="{btn_text}" style="width:100%; padding:12px; background:#0866ff; color:#fff; border:none; border-radius:6px; font-weight:bold; cursor:pointer;">
            </form>
        </div>
    </body>
    '''

# --- 以降のコード（admin_auth, index, logout, APIなど）は一切変更なし ---

@app.route('/admin/auth', methods=['GET', 'POST'])
def admin_auth():
    if not session.get('is_logged_in'):
        return redirect(url_for('login'))

    if request.method == 'POST':
        entered_pw = request.form.get('admin_pw')
        if entered_pw == ADMIN_SECRET_KEY:
            session['is_admin_authenticated'] = True
            return redirect(url_for('admin_reservations'))
        else:
            return '<script>alert("管理者専用パスワードが違います"); window.location.href="/admin/auth";</script>'

    return f'''
    <body style="font-family:sans-serif; background:#343a40; display:flex; justify-content:center; align-items:center; height:100vh; color:#fff;">
        <div style="background:#fff; color:#333; padding:40px; border-radius:12px; text-align:center; width:320px;">
            <h2 style="color:#d9534f;">管理者認証</h2>
            <p style="font-size:0.9rem;">管理者専用パスワードを入力</p>
            <form method="post">
                <input type="password" name="admin_pw" required style="width:100%; padding:12px; margin-bottom:15px; border:1px solid #ddd; border-radius:6px; box-sizing:border-box;">
                <input type="submit" value="認証して表示" style="width:100%; padding:12px; background:#d9534f; color:#fff; border:none; border-radius:6px; font-weight:bold; cursor:pointer;">
            </form>
            <br><a href="/" style="color:#666; text-decoration:none; font-size:0.8rem;">キャンセル</a>
        </div>
    </body>
    '''

@app.route('/')
def index():
    if not session.get('is_logged_in'): return redirect(url_for('login'))
    return render_template('index.html')

@app.route('/ticket/<int:ticket_id>')
def ticket_detail(ticket_id):
    if not session.get('is_logged_in'): return redirect(url_for('login'))
    return render_template('detail.html', ticket_id=ticket_id)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/admin/reservations')
def admin_reservations():
    if not session.get('is_logged_in') or not session.get('is_admin_authenticated'):
        return redirect(url_for('admin_auth'))
    
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    query = "SELECT r.id, t.event_name, r.user_name, r.created_at FROM reservations r JOIN tickets t ON r.ticket_id = t.id ORDER BY r.id DESC"
    cursor.execute(query)
    reservations = cursor.fetchall()
    cursor.close()
    conn.close()

    rows = ""
    for res in reservations:
        safe_name = html.escape(str(res['user_name']))
        safe_event = html.escape(str(res['event_name']))
        rows += f"<tr><td>{res['id']}</td><td>{safe_event}</td><td>{safe_name}</td><td>{res['created_at']}</td></tr>"

    return f'''
    <body style="font-family:sans-serif; padding:30px; background:#f8f9fa;">
        <div style="max-width:900px; margin:auto; background:white; padding:20px; border-radius:10px; box-shadow:0 2px 10px rgba(0,0,0,0.1);">
            <a href="/" style="color:#007bff; text-decoration:none;">← 一般画面へ戻る</a>
            <h1>予約者一覧（管理者モード）</h1>
            <table border="1" style="width:100%; border-collapse:collapse; margin-top:20px;">
                <tr style="background:#d9534f; color:white;"><th>ID</th><th>イベント名</th><th>予約者名</th><th>予約日時</th></tr>
                {rows}
            </table>
        </div>
    </body>
    '''

@app.route('/api/tickets')
def get_tickets():
    if not session.get('is_logged_in'): return jsonify({"error": "Unauthorized"}), 401
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM tickets")
    res = cursor.fetchall()
    cursor.close()
    conn.close()
    return jsonify(res)

@app.route('/api/tickets/<int:ticket_id>')
def get_ticket_single(ticket_id):
    if not session.get('is_logged_in'): return jsonify({"error": "Unauthorized"}), 401
    conn = get_db_connection()
    cursor = conn.cursor(dictionary=True)
    cursor.execute("SELECT * FROM tickets WHERE id = %s", (ticket_id,))
    res = cursor.fetchone()
    cursor.close()
    conn.close()
    return jsonify(res)

@app.route('/api/reserve', methods=['POST'])
def reserve_ticket():
    if not session.get('is_logged_in'): return jsonify({"success": False}), 401
    
    if not request.referrer or request.host not in request.referrer:
        return jsonify({"success": False, "message": "Invalid Source"}), 403

    data = request.json
    conn = get_db_connection()
    cursor = conn.cursor()
    success = False
    try:
        cursor.execute("UPDATE tickets SET stock = stock - 1 WHERE id = %s AND stock > 0", (data.get('id'),))
        if cursor.rowcount > 0:
            cursor.execute("INSERT INTO reservations (ticket_id, user_name) VALUES (%s, %s)", (data.get('id'), data.get('user_name')))
            conn.commit()
            success = True
    except:
        conn.rollback()
    finally:
        cursor.close()
        conn.close()
    return jsonify({"success": success})

if __name__ == '__main__':
    app.run(debug=True)