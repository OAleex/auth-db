from flask import Flask, request, jsonify
import psycopg2
from datetime import datetime, timedelta
import redis
import secrets
from cryptography.fernet import Fernet
import bcrypt

app = Flask(__name__)

conn_string = "host=localhost dbname=auth_db user=postgres password=root"
redis_client = redis.Redis(host='localhost', port=6379, db=0, decode_responses=True)
cipher = Fernet(b'2wvK8jN5mQ3pR6tY9zA2cD5fH8kL1nP4sV7xB0eG3iM=')

def encrypt_token(user_id, email):
    data = f"{user_id}:{email}:{secrets.token_urlsafe(16)}"
    return cipher.encrypt(data.encode()).decode()

def check_rate_limit(ip):
    blocked_key = f"blocked:{ip}"
    
    if redis_client.exists(blocked_key):
        ttl = redis_client.ttl(blocked_key) // 60
        return False, f'Bloqueado por mais {ttl} minutos'
    
    attempt_key = f"attempts:{ip}"
    attempts = redis_client.incr(attempt_key)
    redis_client.expire(attempt_key, 900)
    
    if attempts > 3:
        redis_client.setex(blocked_key, 600, 1)
        return False, 'Bloqueado por 10 minutos'
    
    return True, None

def check_throttle_me(token):
    key = f"throttle:{token}"
    now = datetime.now().timestamp()
    
    redis_client.zremrangebyscore(key, 0, now - 60)
    
    if redis_client.zcard(key) >= 10:
        return False, 'Limite de 10 req/min excedido'
    
    redis_client.zadd(key, {now: now})
    redis_client.expire(key, 60)
    return True, None

@app.route('/api/v1/auth/signup', methods=['POST'])
def signup():
    data = request.json
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    
    c.execute("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, email TEXT, doc_number TEXT, password TEXT, username TEXT, full_name TEXT, loggedin BOOLEAN DEFAULT FALSE, created_at TEXT, updated_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS tokens (id SERIAL PRIMARY KEY, id_user INT, token TEXT, created_at TEXT)")
    
    c.execute(f"INSERT INTO users (email, doc_number, password, username, full_name, created_at) VALUES ('{data['email']}', '{data['doc_number']}', '{data['password']}', '{data['username']}', '{data['full_name']}', '{datetime.now()}') RETURNING id")
    user_id = c.fetchone()[0]
    
    token = encrypt_token(user_id, data['email'])
    
    c.execute(f"INSERT INTO tokens (id_user, token, created_at) VALUES ({user_id}, '{token}', '{datetime.now()}')")
    c.execute(f"UPDATE users SET loggedin = TRUE WHERE id = {user_id}")
    conn.commit()
    conn.close()
    
    return jsonify({'token': token}), 201


@app.route('/api/v1/auth/login', methods=['POST'])
def login():
    ip = request.remote_addr

    allowed, message = check_rate_limit(ip)
    if not allowed:
        return jsonify({'error': message}), 429

    data = request.json or {}
    login_email = data.get('login')
    password = data.get('password')
    if not login_email or not password:
        return jsonify({'error': 'Campos obrigatorios faltando'}), 400

    conn = psycopg2.connect(conn_string)
    c = conn.cursor()

    c.execute("SELECT id, password FROM users WHERE email = %s", (login_email,))
    row = c.fetchone()

    if not row:
        conn.close()
        return jsonify({'error': 'Credenciais invalidas'}), 401

    user_id, stored_password = row[0], row[1] or ''

    is_valid = False
    try:
        if stored_password.startswith("$2"):
            is_valid = bcrypt.checkpw(password.encode('utf-8'), stored_password.encode('utf-8'))
        else:
            is_valid = (stored_password == password)
    except Exception:
        is_valid = False

    if not is_valid:
        conn.close()
        return jsonify({'error': 'Credenciais invalidas'}), 401

    c.execute("SELECT token FROM tokens WHERE id_user = %s", (user_id,))
    row = c.fetchone()
    if row:
        token = row[0]
    else:
        token = encrypt_token(user_id, login_email)
        c.execute("INSERT INTO tokens (id_user, token, created_at) VALUES (%s, %s, %s)", (user_id, token, str(datetime.now())))
        c.execute("UPDATE users SET loggedin = TRUE WHERE id = %s", (user_id,))
        conn.commit()

    conn.close()

    redis_client.delete(f"attempts:{ip}", f"blocked:{ip}")

    return jsonify({'token': token}), 200

@app.route('/api/v1/auth/me', methods=['GET'])
def get_user():
    token = request.headers.get('Authorization', '').replace('SDWork ', '').strip()
    
    allowed, message = check_throttle_me(token)
    if not allowed:
        return jsonify({'error': message}), 429
    
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute(f"SELECT u.id, u.email, u.doc_number, u.username, u.full_name, u.loggedin, u.created_at, u.updated_at FROM users u JOIN tokens t ON u.id = t.id_user WHERE t.token = '{token}'")
    user = c.fetchone()
    conn.close()

    if not user:
        return jsonify({'error': 'Token invalido'}), 400
    
    return jsonify({'id': user[0],'email': user[1],'doc_number': user[2],'username': user[3],'full_name': user[4],'loggedin': user[5],'created_at': user[6],'updated_at': user[7]}), 200

@app.route('/api/v1/auth/recuperar-senha', methods=['POST'])
def recuperar_senha():
    data = request.json
    
    if not data.get('document') or not data.get('email') or not data.get('new_password'):
        return jsonify({'error': 'Campos obrigatorios faltando'}), 400
    
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute(f"SELECT id FROM users WHERE doc_number = '{data['document']}' AND email = '{data['email']}'")
    user = c.fetchone()

    if not user:
        conn.close()
        return jsonify({'error': 'Dados nao encontrados'}), 404
    
    c.execute(f"UPDATE users SET password = '{data['new_password']}' WHERE id = {user[0]}")
    c.execute(f"SELECT token FROM tokens WHERE id_user = {user[0]}")
    token = c.fetchone()[0]
    conn.commit()
    conn.close()

    return jsonify({'token': token}), 200

@app.route('/api/v1/auth/logout', methods=['POST'])
def logout():
    token = request.headers.get('Authorization', '').replace('SDWork ', '').strip()
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute(f"SELECT id_user FROM tokens WHERE token = '{token}'")
    user = c.fetchone()

    if not user:
        conn.close()
        return jsonify({'error': 'Token nao existe'}), 400   
    
    c.execute(f"UPDATE users SET loggedin = FALSE WHERE id = {user[0]}")
    conn.commit()
    conn.close()  
    
    return jsonify({'message': 'Logout realizado'}), 200

@app.route('/api/v1/auth/request-password-reset', methods=['POST'])
def request_password_reset():
    data = request.json or {}
    email = data.get('email')
    document = data.get('document')

    generic_response = jsonify({'message': 'Se os dados existirem, enviaremos instruções.'}), 200

    if not email or not document:
        return generic_response

    try:
        conn = psycopg2.connect(conn_string)
        c = conn.cursor()
        c.execute("SELECT id FROM users WHERE email = %s AND doc_number = %s", (email, document))
        row = c.fetchone()

        if not row:
            conn.close()
            return generic_response

        user_id = row[0]
        reset_token = secrets.token_urlsafe(32)
        redis_client.setex(f"pwdreset:{reset_token}", 900, user_id)

        conn.close()

        if app.debug:
            return jsonify({'message': 'Se os dados existirem, enviaremos instruções.', 'debug_reset_token': reset_token}), 200

        return generic_response
    
    except Exception:

        return generic_response
    

@app.route('/api/v1/auth/confirm-password-reset', methods=['POST'])
def confirm_password_reset():
    data = request.json or {}
    reset_token = data.get('reset_token')
    new_password = data.get('new_password')

    if not reset_token or not new_password:
        return jsonify({'error': 'Campos obrigatorios faltando'}), 400

    if len(new_password) < 8:
        return jsonify({'error': 'Senha deve ter pelo menos 8 caracteres'}), 400

    user_id = redis_client.get(f"pwdreset:{reset_token}")
    if not user_id:
        return jsonify({'error': 'Token invalido ou expirado'}), 400

    hashed = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

    conn = psycopg2.connect(conn_string)
    c = conn.cursor()

    c.execute("UPDATE users SET password = %s, updated_at = %s WHERE id = %s", (hashed, str(datetime.now()), user_id))
    c.execute("DELETE FROM tokens WHERE id_user = %s", (user_id,))
    c.execute("UPDATE users SET loggedin = FALSE WHERE id = %s", (user_id,))
    conn.commit()
    conn.close()

    redis_client.delete(f"pwdreset:{reset_token}")

    return jsonify({'message': 'Senha atualizada com sucesso. Faça login novamente.'}), 200

if __name__ == '__main__':
    print("Rodando na porta 5000")
    app.run(debug=True, port=5000)