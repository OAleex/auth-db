from flask import Flask, request, jsonify
import psycopg2
from datetime import datetime, timedelta

app = Flask(__name__)

conn_string = "host=localhost dbname=auth_db user=postgres password=root"


login_attempts = {}

def check_rate_limit(ip):
    now = datetime.now()
    
    if ip in login_attempts:
        attempts = login_attempts[ip]['count']
        blocked_until = login_attempts[ip]['blocked_until']
        
        if blocked_until and now < blocked_until:
            time_left = (blocked_until - now).seconds // 60
            return False, f'Muitas tentativas. Bloqueado por mais {time_left} minutos'
        
        if blocked_until and now >= blocked_until:
            login_attempts[ip] = {'count': 0, 'blocked_until': None}
            return True, None
        
        if attempts >= 3:
            login_attempts[ip]['blocked_until'] = now + timedelta(minutes=10)
            return False, 'Muitas tentativas. Bloqueado por 10 minutos'
    
    return True, None

def register_attempt(ip, success):
    now = datetime.now()
    
    if ip not in login_attempts:
        login_attempts[ip] = {'count': 0, 'blocked_until': None}
    if success:
        login_attempts[ip] = {'count': 0, 'blocked_until': None}
    else:
        login_attempts[ip]['count'] += 1

@app.route('/api/v1/auth/signup', methods=['POST'])
def signup():
    data = request.json
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, email TEXT, doc_number TEXT, password TEXT, username TEXT, full_name TEXT, loggedin BOOLEAN DEFAULT FALSE, created_at TEXT, updated_at TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS tokens (id SERIAL PRIMARY KEY, id_user INT, token TEXT, created_at TEXT)")
    token = data['email']
    c.execute(f"INSERT INTO users (email, doc_number, password, username, full_name, created_at) VALUES ('{data['email']}', '{data['doc_number']}', '{data['password']}', '{data['username']}', '{data['full_name']}', '{datetime.now()}') RETURNING id")
    user_id = c.fetchone()[0]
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
    
    data = request.json
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute(f"SELECT id FROM users WHERE email = '{data['login']}' AND password = '{data['password']}'")
    user = c.fetchone()
    
    if not user:
        conn.close()
        register_attempt(ip, False)
        return jsonify({'error': 'nao eh esse usuario, nao!'}), 401
    
    c.execute(f"SELECT token FROM tokens WHERE id_user = {user[0]}")
    token = c.fetchone()[0]
    conn.close()
    
    register_attempt(ip, True)
    
    return jsonify({'token': token}), 200

@app.route('/api/v1/auth/me', methods=['GET'])
def get_user():
    token = request.headers.get('Authorization', '').replace('SDWork ', '').strip() 
    conn = psycopg2.connect(conn_string)
    c = conn.cursor()
    c.execute(f"SELECT u.id, u.email, u.doc_number, u.username, u.full_name, u.loggedin, u.created_at, u.updated_at FROM users u JOIN tokens t ON u.id = t.id_user WHERE t.token = '{token}'")
    user = c.fetchone()
    conn.close()

    if not user:
        return jsonify({'error': 'Token ruim'}), 400
    
    return jsonify({
        'id': user[0],'email': user[1],'doc_number': user[2],'username': user[3],'full_name': user[4],'loggedin': user[5],'created_at': user[6],'updated_at': user[7]}), 200


@app.route('/api/v1/auth/recuperar-senha', methods=['POST'])
def recuperar_senha():
    data = request.json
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

if __name__ == '__main__':
    print("Rodando na porta 5000")
    app.run(debug=True, port=5000)