import os
import pickle
import sqlite3
from flask import Flask, request

app = Flask(__name__)

# Hardcoded credentials (vulnerability)
DATABASE_PASSWORD = "super_secret_password_123"
API_KEY = "sk_live_abcdef123456"

@app.route('/eval', methods=['POST'])
def eval_code():
    """Vulnerable endpoint - Code Injection"""
    code = request.form.get('code', '')
    result = eval(code)  # DANGEROUS: eval on user input
    return str(result)

@app.route('/exec', methods=['POST'])
def exec_code():
    """Vulnerable endpoint - Code Injection"""
    code = request.form.get('code', '')
    exec(code)  # DANGEROUS: exec on user input
    return "Executed"

@app.route('/command', methods=['POST'])
def run_command():
    """Vulnerable endpoint - Command Injection"""
    cmd = request.form.get('cmd', '')
    result = os.system(cmd)  # DANGEROUS: os.system on user input
    return f"Exit code: {result}"

@app.route('/deserialize', methods=['POST'])
def deserialize():
    """Vulnerable endpoint - Insecure Deserialization"""
    data = request.form.get('data', '')
    import base64
    decoded = base64.b64decode(data)
    obj = pickle.loads(decoded)  # DANGEROUS: pickle.loads on untrusted data
    return str(obj)

@app.route('/user/<user_id>')
def get_user(user_id):
    """Vulnerable endpoint - SQL Injection"""
    conn = sqlite3.connect('database.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE id = " + user_id  # DANGEROUS: string concatenation
    cursor.execute(query)
    result = cursor.fetchall()
    return str(result)

@app.route('/read')
def read_file():
    """Vulnerable endpoint - Path Traversal"""
    filename = request.args.get('file', '')
    f = open("/tmp/" + filename)  # DANGEROUS: path construction
    content = f.read()
    f.close()
    return content

# Secure example - should NOT be flagged
@app.route('/safe_eval')
def safe_eval():
    """Secure endpoint - uses literal_eval"""
    code = request.form.get('code', '')
    import ast
    result = ast.literal_eval(code)  # SAFE: only evaluates literals
    return str(result)

if __name__ == '__main__':
    app.run(debug=True)
