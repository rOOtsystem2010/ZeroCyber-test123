#!/usr/bin/env python3
"""
Test project with real vulnerabilities - simulating pymetasploit3 style
"""

import os
import subprocess
import pickle
import json
from flask import Flask, request

app = Flask(__name__)

# Hardcoded credentials
API_KEY = "sk_live_1234567890abcdef"
SECRET_TOKEN = "secret_token_vulnerable_123"

@app.route('/eval')
def eval_endpoint():
    """Code Injection - eval on user input"""
    code = request.args.get('code', '')
    result = eval(code)  # VULNERABLE
    return str(result)

@app.route('/exec')
def exec_endpoint():
    """Code Injection - exec on user input"""
    code = request.args.get('code', '')
    exec(code)  # VULNERABLE
    return "Executed"

@app.route('/cmd')
def cmd_endpoint():
    """Command Injection - os.system"""
    cmd = request.args.get('cmd', '')
    result = os.system(cmd)  # VULNERABLE
    return str(result)

@app.route('/deserialize')
def deserialize_endpoint():
    """Insecure Deserialization - pickle"""
    data = request.args.get('data', '')
    import base64
    decoded = base64.b64decode(data)
    obj = pickle.loads(decoded)  # VULNERABLE
    return str(obj)

@app.route('/sql')
def sql_endpoint():
    """SQL Injection - string concatenation"""
    user_id = request.args.get('id', '')
    # Simulating SQL query
    query = "SELECT * FROM users WHERE id = " + user_id  # VULNERABLE
    # In real code: cursor.execute(query)
    return f"Query: {query}"

@app.route('/read')
def read_file():
    """Path Traversal - open with user input"""
    filename = request.args.get('file', '')
    f = open("/var/www/" + filename)  # VULNERABLE
    content = f.read()
    f.close()
    return content

@app.route('/subprocess')
def subprocess_endpoint():
    """Command Injection - subprocess with shell=True"""
    cmd = request.args.get('cmd', '')
    result = subprocess.run(cmd, shell=True, capture_output=True)  # VULNERABLE
    return str(result.stdout)

if __name__ == '__main__':
    app.run(debug=True)
