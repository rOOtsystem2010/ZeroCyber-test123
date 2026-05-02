"""Sample vulnerable code for v5.0 testing"""
import os
from flask import request

# Should be detected: eval with user input
def bad_eval():
    user_input = input("Enter code: ")
    result = eval(user_input)

# Should be detected: os.system with request args
def bad_cmd():
    cmd = request.args.get('cmd')
    os.system(cmd)

# Should NOT be detected: eval with constant
def safe_eval():
    code = "1 + 1"
    result = eval(code)

# Should NOT be detected: ast.literal_eval (whitelisted)
def builtin_safe():
    value = ast.literal_eval("{'a': 1}")
