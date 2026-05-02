"""Test file for v5.0 safe pattern detection"""

import ast
import json
import os
import subprocess

# These should be SAFE (whitelisted builtins)
value1 = ast.literal_eval("{'a': 1}")
value2 = json.loads('{"key": "value"}')
value3 = int("42")
value4 = str(123)

# These should be DETECTED (tainted external input)
def vulnerable_eval():
    user_input = input("Enter code: ")
    result = eval(user_input)  # Should be detected - EXTERNAL source

# These should be IGNORED (internal/hardcoded)
def safe_eval():
    code = "1 + 1"  # Constant
    result = eval(code)  # Should NOT be detected - no tainted data

# These should be DETECTED (request.args)
from flask import request

def vulnerable_cmd():
    cmd = request.args.get('cmd')
    os.system(cmd)  # Should be detected - EXTERNAL source

# Library-specific safe functions (dask-like)
def execute_graph():
    # Internal computation
    pass

def safe_internal():
    execute_graph()  # Should be SAFE - library whitelist
