import os
import shutil
from datetime import datetime

class ZeroCyberManager:
    def __init__(self, root_path):
        self.root_path = root_path
        self.log_file = os.path.join(root_path, "logs", "session.log")
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        self.log_action("--- Zero-Manager Engine Active ---")

    def log_action(self, message):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with open(self.log_file, "a", encoding="utf-8") as f:
            f.write(f"[{timestamp}] {message}\n")
        print(f"[*] {message}")

    def run_health_check(self):
        self.log_action("Starting Health Check...")
        essentials = ['app.py', 'requirements.txt', 'zero_manager.py']
        for item in essentials:
            status = "FOUND" if os.path.exists(os.path.join(self.root_path, item)) else "MISSING"
            self.log_action(f"File {item}: {status}")

if __name__ == "__main__":
    TARGET = r"F:\ZeroCyber_Lab\ZeroCyber-HF-Space"
    mgr = ZeroCyberManager(TARGET)
    mgr.run_health_check()
