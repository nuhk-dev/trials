import os
import subprocess

os.makedirs(".scratch/old", exist_ok=True)
blob = subprocess.run(
    ["git", "show", "HEAD:rtsp-py/app.py"], capture_output=True, check=True
).stdout
open(".scratch/old/app.py", "wb").write(blob)
print("wrote", len(blob), "bytes")
