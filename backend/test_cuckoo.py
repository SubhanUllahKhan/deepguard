"""Quick diagnostic for Cuckoo file submission"""
import requests
import time
import os

API = "http://192.168.79.128:8090"
TEST_FILE = "static/uploads/eb8112ca66193f449725208b9d9c1fb31d21d44424047c6bc7137a87ed60a92f.exe"

# Test 1: Status check (already known to work)
print("=== Test 1: Status Check ===")
try:
    r = requests.get(f"{API}/cuckoo/status", timeout=10)
    print(f"Status: {r.status_code}")
    print(f"Version: {r.json().get('version')}")
except Exception as e:
    print(f"FAILED: {e}")

# Test 2: Submit with NO headers (like your manual test)
print("\n=== Test 2: File Submit (NO auth header) ===")
try:
    start = time.time()
    with open(TEST_FILE, 'rb') as f:
        r = requests.post(f"{API}/tasks/create/file", files={'file': f}, timeout=180)
    elapsed = time.time() - start
    print(f"Status: {r.status_code} (took {elapsed:.1f}s)")
    print(f"Response: {r.text}")
except Exception as e:
    elapsed = time.time() - start
    print(f"FAILED after {elapsed:.1f}s: {type(e).__name__}: {e}")

# Test 3: Submit WITH empty Bearer header
print("\n=== Test 3: File Submit (empty Bearer header) ===")
try:
    start = time.time()
    with open(TEST_FILE, 'rb') as f:
        r = requests.post(f"{API}/tasks/create/file", 
                         headers={'Authorization': 'Bearer '}, 
                         files={'file': f}, timeout=180)
    elapsed = time.time() - start
    print(f"Status: {r.status_code} (took {elapsed:.1f}s)")
    print(f"Response: {r.text}")
except Exception as e:
    elapsed = time.time() - start
    print(f"FAILED after {elapsed:.1f}s: {type(e).__name__}: {e}")

# Test 4: Check what our CuckooClient actually does
print("\n=== Test 4: CuckooClient actual behavior ===")
from analysis.cuckoo_client import CuckooClient
c = CuckooClient()
print(f"API URL: {c.api_url}")
print(f"Headers: {c.headers}")
print(f"Mock mode: {c.mock}")
print(f"Submitting file...")
start = time.time()
result = c.submit_file(os.path.abspath(TEST_FILE))
elapsed = time.time() - start
print(f"Result ({elapsed:.1f}s): {result}")
