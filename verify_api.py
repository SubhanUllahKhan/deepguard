import requests
import json
import time
import hashlib
import os

BASE_URL = "http://127.0.0.1:5000/api"
TEST_USER = {
    "username": "test_analyst_01",
    "password": "Password123!",
    "email": "analyst01@example.com",
    "first_name": "Test",
    "last_name": "Analyst"
}

def print_step(step):
    print(f"\n=== {step} ===")

def verify_api():
    session = requests.Session()
    
    # 1. Signup
    print_step("1. Testing Signup")
    try:
        res = session.post(f"{BASE_URL}/auth/signup", json=TEST_USER)
        if res.status_code in [201, 200]:
            print("Signup Success")
        elif res.status_code == 400 and "already exists" in res.text:
            print("User already exists, proceeding to login")
        else:
            print(f"Signup Failed: {res.status_code} {res.text}")
            return
    except Exception as e:
        print(f"Connection Failed: {e}")
        return

    # 2. Login
    print_step("2. Testing Login")
    res = session.post(f"{BASE_URL}/auth/login", json={
        "username": TEST_USER["username"],
        "password": TEST_USER["password"]
    })
    
    if res.status_code != 200:
        print(f"Login Failed: {res.status_code} {res.text}")
        return
    
    data = res.json()
    token = data.get('token')
    print(f"Login Success. Token received: {token[:10]}...")
    headers = {"Authorization": f"Bearer {token}"}

    res = requests.get(f"{BASE_URL}/auth/me", headers=headers)
    if res.status_code == 200:
        print(f"Confirmed User: {res.json()['user']['username']}")
    else:
        print(f"Auth check failed: {res.status_code}")

    # 4. Upload File
    print_step("4. Testing File Upload")
    # Create dummy file
    content = b"This is a benign test file for DeepGuard verification."
    files = {'file': ('test_benign.exe', content)}
    
    res = requests.post(f"{BASE_URL}/upload", headers=headers, files=files)
    if res.status_code == 200:
        try:
             result = res.json()
             if result.get('deduplicated'):
                  print(f"Upload Success (Deduplicated). Analysis ID: {result['analysis_id']}")
             else:
                  print(f"Upload Success. Analysis ID: {result['analysis_id']}")
             analysis_id = result['analysis_id']
        except:
             # Some implementations might handle it differently
             print(f"Upload response: {res.text}")
             return
    else:
        print(f"Upload Failed: {res.status_code} {res.text}")
        return

    # 5. Check Hash (Deduplication)
    print_step("5. Testing Deduplication Check")
    file_hash = hashlib.sha256(content).hexdigest()
    res = requests.post(f"{BASE_URL}/check-hash", headers=headers, json={'hash': file_hash})
    if res.status_code == 200:
        print(f"Hash Check Response: {res.json()}")
    else:
        print(f"Hash Check Failed: {res.status_code}")

    # 6. Get Report
    print_step("6. Testing Report Retrieval")
    res = requests.get(f"{BASE_URL}/results/{analysis_id}", headers=headers)
    if res.status_code == 200:
        report = res.json()
        print(f"Report Retrieved. Filename: {report.get('filename')}, Risk Score: {report.get('risk_score')}")
    else:
        print(f"Report Retrieval Failed: {res.status_code}")

    print("\n✅ Verification Complete!")

if __name__ == "__main__":
    verify_api()
