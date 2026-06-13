import requests
import json
import uuid

# 1. First let's login to get a token
session = requests.Session()
login_res = session.post('http://127.0.0.1:5000/api/auth/login', json={
    'username': 'admin',
    'password': 'password123'
})
if login_res.status_code != 200:
    print("Login failed:", login_res.text)
    # try testuser
    login_res = session.post('http://127.0.0.1:5000/api/auth/login', json={
        'username': 'testuser',
        'password': 'password123'
    })
    if login_res.status_code != 200:
        print("Login failed again:", login_res.text)
        exit(1)

token = login_res.json().get('token')
headers = {'Authorization': f'Bearer {token}'}

# 2. Get history to find an analysis ID
history_res = session.get('http://127.0.0.1:5000/api/history', headers=headers)
if history_res.status_code != 200:
    print("History failed:", history_res.text)
    exit(1)

analyses = history_res.json().get('data', [])
if not analyses:
    print("No analyses found")
    exit(1)

first_analysis_id = analyses[0]['_id']
print(f"Testing quarantine for analysis ID: {first_analysis_id}")

# 3. Call quarantine endpoint
quarantine_res = session.post(f'http://127.0.0.1:5000/api/quarantine/{first_analysis_id}', headers=headers)
print("Quarantine Response Code:", quarantine_res.status_code)
print("Quarantine Response Body:", quarantine_res.text)
