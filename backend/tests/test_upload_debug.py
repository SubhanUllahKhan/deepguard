import requests
import os

API_URL = "http://127.0.0.1:5000/api"

# Login to get token first
def login():
    try:
        resp = requests.post(f"{API_URL}/auth/login", json={"username": "admin", "password": "admin123"})
        if resp.status_code == 200:
            return resp.json()['token']
        print("Login failed:", resp.text)
    except Exception as e:
        print("Login error:", e)
    return None

def upload_file(token):
    # Create dummy exe
    with open("dummy_test.exe", "wb") as f:
        f.write(b"MZ" + b"\x00"*100)
    
    try:
        files = {'file': open("dummy_test.exe", 'rb')}
        data = {'analysis_types': ['static', 'dynamic']} # Request both
        headers = {'Authorization': f'Bearer {token}'}
        
        print("Uploading file...")
        resp = requests.post(f"{API_URL}/upload", files=files, data=data, headers=headers, timeout=60) # Long timeout
        
        print(f"Status Code: {resp.status_code}")
        try:
            print("Response:", resp.json())
        except:
            print("Response Text:", resp.text[:500])
            
    except requests.exceptions.Timeout:
        print("Request Timed Out (Client Side)")
    except Exception as e:
        print(f"Upload Error: {e}")
    finally:
        if os.path.exists("dummy_test.exe"):
            os.remove("dummy_test.exe")

if __name__ == "__main__":
    t = login()
    if t:
        upload_file(t)
