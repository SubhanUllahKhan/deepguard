import requests
import sys
import os

# Configuration
CUCKOO_URL = "http://192.168.210.129:8090"
# Token can be set via env var or hardcoded for testing
CUCKOO_TOKEN = os.getenv('CUCKOO_API_TOKEN', 'YOUR_API_KEY_HERE')

def test_cuckoo_connectivity():
    print(f"Testing connectivity to Cuckoo Sandbox at {CUCKOO_URL}...")
    headers = {"Authorization": f"Bearer {CUCKOO_TOKEN}"}
    print(f"Using Authorization header: Bearer {CUCKOO_TOKEN[:4]}...")
    
    try:
        # 1. Test Base URL
        print("[1/3] Pinging base URL...")
        try:
            resp = requests.get(CUCKOO_URL, headers=headers, timeout=5)
            print(f"   Response: {resp.status_code}")
        except Exception as e:
            print(f"   Warning: Base URL ping failed ({e}). This might be normal for API-only servers.")

        # 2. Test Version/Status Endpoint (Common in Cuckoo/Cuckoo-Modified)
        # Try a few common endpoints
        endpoints = ["/cuckoo/status", "/status", "/api/status", "/tasks/list"]
        success = False
        
        for ep in endpoints:
            url = f"{CUCKOO_URL}{ep}"
            print(f"[2/3] Testing endpoint: {ep}...")
            try:
                resp = requests.get(url, headers=headers, timeout=5)
                if resp.status_code == 200:
                    print(f"   SUCCESS! Found active endpoint at {url}")
                    print(f"   Response: {resp.text[:100]}...")
                    success = True
                    break
                else:
                    print(f"   Got status {resp.status_code}")
            except Exception as e:
                print(f"   Failed: {e}")

        if not success:
            print("\n[!] Could not verify specific status endpoints. The server might use a different API structure.")
            print("    However, if the base URL ping worked or connection was refused explicitly, we know it's there.")
            
        # 3. Test Task Create (Dry run - checking if 405 Method Not Allowed or 401 Unauthorized, meaning it exists)
        print("[3/3] Verifying API existence (Create Task endpoint)...")
        create_url = f"{CUCKOO_URL}/tasks/create/file"
        try:
            # We send a GET to a POST-only endpoint. We expect 405 or 200 (if they allow GET for some reason)
            resp = requests.get(create_url, headers=headers, timeout=5)
            if resp.status_code in [200, 401, 403, 405]:
                print(f"   SUCCESS! Endpoint {create_url} is responsive (Code: {resp.status_code}).")
            else:
                 print(f"   Unexpected status code: {resp.status_code}")
        except Exception as e:
            print(f"   Failed to connect to create endpoint: {e}")

    except Exception as e:
        print(f"\nCRITICAL FAIL: {e}")
        return False
        
    return True

if __name__ == "__main__":
    test_cuckoo_connectivity()
