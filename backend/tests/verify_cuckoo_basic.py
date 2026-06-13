import requests
import sys

CUCKOO_API = 'http://192.168.79.145:8001'

def check_cuckoo():
    print(f"Testing connectivity to {CUCKOO_API}...")
    try:
        # Check /cuckoo/status or /cuckoo/info usually available
        response = requests.get(f"{CUCKOO_API}/cuckoo/status", timeout=5)
        if response.status_code == 200:
            print("[SUCCESS] Cuckoo Host is Reachable.")
            print(f"Response: {response.text[:200]}")
            return True
        elif response.status_code == 404:
             # Endpoint might differ, but host is up
            print("[WARNING] Host up, but /cuckoo/status not found. Trying /")
            try:
                r2 = requests.get(f"{CUCKOO_API}/", timeout=5)
                print(f"[SUCCESS] Host Reachable. Status: {r2.status_code}")
                return True
            except:
                pass
            return True
        else:
            print(f"[ERROR] Host responded with status {response.status_code}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("[ERROR] Connection refused. Is the VM/Server running?")
        return False
    except Exception as e:
        print(f"[ERROR] unexpected error: {e}")
        return False

if __name__ == "__main__":
    success = check_cuckoo()
    if not success:
        sys.exit(1)
