import requests
import json
import time

CUCKOO_API = "http://192.168.79.128:8090"

def test_submit():
    # 1. Create a dummy file
    with open("dummy_test.txt", "w") as f:
        f.write("This is a dummy test file for cuckoo sandbox submission.")
        
    # 2. Submit the file
    print("Submitting file...")
    try:
        with open("dummy_test.txt", "rb") as sample:
            files = {"file": ("dummy_test.txt", sample)}
            r = requests.post(f"{CUCKOO_API}/tasks/create/file", files=files)
            print("Submit Status:", r.status_code)
            print("Submit Response:", r.json())
            
            task_id = r.json().get("task_id")
            if not task_id:
                print("Failed to get task ID!")
                return
                
            print(f"Task ID is {task_id}. Checking status...")
            for i in range(5):
                time.sleep(2)
                status_res = requests.get(f"{CUCKOO_API}/tasks/view/{task_id}")
                st_json = status_res.json()
                print(f"[{i}] Task Status:", st_json.get("task", {}).get("status"))
                if st_json.get("task", {}).get("status") == "reported":
                    print("Analysis completed!")
                    break
    except Exception as e:
        print("Error:", e)

if __name__ == "__main__":
    test_submit()
