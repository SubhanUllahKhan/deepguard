#!/usr/bin/env python
"""Diagnostic script to test file upload endpoint"""

import requests
import os

BASE_URL = "http://127.0.0.1:5000"

print("\n" + "="*60)
print("UPLOAD ENDPOINT DIAGNOSTIC")
print("="*60)

# Test 1: Check if server is running
print("\n[1] Checking if server is running...")
try:
    response = requests.get(f"{BASE_URL}/", timeout=5)
    if response.status_code == 200:
        print("✓ Server is running and responding")
    else:
        print(f"✗ Server returned status {response.status_code}")
except Exception as e:
    print(f"✗ Server not running: {e}")
    exit(1)

# Test 2: Test file upload with a test file
print("\n[2] Testing file upload endpoint...")

# Create a test file
test_file_path = "test_upload.exe"
with open(test_file_path, 'wb') as f:
    f.write(b'MZ' + b'\x00' * 100)  # Minimal PE header

try:
    with open(test_file_path, 'rb') as f:
        files = {'file': f}
        response = requests.post(f"{BASE_URL}/api/upload", files=files, timeout=10)
    
    print(f"Response status: {response.status_code}")
    
    try:
        data = response.json()
        print(f"Response JSON: {data}")
        
        if data.get('success'):
            print(f"✓ Upload successful - Analysis ID: {data.get('analysis_id')}")
        else:
            print(f"✗ Upload failed: {data.get('error')}")
    except:
        print(f"Response text: {response.text}")

except Exception as e:
    print(f"✗ Upload failed: {e}")

finally:
    # Cleanup
    if os.path.exists(test_file_path):
        os.remove(test_file_path)

print("\n[3] Testing API endpoints...")

# Test stats endpoint
try:
    response = requests.get(f"{BASE_URL}/api/stats", timeout=5)
    if response.status_code == 200:
        print(f"✓ /api/stats working - {response.json()}")
    else:
        print(f"✗ /api/stats returned {response.status_code}")
except Exception as e:
    print(f"✗ /api/stats failed: {e}")

print("\n" + "="*60)
print("DIAGNOSTIC COMPLETE")
print("="*60)
