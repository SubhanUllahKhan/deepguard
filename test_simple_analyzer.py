#!/usr/bin/env python
"""Test the simplified malware analyzer with DIE and CAPA only"""

import requests
import json
from pathlib import Path

TEST_FILE = Path("D:/Virus Detection Project/Virus Detection Project/static/uploads/Malware.Unknown.exe")

if not TEST_FILE.exists():
    print(f"❌ Test file not found: {TEST_FILE}")
    exit(1)

print(f"📝 Testing with: {TEST_FILE.name}")
print(f"📊 File size: {TEST_FILE.stat().st_size} bytes\n")

# Upload file
with open(TEST_FILE, 'rb') as f:
    files = {'file': (TEST_FILE.name, f)}
    print("🚀 Uploading file...")
    response = requests.post('http://127.0.0.1:5000/api/upload', files=files)
    
if response.status_code != 200:
    print(f"❌ Upload failed: {response.status_code}")
    print(response.text)
    exit(1)

data = response.json()
if not data.get('success'):
    print(f"❌ Upload returned error: {data.get('error')}")
    exit(1)

analysis_id = data['analysis_id']
print(f"✅ Upload successful, Analysis ID: {analysis_id}\n")

# Poll for results
import time
print("⏳ Waiting for analysis to complete...")
max_wait = 60  # 60 second timeout
start_time = time.time()

while time.time() - start_time < max_wait:
    response = requests.get(f'http://127.0.0.1:5000/api/results/{analysis_id}')
    result = response.json()
    
    elapsed = time.time() - start_time
    status = result.get('analysis_status', 'unknown')
    
    if status == 'success' or status == 'partial':
        print(f"\n✅ Analysis complete in {elapsed:.1f}s\n")
        
        print(f"📄 Filename: {result.get('filename')}")
        print(f"🔢 Risk Score: {result.get('risk_score')}/100")
        print(f"⚠️ Risk Level: {result.get('risk_level')}")
        
        report = result.get('threat_report', {})
        if report:
            print(f"\n📋 Summary: {report.get('summary')}")
            if report.get('die_findings'):
                print(f"\n🔍 DIE: {report.get('die_findings')}")
            if report.get('capa_findings'):
                print(f"\n🎯 CAPA: {report.get('capa_findings')}")
        
        break
    
    print(f"  [{elapsed:.1f}s] Status: {status}")
    time.sleep(2)
else:
    print(f"\n❌ Analysis timeout after {max_wait}s")
    exit(1)

print("\n✅ Test completed successfully!")
