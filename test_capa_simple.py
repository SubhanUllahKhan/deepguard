#!/usr/bin/env python
"""
Test CAPA command directly
"""
import subprocess
import json
import os

test_file = 'static/uploads/Malware.Unknown.exe'

if os.path.exists(test_file):
    print(f"Testing CAPA on: {test_file}")
    cmd = ['capa', test_file, '-j', '--timeout', '60']
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        print(f"Return code: {result.returncode}")
        if result.returncode == 0:
            print("STDOUT length:", len(result.stdout))
            try:
                data = json.loads(result.stdout)
                rules = data.get('rules', [])
                print(f"Found {len(rules)} rules")
                if rules:
                    for i, rule in enumerate(rules[:3]):
                        print(f"  Rule {i+1}: {rule.get('name', 'Unknown')}")
            except json.JSONDecodeError as e:
                print(f"JSON decode error: {e}")
                print(f"First 500 chars: {result.stdout[:500]}")
        else:
            print("STDERR:", result.stderr[:500])
    except subprocess.TimeoutExpired:
        print("CAPA timed out!")
    except Exception as e:
        print(f"Error: {e}")
else:
    print(f"File not found: {test_file}")
