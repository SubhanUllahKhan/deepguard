#!/usr/bin/env python
"""Simple test of CAPA runner"""

import logging
import os
from analysis.capa_runner import CAPARunner

# Setup logging
logging.basicConfig(level=logging.INFO)

# Initialize CAPA runner
print("Initializing CAPA runner...")
runner = CAPARunner()

print(f"CAPA available: {runner.capa_available}")
print(f"Rules path: {runner.rules_path}")

# Test with a file if exists
test_files = [
    'static/uploads/Malware.Unknown.exe',
    'static/uploads/malware.exe'
]

for test_file in test_files:
    if os.path.exists(test_file):
        print(f"\nAnalyzing: {test_file}")
        results = runner.run(test_file)
        print(f"Status: {results.get('analysis_status')}")
        print(f"Total capabilities: {results.get('total_capabilities')}")
        print(f"Risk level: {results.get('risk_assessment', {}).get('risk_level')}")
        break
else:
    print("\nNo test files found")

print("\n✓ Test complete!")
