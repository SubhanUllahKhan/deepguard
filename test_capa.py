#!/usr/bin/env python
"""
Quick test script to verify CAPA integration is working
"""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from analysis.capa_runner import CAPARunner
import json

print("=" * 60)
print("CAPA Runner Integration Test")
print("=" * 60)

# Test 1: Initialize CAPA runner
print("\n[1] Initializing CAPA Runner...")
try:
    runner = CAPARunner()
    print("✓ CAPA Runner initialized successfully")
except Exception as e:
    print(f"✗ Failed to initialize CAPA Runner: {e}")
    sys.exit(1)

# Test 2: Check if CAPA is available
print("\n[2] Checking CAPA installation...")
try:
    result = runner._verify_capa_installed()
    if result:
        print("✓ CAPA is properly installed and accessible")
    else:
        print("✗ CAPA verification failed")
        sys.exit(1)
except Exception as e:
    print(f"✗ Error checking CAPA: {e}")
    sys.exit(1)

# Test 3: Test with a sample binary if available
print("\n[3] Testing CAPA analysis (if sample file available)...")
sample_files = [
    'static/uploads/Malware.Unknown.exe',
    'Malware.Unknown.exe',
]

sample_found = None
for sample in sample_files:
    if os.path.isfile(sample):
        sample_found = sample
        break

if sample_found:
    print(f"Found sample file: {sample_found}")
    try:
        results = runner.run(sample_found)
        
        if results.get('analysis_status') == 'success':
            print(f"✓ Analysis completed successfully")
            print(f"  - Capabilities found: {results.get('total_capabilities', 0)}")
            print(f"  - Risk level: {results.get('risk_assessment', {}).get('risk_level', 'N/A')}")
            print(f"  - Risk score: {results.get('risk_assessment', {}).get('risk_score', 'N/A')}/100")
            
            if results.get('capabilities_found'):
                print(f"\n  Top Capabilities:")
                for cap in results['capabilities_found'][:3]:
                    print(f"    - {cap.get('name')} [{cap.get('severity')}]")
            
            if results.get('behaviors'):
                print(f"\n  Detected Behaviors:")
                for behavior in results['behaviors']:
                    print(f"    - {behavior.get('name')} ({behavior.get('count')} indicators)")
        else:
            print(f"⚠ Analysis returned status: {results.get('analysis_status')}")
            if results.get('error'):
                print(f"  Error: {results['error']}")
    except Exception as e:
        print(f"✗ Error during analysis: {e}")
        import traceback
        traceback.print_exc()
else:
    print("⚠ No sample files found for testing")

print("\n" + "=" * 60)
print("CAPA Integration Test Complete")
print("=" * 60)
