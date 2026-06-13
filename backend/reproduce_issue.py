import sys
import os
import io

# Add current directory to path so we can import modules
sys.path.append(os.getcwd())

try:
    from analysis.advanced_report_generator import AdvancedReportGenerator
except ImportError:
    print("Could not import AdvancedReportGenerator from current path. Trying to append 'backend' to path.")
    sys.path.append(os.path.join(os.getcwd(), 'backend'))
    from analysis.advanced_report_generator import AdvancedReportGenerator

def test_html_generation():
    generator = AdvancedReportGenerator()
    
    # Mock analysis_data with rich data for testing new features
    analysis_data = {
        'filename': 'malware_sample.exe',
        'file_hash': '7b2822557e8f3b1432',
        'md5': '9e107d9d372bb6826bd81d3542a419d6',
        'file_size': 2048576,
        'risk_score': 85,
        'risk_level': 'CRITICAL',
        'file_type': 'PE32 Executable',
        'strings': ['kernel32.dll', 'GetProcAddress', 'VirtualAlloc', 'IsDebuggerPresent', 'http://malicious.com/payload.bin'] + ['random_string'] * 60,
        
        'threat_report': {
            'summary': {
                'verdict': 'Malicious', 
                'recommendation': 'Isolate and remediate immediately.'
            }
        },
        
        'capa_analysis': {
            'capabilities_found': [
                {'name': 'check for debugger'},
                {'name': 'connect to HTTP server'},
                {'name': 'create process on Windows'}
            ]
        },
        
        'yara_hits': {
            'matches': [
                {'rule': 'Suspicious_Packer'},
                {'rule': 'Debugger_Check'}
            ]
        },
        
        'analysis': {
            'pe_metadata': {
                'sections': [
                    {'name': '.text', 'entropy': 6.5},
                    {'name': '.data', 'entropy': 3.2},
                    {'name': '.rsrc', 'entropy': 7.8} # High entropy -> Packed
                ]
            }
        },
        
        'attack_techniques': {
            'tactics_used': ['Defense Evasion', 'Discovery']
        }
    }
    
    print("Attempting to generate Enhanced HTML report...")
    try:
        html = generator.generate_html_report(analysis_data)
        print("Success! HTML generated.")
        
        # Write to file for manual inspection if needed
        output_path = 'test_report.html'
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        print(f"Report written to {os.path.abspath(output_path)}")
        
    except Exception as e:
        print(f"Caught exception: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    test_html_generation()
