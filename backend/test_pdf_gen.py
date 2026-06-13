
import sys
import os
sys.path.append(os.getcwd())
from analysis.pdf_generator_professional import ProfessionalPDFGenerator

# Mock Data
mock_data = {
    'filename': 'test_virus.exe',
    'file_size': 12345,
    'file_type': 'PE32 Executable',
    'md5': 'd41d8cd98f00b204e9800998ecf8427e',
    'risk_score': 9.5, # High risk (0-10 scale)
    'yara_hits': {'matches': ['Rule1', 'Rule2']},
    'capa_analysis': {'capabilities': ['capability1'], 'techniques': [{'id': 'T123', 'name': 'Test Tech', 'tactic': 'Defense Evasion'}]},
    'tags': ['trojan', 'ransomware']
}

try:
    print("Initializing Generator...")
    gen = ProfessionalPDFGenerator()
    print("Generating Report...")
    pdf = gen.generate_report(mock_data)
    print(f"Success! PDF Size: {len(pdf.getvalue())} bytes")
except Exception as e:
    print(f"FAILED: {e}")
    import traceback
    traceback.print_exc()
