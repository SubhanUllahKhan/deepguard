import unittest
import sys
import os
import json

# Add backend directory to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from analysis.report_generator import ThreatReportGenerator, ReportFormatter

class TestReportGenerator(unittest.TestCase):
    def setUp(self):
        self.mock_analysis = {
            'filename': 'suspicious.exe',
            'file_hash': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
            'file_size': 1024,
            'file_type': 'binary',
            'analysis': {
                'die': {'filetype': 'PE32', 'packer': 'UPX'},
                'yara_hits': {
                    'matches': [
                        {'rule': 'Suspicious_Packer', 'tags': ['packer', 'suspicious']}
                    ]
                },
                'pe_metadata': {
                    'machine_type': 'x86',
                    'number_of_sections': 4,
                    'imports': {'kernel32.dll': ['CreateFileA'], 'user32.dll': ['MessageBoxA']}
                }
            },
            'risk_score': 85.0,
            'risk_indicators': ['Packed', 'High Entropy']
        }

    def test_summary_generation(self):
        summary = ThreatReportGenerator.generate_summary(self.mock_analysis)
        self.assertEqual(summary['risk_level'], 'CRITICAL')
        self.assertEqual(summary['filename'], 'suspicious.exe')
        self.assertTrue('MALWARE' in summary['verdict'])

    def test_detailed_report_structure(self):
        report = ThreatReportGenerator.generate_detailed_report(self.mock_analysis)
        self.assertIn('summary', report)
        self.assertIn('detection_details', report)
        self.assertIn('technical_indicators', report)
        
        # Check details
        self.assertEqual(report['detection_details']['packer_detected'], 'UPX')
        self.assertEqual(len(report['detection_details']['yara_signatures']), 1)

    def test_html_formatting(self):
        report = ThreatReportGenerator.generate_detailed_report(self.mock_analysis)
        html = ReportFormatter.to_html(report)
        self.assertIn('<!DOCTYPE html>', html)
        self.assertIn('DeepGuard Analysis Report', html)
        self.assertIn('CRITICAL', html)
        self.assertIn('suspicious.exe', html)

if __name__ == '__main__':
    unittest.main()
