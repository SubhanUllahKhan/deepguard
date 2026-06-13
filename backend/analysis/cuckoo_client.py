import requests
import logging
import json
import time
from config import Config

class CuckooClient:
    """Client for Cuckoo Sandbox API"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.api_url = Config.CUCKOO_API_URL
        # Only send auth header if a token is actually configured
        token = Config.CUCKOO_API_TOKEN
        self.headers = {'Authorization': f'Bearer {token}'} if token else {}
        self.mock = Config.MOCK_CUCKOO
        
    def submit_file(self, file_path):
        """Submit file to Cuckoo for analysis"""
        if self.mock:
            self.logger.info(f"[CUCKOO] Mock submission for {file_path}")
            return {'task_id': 12345, 'status': 'submitted'}
            
        try:
            with open(file_path, 'rb') as f:
                files = {'file': (file_path.split('/')[-1].split('\\')[-1], f)}
                print(f"[CUCKOO DEBUG] Submitting to {self.api_url}/tasks/create/file")
                print(f"[CUCKOO DEBUG] Headers: {self.headers}")
                # Add timeout to prevent hanging
                response = requests.post(
                    f"{self.api_url}/tasks/create/file", 
                    headers=self.headers, 
                    files=files,
                    timeout=180 
                )
                response.raise_for_status()
                result = response.json()
                
                # Cuckoo 2.0+ returns 'task_ids' list, earlier might return 'task_id'
                if 'task_ids' in result and len(result['task_ids']) > 0:
                    result['task_id'] = result['task_ids'][0]
                    
                return result
        except requests.exceptions.Timeout:
            self.logger.error("[CUCKOO] Submission timed out")
            print("[CUCKOO ERROR] Submission timed out")
            return {'error': 'Analysis submission timed out'}
        except Exception as e:
            self.logger.error(f"[CUCKOO] Submission error: {e}")
            print(f"[CUCKOO ERROR] Submission error: {e}")
            if 'response' in locals() and hasattr(response, 'text'):
                print(f"[CUCKOO VERBOSE] Response: {response.text}")
            return None

    def get_report(self, task_id):
        """Get analysis report"""
        if self.mock:
            self.logger.info(f"[CUCKOO] Mock report for task {task_id}")
            return {
                'info': {'score': 7.5},
                'signatures': [{'description': 'Detected malicious behavior', 'severity': 3}],
                'network': {'http': [], 'hosts': []}
            }
            
        try:
            response = requests.get(
                f"{self.api_url}/tasks/report/{task_id}", 
                headers=self.headers,
                timeout=30
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.Timeout:
            self.logger.error(f"[CUCKOO] Report request timed out for task {task_id}")
            return None
        except Exception as e:
            self.logger.error(f"[CUCKOO] Report error: {e}")
            return None

    def format_report(self, raw_report):
        """Clean and standardize Cuckoo report for frontend consumption"""
        if not raw_report:
            return {}

        formatted = {
            'info': {
                'score': 0,
                'duration': 0,
                'category': 'unknown'
            },
            'signatures': [],
            'network': {
                'http': [],
                'dns': [],
                'hosts': [],
                'tcp': [],
                'udp': []
            },
            'behavior': {
                'processes': [],
                'summary': []
            },
            'screenshots': []
        }

        try:
            # 1. Info & Score
            if 'info' in raw_report:
                formatted['info']['score'] = raw_report['info'].get('score', 0)
                formatted['info']['duration'] = raw_report['info'].get('duration', 0)
                formatted['info']['category'] = raw_report['info'].get('category', 'unknown')

            # 2. Signatures
            if 'signatures' in raw_report:
                for sig in raw_report['signatures']:
                    formatted['signatures'].append({
                        'name': sig.get('name'),
                        'description': sig.get('description'),
                        'severity': sig.get('severity', 1),
                        'marks': sig.get('marks', [])
                    })

            # 3. Network
            if 'network' in raw_report:
                net = raw_report['network']
                formatted['network']['http'] = net.get('http', [])
                formatted['network']['dns'] = net.get('dns', [])
                formatted['network']['hosts'] = net.get('hosts', [])
                formatted['network']['tcp'] = net.get('tcp', [])
                formatted['network']['udp'] = net.get('udp', [])

            # 4. Behavior (Processes)
            # Support both 'behavior' (Cuckoo 2) and 'behavior' -> 'processes'
            if 'behavior' in raw_report:
                beh = raw_report['behavior']
                if 'processes' in beh:
                    for proc in beh['processes']:
                        formatted['behavior']['processes'].append({
                            'name': proc.get('process_name'),
                            'pid': proc.get('pid'),
                            'ppid': proc.get('ppid'),
                            'command_line': proc.get('command_line')
                        })
                # Behavior Summary (File/Reg keys)
                if 'summary' in beh:
                    formatted['behavior']['summary'] = beh['summary']

            # 5. Screenshots
            if 'screenshots' in raw_report:
                # Usually raw report has paths, we might not be able to serve them directly 
                # without an endpoint. Just passing metadata for now.
                formatted['screenshots'] = raw_report['screenshots']

        except Exception as e:
            self.logger.error(f"[CUCKOO] Format error: {e}")
            
        return formatted
