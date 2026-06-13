import json
import logging
import threading
from utils.validators import calculate_file_hash, get_file_size
from analysis.die_runner import DIERunner
from analysis.capa_runner import CAPARunner
from analysis.pe_parser import PEParser
from analysis.floss_runner import FLOSSRunner
from analysis.yara_runner import YaraRunner
from analysis.ioc_extractor import IOCExtractor
from analysis.attack_mapper import ATTCKMapper

class MalwareAnalyzer:
    """Main analyzer orchestrating all analysis tools"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        # Core tools
        self.die_runner = DIERunner()
        self.pe_parser = PEParser()
        self.floss_runner = FLOSSRunner()
        self.yara_runner = YaraRunner()
        
        # Advanced tools
        self.ioc_extractor = IOCExtractor()
        self.attack_mapper = ATTCKMapper()
        
        # CAPA - with special handling for timeouts
        try:
            self.capa_runner = CAPARunner()
            self.logger.info("CAPA runner initialized")
        except Exception as e:
            self.logger.warning(f"CAPA runner initialization failed: {e}")
            self.capa_runner = None
    
    def analyze_file(self, file_path):
        """Perform comprehensive malware analysis"""
        results = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'analysis': {},
            'capa_analysis': {},
            'ioc_analysis': {},
            'attack_techniques': {},
            'errors': [],
        }
        
        # 1. DIE Analysis (fast, reliable)
        try:
            self.logger.info("[DIE] Starting analysis...")
            die_results = self.die_runner.run(file_path)
            results['analysis']['die'] = die_results
            self.logger.info(f"[DIE] Complete")
        except Exception as e:
            self.logger.error(f"[DIE] Error: {e}")
            results['errors'].append({'analyzer': 'die', 'error': str(e)})
            results['analysis']['die'] = {}
        
        # 2. PE Parser (fast)
        try:
            self.logger.info("[PE] Starting parse...")
            pe_data = self.pe_parser.parse(file_path)
            results['analysis']['pe_metadata'] = pe_data.get('metadata', {})
            self.logger.info(f"[PE] Complete")
        except Exception as e:
            self.logger.warning(f"[PE] Error: {e}")
            results['analysis']['pe_metadata'] = {}
        
        # 3. FLOSS (string extraction - moderate speed)
        try:
            self.logger.info("[FLOSS] Starting extraction...")
            strings = self.floss_runner.extract(file_path)
            results['analysis']['strings'] = strings
            self.logger.info(f"[FLOSS] Found {len(strings)} strings")
        except Exception as e:
            self.logger.warning(f"[FLOSS] Error: {e}")
            results['analysis']['strings'] = []
        
        # 4. YARA Scanning
        try:
            self.logger.info("[YARA] Starting scan...")
            yara_hits = self.yara_runner.scan(file_path)
            results['analysis']['yara_hits'] = yara_hits
            self.logger.info(f"[YARA] Found {len(yara_hits)} matches")
        except Exception as e:
            self.logger.warning(f"[YARA] Error: {e}")
            results['analysis']['yara_hits'] = []
        
        # 5. IOC Extraction (from strings)
        try:
            self.logger.info("[IOC] Extracting indicators...")
            strings = results['analysis'].get('strings', [])
            ioc_data = self.ioc_extractor.extract(strings)
            results['ioc_analysis'] = ioc_data
            self.logger.info(f"[IOC] Found {len(ioc_data.get('ips', []))} IPs, {len(ioc_data.get('domains', []))} domains")
        except Exception as e:
            self.logger.warning(f"[IOC] Error: {e}")
            results['ioc_analysis'] = {}
        
        # 6. CAPA Analysis (with timeout to prevent hanging)
        if self.capa_runner:
            try:
                self.logger.info("[CAPA] Starting analysis with 120s timeout...")
                capa_result = self._run_capa_with_timeout(file_path, timeout=120)
                if capa_result:
                    results['capa_analysis'] = capa_result
                    techniques = capa_result.get('techniques', [])
                    caps = capa_result.get('capabilities', [])
                    self.logger.info(f"[CAPA] Found {len(techniques)} techniques, {len(caps)} capabilities")
                else:
                    self.logger.warning("[CAPA] Timeout or no results")
                    results['capa_analysis'] = {'error': 'timeout', 'capabilities': [], 'techniques': []}
            except Exception as e:
                self.logger.error(f"[CAPA] Error: {e}")
                results['capa_analysis'] = {'error': str(e), 'capabilities': [], 'techniques': []}
        
        # 7. ATT&CK Mapping
        try:
            self.logger.info("[ATT&CK] Mapping techniques...")
            capa_techniques = results['capa_analysis'].get('techniques', [])
            attack_techniques = self.attack_mapper.map_techniques(capa_techniques)
            results['attack_techniques'] = attack_techniques
            self.logger.info(f"[ATT&CK] Mapped {len(attack_techniques)} techniques")
        except Exception as e:
            self.logger.warning(f"[ATT&CK] Error: {e}")
            results['attack_techniques'] = {}
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(results)
        results['risk_score'] = risk_score
        results['risk_level'] = self._get_risk_level(risk_score)
        results['threat_report'] = self._generate_report(results)
        
        return results
    
    def _run_capa_with_timeout(self, file_path, timeout=120):
        """Run CAPA with timeout to prevent hanging"""
        result_container = {'result': None}
        exception_container = {'exception': None}
        
        def run_capa():
            try:
                result_container['result'] = self.capa_runner.run(file_path)
            except Exception as e:
                exception_container['exception'] = e
        
        thread = threading.Thread(target=run_capa, daemon=True)
        thread.start()
        thread.join(timeout=timeout)
        
        if thread.is_alive():
            self.logger.warning(f"[CAPA] Thread still running after {timeout}s - killing")
            return None
        
        if exception_container['exception']:
            raise exception_container['exception']
        
        return result_container['result']
    
    def _calculate_risk_score(self, results):
        """Calculate risk score from all analysis (0-100)"""
        score = 0.0
        
        # DIE detection (0-30 points)
        die_data = results.get('analysis', {}).get('die', {})
        if die_data:
            detections = die_data.get('detections', [])
            if detections:
                score += min(len(detections) * 10, 25)
            if die_data.get('packed'):
                score += 15
        
        # YARA matches (0-20 points)
        yara_hits = results.get('analysis', {}).get('yara_hits', [])
        if yara_hits:
            score += min(len(yara_hits) * 5, 20)
        
        # CAPA behaviors (0-40 points)
        capa_data = results.get('capa_analysis', {})
        if capa_data and 'error' not in capa_data:
            techniques = capa_data.get('techniques', [])
            capabilities = capa_data.get('capabilities', [])
            
            for technique in techniques:
                if any(x in technique for x in ['COMMAND_AND_CONTROL', 'C2_COMMUNICATION']):
                    score += 15
                elif any(x in technique for x in ['DEFENSE_EVASION', 'EVASION']):
                    score += 12
                elif any(x in technique for x in ['EXFILTRATION', 'COLLECTION']):
                    score += 10
                else:
                    score += 5
            
            # Check for dangerous capabilities
            dangerous = ['self-delete', 'http communication', 'inject', 'keylog', 'ransomware']
            for cap in capabilities:
                if any(d in str(cap).lower() for d in dangerous):
                    score += 8
        
        # IOC presence (0-10 points)
        ioc_data = results.get('ioc_analysis', {})
        if ioc_data:
            ips = ioc_data.get('ips', [])
            domains = ioc_data.get('domains', [])
            if ips or domains:
                score += min(len(ips) + len(domains), 10)
        
        return min(score, 100)
    
    def _get_risk_level(self, score):
        """Convert risk score to risk level"""
        if score >= 80:
            return 'CRITICAL'
        elif score >= 60:
            return 'HIGH'
        elif score >= 40:
            return 'MEDIUM'
        elif score >= 20:
            return 'LOW'
        else:
            return 'MINIMAL'
    
    def _generate_report(self, results):
        """Generate threat report"""
        report = {
            'summary': '',
            'detections': [],
            'recommendations': []
        }
        
        risk_level = results.get('risk_level', 'MINIMAL')
        
        # Summary based on risk level
        if risk_level == 'CRITICAL':
            report['summary'] = 'HIGHLY MALICIOUS - Immediate action required'
            report['recommendations'].append('Isolate immediately')
            report['recommendations'].append('Do not execute')
        elif risk_level == 'HIGH':
            report['summary'] = 'Suspicious activity detected'
            report['recommendations'].append('Quarantine file')
            report['recommendations'].append('Analyze in sandbox')
        elif risk_level == 'MEDIUM':
            report['summary'] = 'Potentially unwanted'
            report['recommendations'].append('Monitor for suspicious behavior')
        else:
            report['summary'] = 'File appears benign'
        
        # Add detections
        die_data = results.get('analysis', {}).get('die', {})
        if die_data.get('detections'):
            report['detections'].extend(die_data.get('detections', []))
        
        yara_hits = results.get('analysis', {}).get('yara_hits', [])
        if yara_hits:
            report['detections'].extend([f"YARA: {hit}" for hit in yara_hits])
        
        capa_caps = results.get('capa_analysis', {}).get('capabilities', [])
        if capa_caps:
            report['detections'].extend([f"CAPA: {cap}" for cap in capa_caps[:5]])
        
        return report
