import json
import logging
from datetime import datetime
from utils.validators import calculate_file_hash, get_file_size
from analysis.die_runner import DIERunner
from analysis.capa_runner import CAPARunner

class MalwareAnalyzer:
    """Main analyzer orchestrating DIE and CAPA analysis only (Static Focus)"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.die_runner = DIERunner()
        
        # Initialize CAPA runner
        try:
            self.capa_runner = CAPARunner()
            self.logger.info("[OK] CAPA runner initialized")
        except Exception as e:
            self.logger.warning(f"[FAIL] CAPA runner failed: {e}")
            self.capa_runner = None
    
    def analyze_file(self, file_path, analysis_types=None):
        """Perform Static Analysis (DIE, CAPA, PE, YARA, Strings)"""
        # analysis_types ignored essentially, we always do static now
            
        results = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'analysis': {},
            'capa_analysis': {},
            'errors': [],
            'timestamp': datetime.utcnow().isoformat()
        }
        
        # Run DIE analysis (Always run as base)
        try:
            self.logger.info(f"[DIE] Starting analysis...")
            die_results = self.die_runner.run(file_path)
            results['analysis']['die'] = die_results
            self.logger.info(f"[DIE] Analysis complete")
        except Exception as e:
            self.logger.error(f"[DIE] Error: {e}")
            results['errors'].append({'analyzer': 'die', 'error': str(e)})
            results['analysis']['die'] = {}

        # Run PE Analysis
        try:
           pe_metadata = self._analyze_pe(file_path)
           results['analysis']['pe_metadata'] = pe_metadata
        except Exception as e:
           self.logger.error(f"[PE] Error: {e}") 

        # Extract Strings
        try:
            results['strings'] = self._extract_strings(file_path)
        except Exception as e:
            self.logger.error(f"[STRINGS] Error: {e}")
            results['strings'] = []

        # Run YARA Analysis
        try:
            results['yara_matches'] = self._run_yara(file_path)
        except Exception as e:
            self.logger.error(f"[YARA] Error: {e}")
            results['yara_matches'] = []
        
        # Run CAPA analysis (Static)
        if self.capa_runner:
            try:
                self.logger.info(f"[CAPA] Starting analysis...")
                capa_analysis = self.capa_runner.run(file_path)
                results['capa_analysis'] = capa_analysis
                self.logger.info(
                    f"[CAPA] Analysis complete - found {capa_analysis.get('rules_matched', 0)} rules"
                )
            except Exception as e:
                self.logger.error(f"[CAPA] Error: {e}")
                results['capa_analysis'] = self.capa_runner._error_result(str(e))
        
        # Calculate Risk (0-10 Scale)
        risk_score = self._calculate_risk_score(results)
        results['risk_score'] = risk_score
        results['risk_level'] = self._get_risk_level(risk_score)
        results['threat_report'] = self._generate_report(results)
        
        return results

    def _run_yara(self, file_path):
        """Run YARA rules against the file"""
        matches = []
        try:
            import yara
            import os
            
            rules_dir = os.path.join(os.getcwd(), 'yara_rules')
            if not os.path.exists(rules_dir):
                # Optionally create it or just skip
                return []

            filepaths = {}
            for fname in os.listdir(rules_dir):
                if fname.endswith('.yar') or fname.endswith('.yara'):
                    filepaths[fname] = os.path.join(rules_dir, fname)
            
            if not filepaths:
                return []
                
            rules = yara.compile(filepaths=filepaths)
            yara_matches = rules.match(file_path)
            
            for match in yara_matches:
                matches.append({
                    'rule': match.rule,
                    'tags': match.tags,
                    'meta': match.meta
                })
                
        except ImportError:
            self.logger.warning("yara-python not installed")
        except Exception as e:
            self.logger.error(f"YARA analysis error: {e}")
            
        return matches
    
    def _calculate_risk_score(self, results):
        """Calculate risk score on a 0-10 scale based on static analysis findings."""
        score = 0.0
        
        # 1. CAPA Findings (Most critical)
        capa_data = results.get('capa_analysis', {})
        if capa_data and 'error' not in capa_data:
            # Check original CAPA risk score (usually 0-100 or raw count)
            # We map specific findings to our 10 point scale
            
            # ATT&CK Techniques found
            techniques = capa_data.get('techniques', [])
            score += len(techniques) * 1.5
            
            # Malware Behavior Capability
            malware_behavior = capa_data.get('malware_behavior', False) # Hypothetical flag if CAPA detects explicit malware
            # Or check specific high risk rules
            
            # Use CAPA's own risk score if available and map it
            # Assuming capa_runner returns a risk_assessment
            capa_risk = capa_data.get('risk_assessment', {})
            raw_capa_risk = float(capa_risk.get('risk_score', 0))
            
            # Map 0-100 CAPA to 0-6 contribution
            score += (raw_capa_risk / 100.0) * 6.0

        # 2. DIE Findings (Packers/Protection)
        die_data = results.get('analysis', {}).get('die', {})
        if die_data:
            if die_data.get('packed', False):
                score += 2.0 # Packing is suspicious
            
            detections = die_data.get('detections', [])
            # Some detections are just compiler names (safe), others are packers/cryptors
            # Simple heuristic: heavily detected might mean known signatures
            if len(detections) > 1:
                score += 0.5

        # 3. YARA Matches
        yara_matches = results.get('yara_matches', [])
        if len(yara_matches) > 0:
            score += min(len(yara_matches) * 2.0, 5.0) # Confirm malicious logic
            
        # 4. PE Anomalies (High Entropy)
        pe_data = results.get('analysis', {}).get('pe_metadata', {})
        if pe_data:
            formatted_pe = pe_data # self._analyze_pe returns dict
            # Check sections for high entropy (> 7.0 usually packed/encrypted)
            high_entropy_sections = [s for s in formatted_pe.get('sections', []) if s.get('entropy', 0) > 7.0]
            if high_entropy_sections:
                score += 1.0

        # Cap at 10
        final_score = min(round(score, 1), 10.0)
        return final_score
    
    def _analyze_pe(self, file_path):
        """Analyze PE file using pefile"""
        pe_data = {
            'sections': [],
            'imports': {},
            'exports': [],
            'imphash': '',
            'compile_time': '',
            'entry_point': ''
        }
        
        try:
            import pefile
            pe = pefile.PE(file_path)
            
            # Entry Point
            pe_data['entry_point'] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
            pe_data['imphash'] = pe.get_imphash()
            pe_data['compile_time'] = datetime.fromtimestamp(pe.FILE_HEADER.TimeDateStamp).isoformat()
            
            # Sections and Entropy
            for section in pe.sections:
                try:
                    name = section.Name.decode('utf-8', errors='ignore').strip('\x00')
                except:
                    name = str(section.Name)
                    
                entropy = section.get_entropy()
                
                pe_data['sections'].append({
                    'name': name,
                    'virtual_address': hex(section.VirtualAddress),
                    'virtual_size': section.Misc_VirtualSize,
                    'raw_size': section.SizeOfRawData,
                    'entropy': entropy
                })
                
            # Imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    try:
                        dll_name = entry.dll.decode('utf-8', errors='ignore')
                        pe_data['imports'][dll_name] = []
                        for imp in entry.imports:
                            try:
                                func_name = imp.name.decode('utf-8', errors='ignore') if imp.name else f"ord({imp.ordinal})"
                                pe_data['imports'][dll_name].append(func_name)
                            except: pass
                    except: pass
            
            # Exports
            if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
                for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                    try:
                        if exp.name:
                            pe_data['exports'].append(exp.name.decode('utf-8', errors='ignore'))
                    except: pass
            
            pe.close()
            return pe_data
            
        except ImportError:
            self.logger.warning("pefile not installed")
            return {}
        except Exception as e:
            self.logger.warning(f"PE Analysis failed: {e}")
            return {}

    def _extract_strings(self, file_path, min_length=4, max_strings=100):
        """Extract ASCII and Unicode strings from file"""
        strings = []
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
                
            # ASCII strings
            import re
            ascii_strings = re.findall(b'[\x20-\x7e]{' + str(min_length).encode() + b',}', content)
            
            # Unicode strings (basic)
            unicode_strings = re.findall(b'(?:[\x20-\x7e]\x00){' + str(min_length).encode() + b',}', content)
            
            # Decode and combine
            for s in ascii_strings:
                try:
                    decoded = s.decode('ascii')
                    if len(decoded.strip()) >= min_length:
                        strings.append(decoded)
                except: pass
                
            for s in unicode_strings:
                try:
                    decoded = s.decode('utf-16le')
                    if len(decoded.strip()) >= min_length:
                        strings.append(decoded)
                except: pass
                
            # Sort by length (interesting ones often longer) or just take first
            # Let's take unique ones
            strings = list(set(strings))
            
            # Filter out very common noise if needed, but for now just return top N
            return strings[:max_strings]
            
        except Exception as e:
            self.logger.error(f"String extraction failed: {e}")
            return []
    
    def _get_risk_level(self, score):
        """Convert 0-10 score to risk level"""
        if score >= 8.0:
            return 'CRITICAL'
        elif score >= 6.0:
            return 'HIGH'
        elif score >= 4.0:
            return 'MEDIUM'
        elif score >= 1.0:
            return 'LOW'
        else:
            return 'BENIGN'
    
    def _generate_report(self, results):
        """Generate human-readable threat report"""
        report = {
            'summary': '',
            'die_findings': '',
            'capa_findings': '',
            'recommendations': []
        }
        
        die_data = results.get('analysis', {}).get('die', {})
        capa_data = results.get('capa_analysis', {})
        risk_level = results.get('risk_level', 'BENIGN')
        score = results.get('risk_score', 0)
        
        # DIE findings
        if die_data:
            detections = die_data.get('detections', [])
            if detections:
                report['die_findings'] = f"Identity: {', '.join(detections[:3])}"
            if die_data.get('packed'):
                report['die_findings'] += " | Packed"
        
        # CAPA findings
        if capa_data and 'error' not in capa_data:
            techniques = capa_data.get('techniques', [])
            if techniques:
                report['capa_findings'] = f"{len(techniques)} TTPs Detected: {', '.join(techniques[:3])}..."
            else:
                report['capa_findings'] = "No significant behaviors mapped"

        # Summary
        if risk_level == 'CRITICAL':
            report['summary'] = f'CRITICAL THREAT ({score}/10): Malicious capabilities detected.'
            report['recommendations'] = ['Quarantine immediately', 'Do not run']
        elif risk_level == 'HIGH':
            report['summary'] = f'HIGH RISK ({score}/10): Likely malicious.'
            report['recommendations'] = ['Quarantine advised', 'Investigate further']
        elif risk_level == 'MEDIUM':
            report['summary'] = f'SUSPICIOUS ({score}/10): Potentially unsafe elements.'
            report['recommendations'] = ['Exercise caution', 'Scanning recommended']
        else:
            report['summary'] = f'BENIGN ({score}/10): File appears safe.'
            report['recommendations'] = ['No action needed']
        
        return report
