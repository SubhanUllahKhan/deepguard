"""
CAPA (Cyber Attack Pattern Analysis) Runner
Integrates CAPA for behavior-based malware detection using command-line interface
"""

import os
import json
import logging
import subprocess
from typing import Dict, List, Optional, Tuple

try:
    import pefile
    PE_AVAILABLE = True
except ImportError:
    PE_AVAILABLE = False


class CAPARunner:
    """
    Execute CAPA analysis on binary files using command-line interface
    Uses CAPA rules to identify malware techniques, capabilities, and attack patterns
    """
    
    def __init__(self, rules_path: Optional[str] = None):
        """
        Initialize CAPA runner with optional custom rules path
        
        Args:
            rules_path: Path to CAPA rules directory (optional)
        """
        self.logger = logging.getLogger(__name__)
        self.rules_path = rules_path or self._get_default_rules_path()
        self.capa_available = self._verify_capa_installed()
    
    def _verify_capa_installed(self) -> bool:
        """
        Verify that CAPA is installed and accessible
        
        Returns:
            bool: True if CAPA is available
        """
        try:
            result = subprocess.run(
                ['capa', '--version'],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                version = result.stdout.strip()
                self.logger.info(f"CAPA installed: {version}")
                return True
            else:
                self.logger.warning(f"CAPA version check failed: {result.stderr}")
                return False
        except FileNotFoundError:
            self.logger.warning("CAPA executable not found. Functionality disabled.")
            return False
        except Exception as e:
            self.logger.error(f"Error verifying CAPA installation: {e}")
            return False
    
    def _get_default_rules_path(self) -> str:
        """Get default CAPA rules path from capa-9.3.1 or installed location"""
        possible_paths = [
            os.path.join(os.path.dirname(__file__), '..', 'capa-9.3.1', 'rules'),
            os.path.join(os.path.dirname(__file__), '..', 'capa-9.3.1', 'capa', 'rules'),
        ]
        
        for path in possible_paths:
            if os.path.isdir(path):
                self.logger.info(f"Found CAPA rules at: {path}")
                return path
        
        self.logger.warning(f"CAPA rules not found at default locations")
        return possible_paths[0]
    
    def run(self, file_path: str) -> Dict:
        """
        Execute CAPA analysis on a file using command-line interface
        
        Args:
            file_path: Path to the binary file to analyze
            
        Returns:
            Dictionary containing CAPA analysis results
        """
        try:
            if not os.path.isfile(file_path):
                raise FileNotFoundError(f"File not found: {file_path}")
            
            if not self.capa_available:
                self.logger.warning("CAPA not available, using fallback analysis")
                # Use fallback analysis
                capabilities = self._fallback_analysis(file_path)
                if not capabilities:
                    return self._empty_result()
            else:
                # Run CAPA with JSON output
                capabilities, matched_rules = self._run_capa_cli(file_path)
                
                if not capabilities:
                    # Try fallback if CAPA fails
                    capabilities = self._fallback_analysis(file_path)
                    if not capabilities:
                        return self._empty_result()
            
            results = {
                'capabilities_found': self._format_capabilities(capabilities),
                'behaviors': self._extract_behaviors(capabilities),
                'techniques': self._extract_attack_techniques(capabilities),
                'total_capabilities': self._count_total_capabilities(capabilities),
                'risk_assessment': self._assess_risk(capabilities),
                'rules_matched': len(capabilities) if isinstance(capabilities, dict) else 0,
                'analysis_status': 'success',
                'error': None
            }
            
            return results
        
        except Exception as e:
            self.logger.error(f"CAPA analysis failed: {str(e)}")
            return self._error_result(str(e))
    
    def _run_capa_cli(self, file_path: str) -> Tuple[Dict, int]:
        """
        Run CAPA command-line tool and parse JSON output
        Properly extracts actual capabilities from CAPA output
        
        Args:
            file_path: Path to the binary file
            
        Returns:
            Tuple of (capabilities dict, matched_rules count)
        """
        try:
            # Build CAPA command
            cmd = ['capa', '-r', self.rules_path, '-j', file_path]
            
            # Run CAPA with 120s timeout to prevent hanging
            self.logger.info(f"[CAPA] Starting analysis on: {file_path}")
            import time
            start_time = time.time()
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=120  # 2-minute timeout to prevent hanging
            )
            
            elapsed = time.time() - start_time
            self.logger.info(f"[CAPA] Analysis completed in {elapsed:.2f}s (return code: {result.returncode})")
            
            if result.returncode != 0:
                self.logger.warning(f"[CAPA] Non-zero return code {result.returncode}")
                if result.stderr:
                    self.logger.warning(f"[CAPA] stderr: {result.stderr[:500]}")
                return {}, 0
            
            # Parse JSON output
            try:
                output = json.loads(result.stdout)
                
                # Extract rules from the output
                capabilities = {}
                rules = output.get('rules', [])
                
                if isinstance(rules, list):
                    # New format: rules is a list of rule objects
                    for rule in rules:
                        if isinstance(rule, dict):
                            rule_name = rule.get('rule', rule.get('name', 'Unknown'))
                            capabilities[rule_name] = rule
                elif isinstance(rules, dict):
                    # Old format: rules is a dict of rule name -> rule object
                    capabilities = rules
                
                matched_rules = len(capabilities)
                self.logger.info(f"CAPA found {matched_rules} capability rules")
                return capabilities, matched_rules
                
            except json.JSONDecodeError as e:
                self.logger.warning(f"Failed to parse CAPA JSON output: {e}")
                # Try to extract capabilities from the rule names if parsing fails
                if result.stdout:
                    try:
                        # Fallback: try to extract rule names from the text output
                        capabilities = self._parse_capa_text_output(result.stdout)
                        return capabilities, len(capabilities)
                    except:
                        pass
                return {}, 0
        
        except subprocess.TimeoutExpired:
            self.logger.error("CAPA analysis timed out after 25 seconds, using fallback analysis")
            return {}, 0
        except Exception as e:
            self.logger.error(f"Error running CAPA CLI: {e}")
            return {}, 0
    
    def _parse_capa_text_output(self, text_output: str) -> Dict:
        """
        Parse CAPA text output to extract capability names
        
        Args:
            text_output: Text output from CAPA
            
        Returns:
            Dictionary of extracted capabilities
        """
        capabilities = {}
        
        # Look for capability lines (they usually start with specific patterns)
        lines = text_output.split('\n')
        for line in lines:
            # Extract capability names
            line = line.strip()
            if line and not line.startswith('┃') and not line.startswith('│') and len(line) > 3:
                # Detect actual capabilities (heuristic)
                if any(keyword in line.lower() for keyword in 
                       ['delete', 'receive', 'communicate', 'connect', 'create', 
                        'execute', 'inject', 'hook', 'registry', 'file', 'process',
                        'http', 'socket', 'persist', 'hide', 'encrypt', 'compress']):
                    capabilities[line] = {'name': line, 'description': line}
        
        return capabilities
    
    def _fallback_analysis(self, file_path: str) -> Dict:
        """
        Fallback analysis when CAPA CLI fails - uses static analysis of PE imports
        
        Args:
            file_path: Path to the binary
            
        Returns:
            Dictionary of detected capabilities
        """
        capabilities = {}
        
        if not PE_AVAILABLE:
            return capabilities
        
        try:
            pe = pefile.PE(file_path)
            
            # Analyze imports
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                imports = []
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode('utf-8', errors='ignore').lower()
                    for func in entry.imports:
                        if func.name:
                            imports.append({
                                'dll': dll_name,
                                'function': func.name.decode('utf-8', errors='ignore')
                            })
                
                # Build capability structure
                capabilities = self._categorize_imports(imports)
        
        except Exception as e:
            self.logger.debug(f"Fallback analysis error: {e}")
        
        return capabilities
    
    def _categorize_imports(self, imports: List[Dict]) -> Dict:
        """
        Categorize imported functions into capabilities
        
        Args:
            imports: List of imported functions
            
        Returns:
            Dictionary of categorized capabilities
        """
        capabilities = {}
        
        persistence_funcs = ['RegSetValueEx', 'RegCreateKey', 'SetWindowsHookEx', 'CreateServiceA']
        evasion_funcs = ['GetProcAddress', 'LoadLibrary', 'VirtualProtect', 'CreateRemoteThread',
                         'WriteProcessMemory', 'GetModuleHandle']
        cc_funcs = ['InternetOpen', 'InternetConnect', 'HttpOpenRequest', 'socket', 'connect',
                    'WSASocket', 'send', 'recv']
        exec_funcs = ['CreateProcessA', 'CreateProcessW', 'WinExec', 'ShellExecute', 'CreateThread']
        cred_funcs = ['LogonUser', 'LsaEnumerateLogonSessions']
        
        for imp in imports:
            func_name = imp.get('function', '')
            dll_name = imp.get('dll', '')
            
            if any(f in func_name for f in persistence_funcs):
                if 'persistence' not in capabilities:
                    capabilities['persistence'] = []
                capabilities['persistence'].append({
                    'name': f'Registry Persistence: {func_name}',
                    'description': f'Uses {func_name} from {dll_name}',
                    'severity': 'high'
                })
            
            if any(f in func_name for f in evasion_funcs):
                if 'defense_evasion' not in capabilities:
                    capabilities['defense_evasion'] = []
                capabilities['defense_evasion'].append({
                    'name': f'Defense Evasion: {func_name}',
                    'description': f'Uses {func_name} for code injection',
                    'severity': 'high'
                })
            
            if any(f in func_name for f in cc_funcs):
                if 'command_control' not in capabilities:
                    capabilities['command_control'] = []
                capabilities['command_control'].append({
                    'name': f'C2 Communication: {func_name}',
                    'description': f'Network communication via {func_name}',
                    'severity': 'critical'
                })
            
            if any(f in func_name for f in exec_funcs):
                if 'execution' not in capabilities:
                    capabilities['execution'] = []
                capabilities['execution'].append({
                    'name': f'Process Execution: {func_name}',
                    'description': f'Process execution via {func_name}',
                    'severity': 'high'
                })
            
            if any(f in func_name for f in cred_funcs):
                if 'credential_access' not in capabilities:
                    capabilities['credential_access'] = []
                capabilities['credential_access'].append({
                    'name': f'Credential Theft: {func_name}',
                    'description': f'Credential access via {func_name}',
                    'severity': 'critical'
                })
        
        return capabilities
    
    def _count_total_capabilities(self, capabilities: Dict) -> int:
        """Count total capabilities"""
        total = 0
        if isinstance(capabilities, dict):
            for key, value in capabilities.items():
                if isinstance(value, list):
                    total += len(value)
                elif isinstance(value, dict) and value:
                    total += 1
        return total
    
    def _format_capabilities(self, capabilities: Dict) -> List[Dict]:
        """
        Format raw capabilities into a structured list
        Extracts real capability names and attributes from CAPA output
        
        Args:
            capabilities: Raw capabilities dictionary (can be CAPA format or fallback format)
            
        Returns:
            List of formatted capability objects
        """
        formatted = []
        
        if not isinstance(capabilities, dict):
            return formatted
        
        # Severity mapping for known capabilities
        severity_map = {
            'self delete': 'CRITICAL',
            'receive data': 'CRITICAL',
            'http communication': 'CRITICAL',
            'connect to url': 'CRITICAL',
            'create http request': 'CRITICAL',
            'create process': 'HIGH',
            'process creation': 'HIGH',
            'create thread': 'HIGH',
            'write memory': 'HIGH',
            'inject': 'CRITICAL',
            'hook': 'HIGH',
            'registry': 'HIGH',
            'persistence': 'CRITICAL',
            'anti-analysis': 'HIGH',
            'anti-forensic': 'HIGH',
            'encrypt': 'HIGH',
            'compress': 'MEDIUM',
            'hide': 'HIGH',
        }
        
        for key, value in capabilities.items():
            if isinstance(value, dict):
                # Extract namespace/category from CAPA format
                namespace = value.get('namespace', '')
                capability_name = key
                
                # Determine severity based on keywords
                severity = 'MEDIUM'
                for keyword, sev in severity_map.items():
                    if keyword.lower() in capability_name.lower() or keyword.lower() in namespace.lower():
                        severity = sev
                        break
                
                # Categorize by namespace
                category = 'Capability'
                if 'anti-analysis' in namespace:
                    category = 'Defense Evasion'
                elif 'command' in namespace or 'communication' in namespace:
                    category = 'Command & Control'
                elif 'persistence' in namespace:
                    category = 'Persistence'
                elif 'process' in namespace:
                    category = 'Execution'
                elif 'http' in namespace:
                    category = 'Command & Control'
                
                formatted.append({
                    'name': capability_name,
                    'category': category,
                    'description': f"Namespace: {namespace}",
                    'severity': severity,
                    'namespace': namespace
                })
            elif isinstance(value, list):
                # Fallback format with lists of capability dicts
                for item in value:
                    if isinstance(item, dict):
                        formatted.append({
                            'name': item.get('name', 'Unknown'),
                            'category': key.replace('_', ' ').title(),
                            'description': item.get('description', ''),
                            'severity': (item.get('severity', 'medium') or 'medium').upper()
                        })
            else:
                # String format - create simple entry
                severity = 'MEDIUM'
                for keyword, sev in severity_map.items():
                    if keyword.lower() in str(key).lower() or keyword.lower() in str(value).lower():
                        severity = sev
                        break
                
                formatted.append({
                    'name': str(key),
                    'category': 'Capability',
                    'description': str(value),
                    'severity': severity
                })
        
        return formatted
    
    def _extract_behaviors(self, capabilities: Dict) -> List[Dict]:
        """
        Extract behavioral patterns from capabilities
        
        Args:
            capabilities: Dictionary of detected capabilities
            
        Returns:
            List of detected behaviors
        """
        behaviors = []
        behavior_count = {}
        
        if not isinstance(capabilities, dict):
            return behaviors
        
        # Count capabilities by category
        for key, value in capabilities.items():
            if isinstance(value, list):
                behavior_count[key] = len(value)
            elif isinstance(value, dict) and value:
                behavior_count[key] = 1
        
        # Map categories to behaviors
        behavior_mapping = {
            'persistence': {
                'name': 'Persistence',
                'description': 'Attempts to maintain presence on infected system',
                'severity': 'CRITICAL'
            },
            'defense_evasion': {
                'name': 'Defense Evasion',
                'description': 'Attempts to evade detection and analysis',
                'severity': 'CRITICAL'
            },
            'command_control': {
                'name': 'Command & Control',
                'description': 'Establishes C2 communication',
                'severity': 'CRITICAL'
            },
            'execution': {
                'name': 'Execution',
                'description': 'Executes code or commands',
                'severity': 'HIGH'
            },
            'credential_access': {
                'name': 'Credential Access',
                'description': 'Attempts to steal credentials',
                'severity': 'CRITICAL'
            }
        }
        
        for category, count in behavior_count.items():
            if count > 0 and category in behavior_mapping:
                behavior_info = behavior_mapping[category].copy()
                behavior_info['count'] = count
                behavior_info['indicators'] = count
                behaviors.append(behavior_info)
        
        # Sort by severity
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        behaviors.sort(key=lambda x: severity_order.get(x.get('severity', 'MEDIUM'), 99))
        
        return behaviors
    
    def _extract_attack_techniques(self, capabilities: Dict) -> List[Dict]:
        """
        Extract ATT&CK framework techniques from capabilities
        
        Args:
            capabilities: Dictionary of detected capabilities
            
        Returns:
            List of ATT&CK techniques
        """
        techniques = []
        
        if not isinstance(capabilities, dict):
            return techniques
        
        # MITRE ATT&CK mapping
        attack_mapping = {
            'persistence': [
                {'id': 'T1547', 'name': 'Boot or Logon Autostart Execution', 'tactic': 'Persistence'},
            ],
            'defense_evasion': [
                {'id': 'T1027', 'name': 'Obfuscated Files or Information', 'tactic': 'Defense Evasion'},
            ],
            'command_control': [
                {'id': 'T1071', 'name': 'Application Layer Protocol', 'tactic': 'Command and Control'},
            ],
            'execution': [
                {'id': 'T1059', 'name': 'Command and Scripting Interpreter', 'tactic': 'Execution'},
                {'id': 'T1106', 'name': 'Native API', 'tactic': 'Execution'},
            ],
            'credential_access': [
                {'id': 'T1110', 'name': 'Brute Force', 'tactic': 'Credential Access'},
            ]
        }
        
        # Collect detected categories
        detected_categories = [k for k, v in capabilities.items() if v]
        
        # Map to techniques
        for category in detected_categories:
            if category in attack_mapping:
                techniques.extend(attack_mapping[category])
        
        # Remove duplicates
        seen = set()
        unique_techniques = []
        for tech in techniques:
            if tech['id'] not in seen:
                seen.add(tech['id'])
                unique_techniques.append(tech)
        
        return unique_techniques
    
    def _assess_risk(self, capabilities: Dict) -> Dict:
        """
        Assess overall risk based on detected capabilities
        
        Args:
            capabilities: Dictionary of detected capabilities
            
        Returns:
            Risk assessment dictionary
        """
        risk_score = 0
        risk_factors = []
        
        if not isinstance(capabilities, dict):
            return {
                'risk_score': 0,
                'risk_level': 'MINIMAL',
                'risk_factors': [],
                'total_capabilities': 0
            }
        
        # Count capabilities by category
        category_counts = {}
        for key, value in capabilities.items():
            if isinstance(value, list):
                category_counts[key] = len(value)
            elif isinstance(value, dict) and value:
                category_counts[key] = 1
        
        # Critical categories
        critical_categories = ['command_control', 'credential_access']
        for category in critical_categories:
            if category_counts.get(category, 0) > 0:
                risk_score += 30
                risk_factors.append(f"Critical: {category.replace('_', ' ').title()}")
        
        # High categories
        high_categories = ['persistence', 'defense_evasion', 'execution']
        for category in high_categories:
            if category_counts.get(category, 0) > 0:
                risk_score += 15
                risk_factors.append(f"High: {category.replace('_', ' ').title()}")
        
        # Total capability count
        total_capabilities = sum(category_counts.values())
        
        if total_capabilities > 5:
            risk_score += 10
            risk_factors.append("Multiple suspicious capabilities detected")
        
        # Cap score at 100
        risk_score = min(100, risk_score)
        
        # Determine risk level
        if risk_score >= 80:
            risk_level = 'CRITICAL'
        elif risk_score >= 60:
            risk_level = 'HIGH'
        elif risk_score >= 40:
            risk_level = 'MEDIUM'
        elif risk_score >= 20:
            risk_level = 'LOW'
        else:
            risk_level = 'MINIMAL'
        
        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'risk_factors': risk_factors[:5],
            'total_capabilities': total_capabilities
        }
    
    def _empty_result(self) -> Dict:
        """Return empty result structure"""
        return {
            'capabilities_found': [],
            'behaviors': [],
            'techniques': [],
            'total_capabilities': 0,
            'risk_assessment': {
                'risk_score': 0,
                'risk_level': 'MINIMAL',
                'risk_factors': [],
                'total_capabilities': 0
            },
            'rules_matched': 0,
            'analysis_status': 'skipped',
            'error': 'CAPA analysis not available'
        }
    
    def _error_result(self, error_msg: str) -> Dict:
        """Return error result structure"""
        return {
            'capabilities_found': [],
            'behaviors': [],
            'techniques': [],
            'total_capabilities': 0,
            'risk_assessment': {
                'risk_score': 0,
                'risk_level': 'MINIMAL',
                'risk_factors': [],
                'total_capabilities': 0
            },
            'rules_matched': 0,
            'analysis_status': 'error',
            'error': error_msg
        }
