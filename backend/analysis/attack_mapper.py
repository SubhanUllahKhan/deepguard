"""
MITRE ATT&CK Framework Mapping Module
Maps detected indicators to MITRE ATT&CK techniques and tactics
"""

from typing import Dict, List, Set
from collections import defaultdict


class ATTACKFramework:
    """Maps malware indicators to MITRE ATT&CK techniques"""
    
    # Mapping of indicators to ATT&CK techniques
    API_TO_ATTACK = {
        'CreateRemoteThread': {
            'technique': 'T1055.001',
            'technique_name': 'Process Injection: Dynamic-link Library Injection',
            'tactic': 'Defense Evasion',
            'severity': 'CRITICAL',
        },
        'WriteProcessMemory': {
            'technique': 'T1055.001',
            'technique_name': 'Process Injection: Dynamic-link Library Injection',
            'tactic': 'Defense Evasion',
            'severity': 'CRITICAL',
        },
        'ReadProcessMemory': {
            'technique': 'T1057',
            'technique_name': 'Process Discovery',
            'tactic': 'Discovery',
            'severity': 'HIGH',
        },
        'VirtualAllocEx': {
            'technique': 'T1055.001',
            'technique_name': 'Process Injection: Virtual Memory Manipulation',
            'tactic': 'Defense Evasion',
            'severity': 'CRITICAL',
        },
        'SetWindowsHookEx': {
            'technique': 'T1056.004',
            'technique_name': 'Input Capture: Keystroke Logging',
            'tactic': 'Collection',
            'severity': 'CRITICAL',
        },
        'GetProcAddress': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'LoadLibrary': {
            'technique': 'T1055.001',
            'technique_name': 'Exec via DLL',
            'tactic': 'Defense Evasion',
            'severity': 'HIGH',
        },
        'ShellExecute': {
            'technique': 'T1059.003',
            'technique_name': 'Command and Scripting Interpreter: Windows Command Shell',
            'tactic': 'Execution',
            'severity': 'HIGH',
        },
        'CreateProcess': {
            'technique': 'T1059.003',
            'technique_name': 'Command and Scripting Interpreter',
            'tactic': 'Execution',
            'severity': 'HIGH',
        },
        'RegCreateKeyEx': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'RegSetValueEx': {
            'technique': 'T1112',
            'technique_name': 'Modify Registry',
            'tactic': 'Defense Evasion',
            'severity': 'HIGH',
        },
        'InternetConnect': {
            'technique': 'T1071.001',
            'technique_name': 'Application Layer Protocol: Web Protocols',
            'tactic': 'Command and Control',
            'severity': 'CRITICAL',
        },
        'URLDownloadToFile': {
            'technique': 'T1105',
            'technique_name': 'Ingress Tool Transfer',
            'tactic': 'Command and Control',
            'severity': 'CRITICAL',
        },
        'WSASocket': {
            'technique': 'T1071',
            'technique_name': 'Application Layer Protocol',
            'tactic': 'Command and Control',
            'severity': 'HIGH',
        },
        'connect': {
            'technique': 'T1071',
            'technique_name': 'Application Layer Protocol',
            'tactic': 'Command and Control',
            'severity': 'MEDIUM',
        },
    }
    
    COMMAND_TO_ATTACK = {
        'cmd.exe': {
            'technique': 'T1059.003',
            'technique_name': 'Command and Scripting Interpreter: Windows Command Shell',
            'tactic': 'Execution',
            'severity': 'HIGH',
        },
        'powershell': {
            'technique': 'T1059.001',
            'technique_name': 'Command and Scripting Interpreter: PowerShell',
            'tactic': 'Execution',
            'severity': 'HIGH',
        },
        'rundll32': {
            'technique': 'T1218.011',
            'technique_name': 'System Binary Proxy Execution: Rundll32',
            'tactic': 'Defense Evasion',
            'severity': 'CRITICAL',
        },
        'schtasks': {
            'technique': 'T1053.005',
            'technique_name': 'Scheduled Task/Job: Scheduled Task',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'taskkill': {
            'technique': 'T1562.001',
            'technique_name': 'Impair Defenses: Disable or Modify Tools',
            'tactic': 'Defense Evasion',
            'severity': 'MEDIUM',
        },
        'reg add': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution: Registry Run Keys',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'reg delete': {
            'technique': 'T1112',
            'technique_name': 'Modify Registry',
            'tactic': 'Defense Evasion',
            'severity': 'MEDIUM',
        },
        'wmic': {
            'technique': 'T1047',
            'technique_name': 'Windows Management Instrumentation',
            'tactic': 'Execution',
            'severity': 'HIGH',
        },
        'certutil': {
            'technique': 'T1140',
            'technique_name': 'Deobfuscate/Decode Files or Information',
            'tactic': 'Defense Evasion',
            'severity': 'HIGH',
        },
        'bitsadmin': {
            'technique': 'T1197',
            'technique_name': 'BITS Job',
            'tactic': 'Defense Evasion',
            'severity': 'HIGH',
        },
        'netsh': {
            'technique': 'T1562.004',
            'technique_name': 'Impair Defenses: Disable or Modify System Firewall',
            'tactic': 'Defense Evasion',
            'severity': 'MEDIUM',
        },
        'systeminfo': {
            'technique': 'T1082',
            'technique_name': 'System Information Discovery',
            'tactic': 'Discovery',
            'severity': 'LOW',
        },
        'ipconfig': {
            'technique': 'T1016',
            'technique_name': 'System Network Configuration Discovery',
            'tactic': 'Discovery',
            'severity': 'LOW',
        },
        'whoami': {
            'technique': 'T1033',
            'technique_name': 'System Owner/User Discovery',
            'tactic': 'Discovery',
            'severity': 'LOW',
        },
        'net user': {
            'technique': 'T1087',
            'technique_name': 'Account Discovery',
            'tactic': 'Discovery',
            'severity': 'MEDIUM',
        },
        'net share': {
            'technique': 'T1135',
            'technique_name': 'Network Share Discovery',
            'tactic': 'Discovery',
            'severity': 'MEDIUM',
        },
        'psexec': {
            'technique': 'T1570',
            'technique_name': 'Lateral Tool Transfer',
            'tactic': 'Lateral Movement',
            'severity': 'HIGH',
        },
        'mimikatz': {
            'technique': 'T1110.004',
            'technique_name': 'Brute Force: Credential Stuffing',
            'tactic': 'Credential Access',
            'severity': 'CRITICAL',
        },
        'procdump': {
            'technique': 'T1003.001',
            'technique_name': 'OS Credential Dumping: LSASS Memory',
            'tactic': 'Credential Access',
            'severity': 'CRITICAL',
        },
    }
    
    FILE_PATH_TO_ATTACK = {
        '\\appdata\\': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        '\\temp\\': {
            'technique': 'T1083',
            'technique_name': 'File and Directory Discovery',
            'tactic': 'Discovery',
            'severity': 'MEDIUM',
        },
        '\\startup\\': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        '\\windows\\': {
            'technique': 'T1112',
            'technique_name': 'Modify System Files',
            'tactic': 'Defense Evasion',
            'severity': 'MEDIUM',
        },
    }
    
    REGISTRY_TO_ATTACK = {
        'run': {
            'technique': 'T1547.001',
            'technique_name': 'Registry Run Keys',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'runonce': {
            'technique': 'T1547.001',
            'technique_name': 'Registry Run Keys',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'startup': {
            'technique': 'T1547.001',
            'technique_name': 'Boot or Logon Autostart Execution',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'services': {
            'technique': 'T1543.003',
            'technique_name': 'Create or Modify System Process: Windows Service',
            'tactic': 'Persistence',
            'severity': 'CRITICAL',
        },
        'shell': {
            'technique': 'T1547.015',
            'technique_name': 'Boot or Logon Initialization Scripts',
            'tactic': 'Persistence',
            'severity': 'HIGH',
        },
        'winlogon': {
            'technique': 'T1547.008',
            'technique_name': 'Boot or Logon Autostart Execution: Winlogon Helper DLL',
            'tactic': 'Persistence',
            'severity': 'CRITICAL',
        },
    }
    
    TACTIC_DESCRIPTIONS = {
        'Reconnaissance': 'Gathering information about targets',
        'Resource Development': 'Creating infrastructure and tools',
        'Initial Access': 'Getting initial foothold',
        'Execution': 'Running code to achieve objectives',
        'Persistence': 'Maintaining presence in victim environment',
        'Privilege Escalation': 'Gaining higher-level permissions',
        'Defense Evasion': 'Avoiding detection and analysis',
        'Credential Access': 'Obtaining credentials',
        'Discovery': 'Learning about victim environment',
        'Lateral Movement': 'Moving through network',
        'Collection': 'Gathering data of interest',
        'Command and Control': 'Communicating with compromised systems',
        'Exfiltration': 'Stealing data',
        'Impact': 'Disrupting or destroying systems',
    }
    
    def __init__(self):
        self.techniques_found: Set[str] = set()
        self.tactics_used: Set[str] = set()
        self.attack_chain = []
    
    def map_iocs_to_attack(self, iocs: Dict) -> Dict:
        """Map all IOCs to ATT&CK techniques"""
        attack_mapping = {
            'techniques_found': [],
            'tactics_used': set(),
            'attack_chain': [],
            'severity_distribution': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0},
            'threat_profile': {},
        }
        
        # Map APIs
        if 'suspicious_apis' in iocs:
            for api in iocs['suspicious_apis']:
                if api['api'] in self.API_TO_ATTACK:
                    attack_info = self.API_TO_ATTACK[api['api']]
                    attack_mapping['techniques_found'].append(attack_info)
                    attack_mapping['tactics_used'].add(attack_info['tactic'])
                    attack_mapping['severity_distribution'][attack_info['severity']] += 1
        
        # Map Commands
        if 'command_lines' in iocs:
            for cmd in iocs['command_lines']:
                cmd_name = cmd.get('base_command', '').lower()
                if cmd_name in self.COMMAND_TO_ATTACK:
                    attack_info = self.COMMAND_TO_ATTACK[cmd_name]
                    attack_mapping['techniques_found'].append(attack_info)
                    attack_mapping['tactics_used'].add(attack_info['tactic'])
                    attack_mapping['severity_distribution'][attack_info['severity']] += 1
        
        # Map File Paths
        if 'file_paths' in iocs:
            for path in iocs['file_paths']:
                path_lower = path.get('path', '').lower()
                for key, info in self.FILE_PATH_TO_ATTACK.items():
                    if key in path_lower:
                        attack_mapping['techniques_found'].append(info)
                        attack_mapping['tactics_used'].add(info['tactic'])
                        attack_mapping['severity_distribution'][info['severity']] += 1
                        break
        
        # Map Registry Keys
        if 'registry_keys' in iocs:
            for reg_key in iocs['registry_keys']:
                key_lower = reg_key.get('key', '').lower()
                for key, info in self.REGISTRY_TO_ATTACK.items():
                    if key in key_lower:
                        attack_mapping['techniques_found'].append(info)
                        attack_mapping['tactics_used'].add(info['tactic'])
                        attack_mapping['severity_distribution'][info['severity']] += 1
                        break
        
        # Remove duplicates from techniques
        unique_techniques = {}
        for tech in attack_mapping['techniques_found']:
            key = tech['technique']
            if key not in unique_techniques:
                unique_techniques[key] = tech
        
        attack_mapping['techniques_found'] = list(unique_techniques.values())
        attack_mapping['tactics_used'] = sorted(list(attack_mapping['tactics_used']))
        
        # Generate attack chain
        attack_mapping['attack_chain'] = self._generate_attack_chain(attack_mapping)
        
        # Generate threat profile
        attack_mapping['threat_profile'] = self._generate_threat_profile(attack_mapping)
        
        return attack_mapping
    
    def _generate_attack_chain(self, mapping: Dict) -> List[Dict]:
        """Generate logical attack chain from techniques"""
        # Define typical attack progression
        tactic_order = [
            'Reconnaissance', 'Resource Development', 'Initial Access',
            'Execution', 'Persistence', 'Privilege Escalation',
            'Defense Evasion', 'Credential Access', 'Discovery',
            'Lateral Movement', 'Collection', 'Command and Control',
            'Exfiltration', 'Impact'
        ]
        
        chain = []
        for tactic in tactic_order:
            if tactic in mapping['tactics_used']:
                techniques = [t for t in mapping['techniques_found'] if t['tactic'] == tactic]
                if techniques:
                    chain.append({
                        'tactic': tactic,
                        'description': self.TACTIC_DESCRIPTIONS.get(tactic, ''),
                        'techniques': techniques,
                    })
        
        return chain
    
    def _generate_threat_profile(self, mapping: Dict) -> Dict:
        """Generate threat actor profile based on techniques"""
        profile = {
            'attack_sophistication': 'Unknown',
            'likely_objectives': [],
            'threat_actor_likely_type': 'Unknown',
            'motivation_indicators': [],
        }
        
        tactics = mapping['tactics_used']
        severity_dist = mapping['severity_distribution']
        
        # Determine sophistication
        if 'Credential Access' in tactics and 'Lateral Movement' in tactics:
            profile['attack_sophistication'] = 'Advanced'
            profile['threat_actor_likely_type'] = 'APT/Targeted'
        elif 'Persistence' in tactics and 'Command and Control' in tactics:
            profile['attack_sophistication'] = 'Intermediate'
            profile['threat_actor_likely_type'] = 'Cybercriminal'
        else:
            profile['attack_sophistication'] = 'Basic'
            profile['threat_actor_likely_type'] = 'Generic Malware/Trojan'
        
        # Determine objectives
        if 'Collection' in tactics or 'Exfiltration' in tactics:
            profile['likely_objectives'].append('Data Theft')
        if 'Impact' in tactics:
            profile['likely_objectives'].append('System Disruption')
        if 'Persistence' in tactics and 'Command and Control' in tactics:
            profile['likely_objectives'].append('Botnet/Zombie')
        if 'Credential Access' in tactics:
            profile['likely_objectives'].append('Account Compromise')
        
        # Determine motivation
        if severity_dist['CRITICAL'] > 0:
            profile['motivation_indicators'].append('High-impact operations')
        if 'Initial Access' in tactics and 'Persistence' in tactics:
            profile['motivation_indicators'].append('Long-term presence')
        
        return profile
    
    def get_technique_details(self, technique_id: str) -> Dict:
        """Get detailed information about a technique"""
        all_mappings = {
            **self.API_TO_ATTACK,
            **self.COMMAND_TO_ATTACK,
            **self.FILE_PATH_TO_ATTACK,
            **self.REGISTRY_TO_ATTACK,
        }
        
        for indicator, info in all_mappings.items():
            if info.get('technique') == technique_id:
                return {
                    'indicator': indicator,
                    **info,
                    'mitre_url': f"https://attack.mitre.org/techniques/{technique_id.split('.')[0]}/",
                }
        
        return {'error': f'Technique {technique_id} not found'}


class ATTCKMapper:
    """
    Lightweight adapter used by `MalwareAnalyzer` to map CAPA techniques
    into a higher‑level ATT&CK summary suitable for the web UI.

    It wraps `ATTACKFramework` and exposes a `map_techniques()` API that
    accepts the list returned from CAPA (typically technique IDs or
    technique objects) and returns a structure with:

    {
        "techniques": [ ... detailed techniques ... ],
        "tactics": [ ... unique tactic names ... ],
        "threat_profile": { ... high‑level profile ... }
    }
    """

    def __init__(self):
        self.framework = ATTACKFramework()

    def map_techniques(self, capa_techniques: List) -> Dict:
        """
        Map CAPA techniques (strings or dicts) into ATT&CK details.

        Args:
            capa_techniques: list like ["T1059.003", ...] or
                             [{"id": "T1059.003", ...}, ...]
        """
        detailed = []
        for t in capa_techniques or []:
            if isinstance(t, str):
                tech_id = t
            elif isinstance(t, dict):
                tech_id = t.get("id") or t.get("technique") or ""
            else:
                tech_id = ""

            if not tech_id:
                continue

            info = self.framework.get_technique_details(tech_id)
            # `get_technique_details` returns an error dict if unknown; skip those.
            if "error" not in info:
                detailed.append(info)

        # Derive tactics from mapped techniques
        tactics = sorted(
            {t.get("tactic") for t in detailed if t.get("tactic")}
        )

        # Build a minimal mapping object to reuse ATTACKFramework's
        # threat‑profiling logic.
        severity_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for t in detailed:
            sev = t.get("severity")
            if sev in severity_dist:
                severity_dist[sev] += 1

        tmp_mapping = {
            "tactics_used": tactics,
            "severity_distribution": severity_dist,
            "techniques_found": [],  # not needed for profile today
        }

        threat_profile = self.framework._generate_threat_profile(tmp_mapping)

        return {
            "techniques": detailed,
            "tactics": tactics,
            "threat_profile": threat_profile,
        }