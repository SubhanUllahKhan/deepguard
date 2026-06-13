"""
Professional threat report generator with detailed analysis and recommendations
Handles PE executables, PDFs, Office documents, archives, and scripts
"""
from datetime import datetime
from typing import Dict, List, Any
import json

class ThreatReportGenerator:
    """Generate comprehensive threat analysis reports"""
    
    RISK_LEVELS = {
        'CRITICAL': (80, 100),
        'HIGH': (60, 79),
        'MEDIUM': (40, 59),
        'LOW': (20, 39),
        'MINIMAL': (0, 19)
    }
    
    @staticmethod
    def get_risk_level(score: float) -> str:
        """Get risk level from score"""
        try:
            score = float(score) if score else 0
            for level, (low, high) in ThreatReportGenerator.RISK_LEVELS.items():
                if low <= score <= high:
                    return level
        except (TypeError, ValueError):
            pass
        return 'UNKNOWN'
    
    @staticmethod
    def get_risk_color(score: float) -> str:
        """Get color for risk level"""
        risk_level = ThreatReportGenerator.get_risk_level(score)
        colors = {
            'CRITICAL': '#FF0000',
            'HIGH': '#FF6600',
            'MEDIUM': '#FFB600',
            'LOW': '#FFD700',
            'MINIMAL': '#00B050',
            'UNKNOWN': '#808080'
        }
        return colors.get(risk_level, '#808080')
    
    @staticmethod
    def _safe_get(data: Dict, key: str, default: Any = None) -> Any:
        """Safely get nested values from dictionary"""
        if not isinstance(data, dict):
            return default
        return data.get(key, default)
    
    @staticmethod
    def generate_summary(analysis_data: Dict) -> Dict:
        """Generate executive summary"""
        if not isinstance(analysis_data, dict):
            analysis_data = {}
        
        risk_score = float(analysis_data.get('risk_score', 0)) if analysis_data.get('risk_score') else 0
        file_type = analysis_data.get('file_type', 'unknown')
        
        summary = {
            'filename': analysis_data.get('filename', 'N/A'),
            'file_hash': analysis_data.get('file_hash', 'N/A'),
            'file_size': analysis_data.get('file_size', 0),
            'file_type': file_type,
            'risk_score': risk_score,
            'risk_level': ThreatReportGenerator.get_risk_level(risk_score),
            'timestamp': datetime.utcnow().isoformat(),
            'verdict': ThreatReportGenerator._generate_verdict(risk_score, file_type),
            'recommendation': ThreatReportGenerator._get_recommendation(risk_score)
        }
        
        return summary
    
    @staticmethod
    def _generate_verdict(score: float, file_type: str = 'unknown') -> str:
        """Generate verdict based on score and file type"""
        if score >= 80:
            return f'MALWARE - QUARANTINE IMMEDIATELY ({file_type})'
        elif score >= 60:
            return f'SUSPICIOUS - INVESTIGATE ({file_type})'
        elif score >= 40:
            return f'POTENTIALLY UNWANTED - MONITOR ({file_type})'
        else:
            return f'LIKELY BENIGN ({file_type})'
    
    @staticmethod
    def _get_recommendation(score: float) -> str:
        """Get recommendation based on risk"""
        if score >= 80:
            return 'Quarantine file immediately. Block from execution. Scan system for similar threats. Alert security team.'
        elif score >= 60:
            return 'Move to quarantine for manual review. Check for lateral movement. Update threat signatures. Investigate source.'
        elif score >= 40:
            return 'Monitor file behavior. Review access patterns. Consider blocking in firewall. Enhance logging.'
        else:
            return 'Continue normal monitoring. Recommend periodic security scans.'
    
    @staticmethod
    def generate_detailed_report(analysis_data: Dict) -> Dict:
        """Generate detailed analysis report for all file types"""
        if not isinstance(analysis_data, dict):
            analysis_data = {}
        
        report = {
            'summary': ThreatReportGenerator.generate_summary(analysis_data),
            'detection_details': ThreatReportGenerator._generate_detection_details(analysis_data),
            'behavioral_analysis': ThreatReportGenerator._generate_behavioral_analysis(analysis_data),
            'technical_indicators': ThreatReportGenerator._generate_technical_indicators(analysis_data),
            'iocs': ThreatReportGenerator._generate_iocs(analysis_data),
            'document_analysis': ThreatReportGenerator._generate_document_analysis(analysis_data),
            'specialized_findings': ThreatReportGenerator._generate_specialized_findings(analysis_data),
            'recommendations': ThreatReportGenerator._generate_recommendations(analysis_data)
        }
        
        return report
    
    @staticmethod
    def _generate_specialized_findings(analysis_data: Dict) -> Dict:
        """Extract findings from specialized file type analyzers"""
        findings = {
            'pdf_analysis': {},
            'office_analysis': {},
            'archive_analysis': {},
            'script_analysis': {},
            'email_analysis': {},
            'media_analysis': {},
            'android_analysis': {},
            'firmware_analysis': {},
            'memory_analysis': {},
            'binary_analysis': {}
        }
        
        file_type = analysis_data.get('file_type', '')
        
        # PDF Analysis
        if file_type == 'pdf':
            findings['pdf_analysis'] = {
                'has_javascript': analysis_data.get('has_javascript', False),
                'embedded_files': analysis_data.get('embedded_files', []),
                'launch_actions': analysis_data.get('launch_actions', []),
                'suspicious_objects': analysis_data.get('suspicious_objects', []),
                'metadata': analysis_data.get('metadata', {}),
            }
        
        # Office Analysis
        elif file_type == 'office':
            findings['office_analysis'] = {
                'has_macros': analysis_data.get('has_macros', False),
                'vba_macros': analysis_data.get('vba_macros', []),
                'dde_links': analysis_data.get('dde_links', []),
                'auto_exec_keywords': analysis_data.get('auto_exec_keywords', []),
                'metadata': analysis_data.get('metadata', {}),
            }
        
        # Archive Analysis
        elif file_type == 'archive':
            findings['archive_analysis'] = {
                'total_files': analysis_data.get('total_files', 0),
                'is_password_protected': analysis_data.get('is_password_protected', False),
                'executable_content': analysis_data.get('executable_content', []),
                'suspicious_names': analysis_data.get('suspicious_names', []),
                'files_in_archive': analysis_data.get('files_in_archive', [])[:10],
            }
        
        # Script Analysis
        elif file_type == 'script':
            findings['script_analysis'] = {
                'script_language': analysis_data.get('script_language', ''),
                'obfuscation_indicators': analysis_data.get('obfuscation_indicators', []),
                'encoded_payloads': analysis_data.get('encoded_payloads', []),
                'dangerous_apis': analysis_data.get('dangerous_apis', []),
                'network_indicators': analysis_data.get('network_indicators', []),
                'file_operations': analysis_data.get('file_operations', []),
            }
        
        # Email Analysis
        elif file_type == 'email':
            findings['email_analysis'] = {
                'sender': analysis_data.get('sender', ''),
                'recipient': analysis_data.get('recipient', ''),
                'subject': analysis_data.get('subject', ''),
                'attachments': analysis_data.get('attachments', []),
                'urls_in_body': analysis_data.get('urls_in_body', []),
                'spoofing_indicators': analysis_data.get('spoofing_indicators', []),
            }
        
        # Media Analysis
        elif file_type == 'media':
            findings['media_analysis'] = {
                'image_format': analysis_data.get('image_format', ''),
                'dimensions': analysis_data.get('dimensions', ''),
                'metadata': analysis_data.get('metadata', {}),
                'embedded_content': analysis_data.get('embedded_content', []),
                'steganography_hints': analysis_data.get('steganography_hints', []),
            }
        
        # Android Analysis
        elif file_type == 'android':
            findings['android_analysis'] = {
                'package_name': analysis_data.get('package_name', ''),
                'permissions': analysis_data.get('permissions', []),
                'suspicious_permissions': analysis_data.get('suspicious_permissions', []),
                'api_calls': analysis_data.get('api_calls', []),
            }
        
        # Firmware Analysis
        elif file_type == 'firmware':
            findings['firmware_analysis'] = {
                'detected_signatures': analysis_data.get('detected_signatures', []),
                'embedded_filesystems': analysis_data.get('embedded_filesystems', []),
                'credentials_hints': analysis_data.get('credentials_hints', []),
                'strings_found': analysis_data.get('strings_found', [])[:20],
            }
        
        # Memory Dump Analysis
        elif file_type == 'memory_dump':
            findings['memory_analysis'] = {
                'executable_hints': analysis_data.get('executable_hints', []),
                'network_indicators': analysis_data.get('network_indicators', []),
                'process_hints': analysis_data.get('process_hints', []),
                'strings_extracted': analysis_data.get('strings_extracted', [])[:20],
            }
        
        # Binary Analysis
        elif file_type == 'binary':
            findings['binary_analysis'] = {
                'sections': analysis_data.get('sections', {}),
                'imports': analysis_data.get('imports', []),
                'exports': analysis_data.get('exports', []),
                'packers': analysis_data.get('packers', []),
                'strings_sample': analysis_data.get('strings_sample', [])[:20],
            }
        
        # Remove empty findings
        return {k: v for k, v in findings.items() if v}
    
    @staticmethod
    def _generate_detection_details(analysis_data: Dict) -> Dict:
        """Generate detection details from various engines"""
        # Handle both old format (with 'analysis' key) and new format (direct fields)
        file_type = analysis_data.get('file_type', 'unknown')
        
        # For specialized analyzers, they don't have an 'analysis' key
        if file_type in ['pdf', 'office', 'archive', 'script', 'email', 'media', 'android', 'firmware', 'memory_dump']:
            # Specialized analyzer format - no 'analysis' key
            analysis = {}
        else:
            # Old MalwareAnalyzer format - has 'analysis' key
            analysis = analysis_data.get('analysis', {}) if isinstance(analysis_data.get('analysis'), dict) else {}
        
        details = {
            'detection_engines': [],
            'yara_signatures': [],
            'entropy_analysis': {},
            'behavioral_indicators': [],
            'packer_detected': None,
            'die_analysis': None
        }
        
        # YARA matches
        yara_data = analysis.get('yara_hits', {})
        if isinstance(yara_data, dict) and isinstance(yara_data.get('matches'), list):
            for match in yara_data['matches']:
                if isinstance(match, dict):
                    details['yara_signatures'].append({
                        'rule': match.get('rule', 'Unknown'),
                        'severity': 'HIGH',
                        'tags': match.get('tags', [])
                    })
        
        # DIE/Detect It Easy results
        die_data = analysis.get('die', {})
        if isinstance(die_data, dict):
            details['die_analysis'] = die_data
            details['packer_detected'] = die_data.get('packer') or die_data.get('filetype')
            if die_data:
                details['detection_engines'].append('DIE (Detect It Easy)')
        
        # Entropy analysis
        entropy_data = analysis.get('entropy', {})
        if isinstance(entropy_data, dict):
            details['entropy_analysis'] = entropy_data
            if entropy_data:
                details['detection_engines'].append('Entropy Analysis')
        
        return details
    
    @staticmethod
    def _generate_behavioral_analysis(analysis_data: Dict) -> Dict:
        """Generate behavioral analysis section"""
        advanced_detections = analysis_data.get('advanced_detections', {}) if isinstance(analysis_data.get('advanced_detections'), dict) else {}
        behavioral = advanced_detections.get('behavioral', {}) if isinstance(advanced_detections.get('behavioral'), dict) else {}
        
        analysis_report = {
            'suspicious_apis': [],
            'suspicious_characteristics': [],
            'suspicious_strings': [],
            'detected_behaviors': []
        }
        
        # Import analysis
        imports_data = behavioral.get('imports', {})
        if isinstance(imports_data, dict):
            api_findings = imports_data.get('findings', [])
            if isinstance(api_findings, list):
                analysis_report['suspicious_apis'] = api_findings[:10]
        
        # PE characteristics
        pe_char = behavioral.get('pe_characteristics', {})
        if isinstance(pe_char, dict):
            characteristics = pe_char.get('suspicious_characteristics', [])
            if isinstance(characteristics, list):
                analysis_report['suspicious_characteristics'] = characteristics
        
        # String analysis
        strings_data = behavioral.get('strings', {})
        if isinstance(strings_data, dict):
            string_findings = strings_data.get('findings', [])
            if isinstance(string_findings, list):
                analysis_report['suspicious_strings'] = string_findings[:10]
        
        return analysis_report
    
    @staticmethod
    def _generate_technical_indicators(analysis_data: Dict) -> Dict:
        """Generate technical indicators of compromise"""
        analysis = analysis_data.get('analysis', {}) if isinstance(analysis_data.get('analysis'), dict) else {}
        pe_metadata = analysis.get('pe_metadata', {}) if isinstance(analysis.get('pe_metadata'), dict) else {}
        
        indicators = {
            'file_format': analysis_data.get('file_type', 'Unknown'),
            'architecture': pe_metadata.get('machine_type', 'Unknown'),
            'sections': pe_metadata.get('number_of_sections', 0),
            'is_dll': pe_metadata.get('is_dll', False),
            'is_executable': pe_metadata.get('is_executable', False),
            'imports': []
        }
        
        imports = pe_metadata.get('imports', {})
        if isinstance(imports, dict):
            indicators['imports'] = list(imports.keys())[:10]
        elif isinstance(imports, list):
            indicators['imports'] = imports[:10]
        
        return indicators
    
    @staticmethod
    def _generate_document_analysis(analysis_data: Dict) -> Dict:
        """Generate analysis for document files (PDF, Office, etc)"""
        doc_analysis = {
            'pdf_findings': {},
            'office_findings': {},
            'archive_findings': {},
            'script_findings': {}
        }
        
        # Check for document-specific analysis
        if 'document_scan' in analysis_data:
            doc_scan = analysis_data['document_scan']
            if isinstance(doc_scan, dict):
                if doc_scan.get('file_type') == 'pdf':
                    doc_analysis['pdf_findings'] = {
                        'javascript_detected': any('JavaScript' in str(f) for f in doc_scan.get('findings', [])),
                        'suspicious_patterns': doc_scan.get('suspicious_patterns', []),
                        'embedded_objects': doc_scan.get('embedded_objects', [])
                    }
                elif doc_scan.get('file_type') == 'office':
                    doc_analysis['office_findings'] = {
                        'macros_detected': doc_scan.get('macros_detected', False),
                        'embedded_objects': doc_scan.get('embedded_objects', [])
                    }
                elif doc_scan.get('file_type') == 'archive':
                    doc_analysis['archive_findings'] = {
                        'suspicious_files': doc_scan.get('suspicious_files', []),
                        'files_count': len(doc_scan.get('files_in_archive', []))
                    }
        
        return doc_analysis
    
    @staticmethod
    def _generate_iocs(analysis_data: Dict) -> Dict:
        """Generate Indicators of Compromise"""
        iocs = {
            'filename': analysis_data.get('filename', 'N/A'),
            'file_hash': analysis_data.get('file_hash', 'N/A'),
            'file_size': analysis_data.get('file_size', 0),
            'file_type': analysis_data.get('file_type', 'Unknown'),
            'detection_timestamp': datetime.utcnow().isoformat(),
            'yara_rules': [],
            'urls': []
        }
        
        # Extract YARA rules
        analysis = analysis_data.get('analysis', {})
        if isinstance(analysis, dict):
            yara_data = analysis.get('yara_hits', {})
            if isinstance(yara_data, dict) and isinstance(yara_data.get('matches'), list):
                iocs['yara_rules'] = [m.get('rule', 'Unknown') for m in yara_data['matches'] if isinstance(m, dict)]
        
        return iocs
    
    @staticmethod
    def _generate_recommendations(analysis_data: Dict) -> List[str]:
        """Generate actionable recommendations"""
        risk_score = float(analysis_data.get('risk_score', 0)) if analysis_data.get('risk_score') else 0
        file_type = analysis_data.get('file_type', 'unknown').lower()
        recommendations = []
        
        if risk_score >= 80:
            recommendations.extend([
                '🔴 CRITICAL THREAT: Quarantine file immediately',
                'Isolate affected systems from network immediately',
                'Review file execution logs and access history',
                'Scan all systems for the same file hash and similar threats',
                'Check for lateral movement indicators and data exfiltration',
                'Enable enhanced monitoring for similar signatures',
                'Alert security operations center (SOC) immediately',
                'Preserve forensic evidence for further analysis'
            ])
        elif risk_score >= 60:
            recommendations.extend([
                '🟠 HIGH RISK: Move file to quarantine for analysis',
                'Review recent access and execution patterns',
                'Monitor associated processes and network connections',
                'Update endpoint protection and YARA signatures',
                'Document complete incident timeline',
                'Investigate file source and delivery method'
            ])
        elif risk_score >= 40:
            recommendations.extend([
                '🟡 MEDIUM RISK: Enhanced monitoring recommended',
                'Review file source and origin',
                'Monitor for suspicious behavior patterns',
                'Consider blocking in perimeter controls',
                'Increase logging verbosity for this file type'
            ])
        else:
            recommendations.extend([
                '🟢 LOW RISK: Continue normal security posture',
                'Maintain routine security scans',
                'Monitor for behavioral changes'
            ])
        
        # Add file-type specific recommendations
        if 'pdf' in file_type:
            recommendations.insert(len(recommendations)//2, '📄 PDF-specific: Verify PDF viewer is up to date. Consider disabling JavaScript in PDF readers.')
        elif 'office' in file_type or 'doc' in file_type or 'xls' in file_type:
            recommendations.insert(len(recommendations)//2, '📊 Office-specific: Review macro policies. Check Office update status. Monitor for macro execution.')
        elif 'archive' in file_type or 'zip' in file_type or 'rar' in file_type:
            recommendations.insert(len(recommendations)//2, '📦 Archive-specific: Extract and scan contents individually. Verify archive integrity.')
        elif 'script' in file_type or 'bat' in file_type or 'ps1' in file_type:
            recommendations.insert(len(recommendations)//2, '⚙️ Script-specific: Review script execution policies. Monitor script execution. Check PowerShell logs.')
        
        return recommendations


class ReportFormatter:
    """Format reports for different output types"""
    
    @staticmethod
    def to_json(report: Dict) -> str:
        """Convert report to JSON"""
        try:
            return json.dumps(report, indent=2, default=str)
        except Exception as e:
            return json.dumps({'error': str(e), 'report': str(report)}, indent=2)
    
    @staticmethod
    def to_html(report: Dict) -> str:
        """Convert report to HTML with proper formatting"""
        if not isinstance(report, dict):
            return '<h1>Error: Invalid report format</h1>'
        
        summary = report.get('summary', {}) if isinstance(report.get('summary'), dict) else {}
        risk_score = summary.get('risk_score', 0)
        risk_level = summary.get('risk_level', 'UNKNOWN')
        
        # Techy/Cyberpunk Colors
        colors = {
            'bg': '#0a192f',          # Dark Navy
            'container': '#112240',   # Light Navy
            'text': '#ccd6f6',        # Lightest Slate
            'text_dim': '#8892b0',    # Slate
            'accent': '#64ffda',      # Cyan / Green
            'border': '#233554',      # Navy Border
            'card_bg': '#1d2d50',     # Card Background
            'danger': '#ff5555',      # Red
            'warning': '#ffb86c',     # Orange
            'safe': '#50fa7b'         # Green
        }
        
        # Determine Status Color
        status_color = colors['safe']
        if risk_score >= 80: status_color = colors['danger']
        elif risk_score >= 60: status_color = colors['warning']
        elif risk_score >= 40: status_color = colors['warning']
        
        recommendations = report.get('recommendations', [])
        if not isinstance(recommendations, list):
            recommendations = []
        
        recommendations_html = ''.join([
            f'<div class="recommendation">• {rec}</div>' 
            for rec in recommendations if isinstance(rec, str)
        ])
        
        # Build Findings HTML
        # Behavioral
        behavioral = report.get('behavioral_analysis', {})
        beh_html = ""
        if behavioral:
            for key, val in behavioral.items():
                if isinstance(val, list) and val:
                    beh_html += f'<div class="finding-card"><span class="finding-title">{key.replace("_", " ").upper()}</span><ul>'
                    for item in val:
                         beh_html += f'<li>{str(item)}</li>'
                    beh_html += '</ul></div>'

        # Build Technical Findings HTML
        tech_details = report.get('detection_details', {})
        tech_inds = report.get('technical_indicators', {})
        iocs = report.get('iocs', {})
        
        yara_html = ""
        if iocs.get('yara_rules'):
            yara_html = "<ul>" + "".join([f"<li><code>{r}</code></li>" for r in iocs['yara_rules']]) + "</ul>"
        else:
            yara_html = "<p style='color: var(--text-dim)'>No exact known malware footings identified.</p>"
            
        imports_html = ""
        if tech_inds.get('imports'):
            imports_html = "<ul>" + "".join([f"<li><code>{i}</code></li>" for i in tech_inds['imports'][:15]]) + "</ul>"
        else:
            imports_html = "<p style='color: var(--text-dim)'>No critical imports identified.</p>"

        html = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>DeepGuard Analysis: {summary.get('filename', 'Unknown')}</title>
            <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@400;600;800&display=swap" rel="stylesheet">
            <style>
                :root {{
                    --bg: {colors['bg']};
                    --container: {colors['container']};
                    --text: {colors['text']};
                    --text-dim: {colors['text_dim']};
                    --accent: {colors['accent']};
                    --border: {colors['border']};
                    --card: {colors['card_bg']};
                    --status: {status_color};
                }}
                
                body {{
                    background-color: var(--bg);
                    color: var(--text);
                    font-family: 'Inter', sans-serif;
                    margin: 0;
                    padding: 40px 20px;
                    line-height: 1.6;
                }}
                
                .container {{
                    max-width: 1100px;
                    margin: 0 auto;
                    background: var(--container);
                    border-radius: 12px;
                    box-shadow: 0 10px 30px -10px rgba(0, 0, 0, 0.8);
                    overflow: hidden;
                    border: 1px solid var(--border);
                }}
                
                /* Header */
                .header {{
                    padding: 40px;
                    background: linear-gradient(180deg, rgba(17, 34, 64, 0.9) 0%, rgba(10, 25, 47, 1) 100%);
                    border-bottom: 1px solid var(--border);
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    position: relative;
                }}
                
                .header::before {{
                    content: "";
                    position: absolute;
                    top: 0; left: 0; width: 100%; height: 5px;
                    background: linear-gradient(90deg, var(--accent), var(--status));
                }}
                
                .logo-area h1 {{
                    font-family: 'JetBrains Mono', monospace;
                    font-size: 32px;
                    margin: 0;
                    color: var(--text);
                    letter-spacing: -1px;
                }}
                
                .logo-area span {{
                    color: var(--accent);
                }}
                
                .verdict-badge {{
                    background: rgba(0,0,0,0.5);
                    border: 2px solid var(--status);
                    color: var(--status);
                    padding: 10px 20px;
                    border-radius: 8px;
                    font-family: 'JetBrains Mono', monospace;
                    font-weight: 800;
                    font-size: 20px;
                    letter-spacing: 2px;
                    text-transform: uppercase;
                    box-shadow: 0 0 20px rgba(0,0,0,0.3);
                }}
                
                /* Sectioning */
                .section-tabs {{
                    display: flex;
                    background: rgba(0,0,0,0.2);
                    border-bottom: 1px solid var(--border);
                }}
                
                .section-tab {{
                    flex: 1;
                    padding: 20px;
                    text-align: center;
                    font-weight: 700;
                    font-size: 18px;
                    color: var(--text);
                    letter-spacing: 1px;
                    text-transform: uppercase;
                }}
                
                .section-tab.non-tech {{
                    background: linear-gradient(180deg, rgba(100,255,218,0.1) 0%, transparent 100%);
                    border-bottom: 3px solid var(--accent);
                }}
                
                .section-tab.tech {{
                    background: linear-gradient(180deg, rgba(255,85,85,0.05) 0%, transparent 100%);
                    border-left: 1px solid var(--border);
                }}
                
                /* Content Wrappers */
                .content-wrapper {{ padding: 0; }}
                
                .grid-sections {{
                    display: grid;
                    grid-template-columns: 2fr 1fr;
                    padding: 40px;
                    gap: 40px;
                }}
                
                .tech-grid {{
                    padding: 40px;
                    background: #060e17;
                    border-top: 1px solid var(--border);
                }}
                
                h2 {{
                    color: var(--text);
                    font-family: 'JetBrains Mono', monospace;
                    font-size: 22px;
                    margin-top: 0;
                    margin-bottom: 20px;
                    display: flex;
                    align-items: center;
                    gap: 10px;
                }}
                
                h2::before {{
                    content: ">>";
                    color: var(--accent);
                }}
                
                /* Tables */
                table {{
                    width: 100%;
                    border-collapse: collapse;
                    font-size: 15px;
                    margin-bottom: 30px;
                    background: rgba(0,0,0,0.2);
                    border-radius: 8px;
                    overflow: hidden;
                }}
                
                td {{
                    padding: 15px 20px;
                    border-bottom: 1px solid var(--border);
                    color: var(--text-dim);
                }}
                
                tr:last-child td {{ border-bottom: none; }}
                
                td:first-child {{
                    font-weight: 700;
                    color: var(--text);
                    width: 35%;
                    background: rgba(0,0,0,0.1);
                    font-family: 'JetBrains Mono', monospace;
                }}
                
                code {{
                    font-family: 'JetBrains Mono', monospace;
                    background: rgba(100, 255, 218, 0.1);
                    color: var(--accent);
                    padding: 4px 8px;
                    border-radius: 4px;
                    font-size: 13px;
                    word-break: break-all;
                }}
                
                /* Risk Meter */
                .risk-meter {{
                    margin-bottom: 40px;
                    text-align: center;
                    background: rgba(0,0,0,0.2);
                    padding: 30px;
                    border-radius: 12px;
                    border: 1px solid var(--border);
                }}
                
                .risk-score-large {{
                    font-size: 80px;
                    font-weight: 800;
                    color: var(--status);
                    line-height: 1;
                    font-family: 'JetBrains Mono', monospace;
                    text-shadow: 0 0 30px rgba(0,0,0,0.5);
                }}
                
                .risk-label {{
                    text-transform: uppercase;
                    letter-spacing: 3px;
                    font-size: 14px;
                    color: var(--text-dim);
                    margin-top: 15px;
                    font-weight: 700;
                }}
                
                /* Cards */
                .tech-card-grid {{
                    display: grid;
                    grid-template-columns: 1fr 1fr;
                    gap: 20px;
                }}
                
                .finding-card {{
                    background: var(--card);
                    padding: 20px;
                    border-radius: 8px;
                    margin-bottom: 15px;
                    border-left: 4px solid var(--accent);
                    box-shadow: 0 4px 15px rgba(0,0,0,0.2);
                }}
                
                .finding-title {{
                    display: block;
                    font-size: 14px;
                    text-transform: uppercase;
                    color: var(--accent);
                    font-weight: 800;
                    margin-bottom: 12px;
                    font-family: 'JetBrains Mono', monospace;
                    border-bottom: 1px solid rgba(255,255,255,0.1);
                    padding-bottom: 8px;
                }}
                
                ul {{ margin: 0; padding-left: 20px; }}
                li {{ margin-bottom: 8px; color: var(--text-dim); font-size: 14px; }}
                
                /* Recommendations */
                .recommendation {{
                    background: rgba(100, 255, 218, 0.05);
                    border: 1px solid rgba(100, 255, 218, 0.2);
                    padding: 15px 20px;
                    margin-bottom: 12px;
                    border-radius: 8px;
                    color: var(--text);
                    font-size: 15px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                }}
                
                /* Footer */
                .footer {{
                    padding: 30px;
                    border-top: 1px solid var(--border);
                    text-align: center;
                    font-size: 13px;
                    color: var(--text-dim);
                    font-family: 'JetBrains Mono', monospace;
                    background: rgba(0,0,0,0.2);
                }}
                
                .section-divider {{
                    height: 1px;
                    background: linear-gradient(90deg, transparent, var(--border), transparent);
                    margin: 40px 0;
                }}
                
                @media (max-width: 768px) {{
                    .grid-sections, .tech-card-grid {{ grid-template-columns: 1fr; }}
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <header class="header">
                    <div class="logo-area">
                        <h1>DeepGuard<span>_INTEL</span></h1>
                    </div>
                    <div class="verdict-badge">
                        {risk_level} THREAT
                    </div>
                </header>
                
                <div class="section-tabs">
                    <div class="section-tab non-tech">PART 1: NON-TECHNICAL SUMMARY</div>
                    <div class="section-tab tech">PART 2: IN-DEPTH ANALYSIS</div>
                </div>
                
                <div class="content-wrapper">
                    <!-- NON-TECHNICAL SECTION -->
                    <div class="grid-sections">
                        <div class="main-content">
                            <h2>PLAIN ENGLISH SUMMARY</h2>
                            <p style="color: var(--text); font-size: 16px; margin-bottom: 30px; line-height: 1.8; background: rgba(0,0,0,0.2); padding: 25px; border-radius: 8px; border-left: 4px solid var(--status);">
                                {summary.get('recommendation', 'Analysis complete.')}
                            </p>
                            
                            <h2>FILE INFORMATION</h2>
                            <table>
                                <tr><td>FILE NAME</td><td>{summary.get('filename', 'N/A')}</td></tr>
                                <tr><td>FILE TYPE</td><td>{summary.get('file_type', 'Unknown').upper()}</td></tr>
                                <tr><td>FILE SIZE</td><td>{summary.get('file_size', 0):,} BYTES</td></tr>
                            </table>
                            
                            <h2>WHAT SHOULD YOU DO?</h2>
                            {recommendations_html}
                        </div>
                        
                        <aside class="sidebar">
                            <div class="risk-meter">
                                <div class="risk-score-large">{int(risk_score)}</div>
                                <div class="risk-label">DANGER METER (0-100)</div>
                            </div>
                            
                            <h2>DETECTED BEHAVIORS</h2>
                            {beh_html if beh_html else '<div class="finding-card" style="border-left-color: var(--safe);"><span class="finding-title">STATUS</span>No unusual actions were caught on camera.</div>'}
                        </aside>
                    </div>
                    
                    <!-- TECHNICAL SECTION -->
                    <div class="tech-grid" id="tech-details">
                        <div style="text-align: center; margin-bottom: 40px;">
                            <h2 style="justify-content: center; font-size: 28px; color: var(--text-dim);">// FORENSIC TECHNICAL DATA //</h2>
                            <p style="color: var(--text-dim); font-size: 14px;">The following data is intended for cybersecurity analysts and reverse engineers.</p>
                        </div>
                        
                        <div class="tech-card-grid">
                            <div>
                                <h2>CRYPTOGRAPHIC HASHES</h2>
                                <table>
                                    <tr><td>SHA-256</td><td><code>{summary.get('file_hash', 'N/A')}</code></td></tr>
                                    <tr><td>DETECTION ENGINES</td><td><code>{", ".join(tech_details.get('detection_engines', ['None Detected']))}</code></td></tr>
                                    <tr><td>ARCHITECTURE</td><td><code>{tech_inds.get('architecture', 'Unknown')}</code></td></tr>
                                </table>
                            </div>
                            
                            <div>
                                <h2>KNOWN MALWARE SIGNATURES</h2>
                                <div class="finding-card" style="border-left-color: #ff5555; background: rgba(255,85,85,0.05);">
                                    <span class="finding-title" style="color: #ff5555;">YARA Matches</span>
                                    {yara_html}
                                </div>
                            </div>
                        </div>
                        
                        <div class="section-divider"></div>
                        
                        <div class="tech-card-grid">
                            <div>
                                <h2>SYSTEM IMPORTS (APIS)</h2>
                                <div class="finding-card" style="border-left-color: var(--text-dim);">
                                    <span class="finding-title">Libraries Loaded</span>
                                    {imports_html}
                                </div>
                            </div>
                            
                            <div>
                                <h2>SPECIALIZED ANALYSIS</h2>
                                <div class="finding-card" style="border-left-color: var(--warning);">
                                    <span class="finding-title">Technical Indicators</span>
                                    <ul>
                                        <li>Is Executable: <code>{tech_inds.get('is_executable', False)}</code></li>
                                        <li>Is DLL: <code>{tech_inds.get('is_dll', False)}</code></li>
                                        <li>Total Sections: <code>{tech_inds.get('sections', 0)}</code></li>
                                    </ul>
                                </div>
                            </div>
                        </div>
                        
                        <div style="margin-top: 50px; text-align: center; font-size: 12px; color: var(--border);">
                            <p><strong>REPORT GENERATED:</strong> {summary.get('timestamp', 'N/A')}</p>
                            <p><strong>ANALYSIS ENGINE:</strong> DeepGuard Automated Defense Engine v2.0</p>
                        </div>
                    </div>
                </div>
                
                <footer class="footer">
                    CONFIDENTIAL // DEEPGUARD SECURITY REPORT // FOR INTERNAL USE ONLY
                </footer>
            </div>
        </body>
        </html>
        """
        return html
