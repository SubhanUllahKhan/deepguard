"""
Advanced Reporting Engine
Generates professional PDF, Excel, and HTML reports with charts and detailed analysis
"""

from io import BytesIO
import json
from datetime import datetime
from typing import Dict, List
import base64

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib import colors
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak, Image
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils.dataframe import dataframe_to_rows
    OPENPYXL_AVAILABLE = True
except ImportError:
    OPENPYXL_AVAILABLE = False


class AdvancedReportGenerator:
    """Generate professional analysis reports in multiple formats"""
    
    RISK_COLORS = {
        'CRITICAL': '#DC143C',
        'HIGH': '#FF6347',
        'MEDIUM': '#FFA500',
        'LOW': '#FFD700',
        'MINIMAL': '#90EE90',
    }
    
    def __init__(self):
        self.filename = None
        self.analysis_data = None
    
    def generate_pdf_report(self, analysis_data: Dict, filename: str = None) -> bytes:
        """Generate detailed PDF report with charts and analysis"""
        if not REPORTLAB_AVAILABLE:
            raise ImportError("reportlab not installed. Install with: pip install reportlab")
        
        self.analysis_data = analysis_data
        self.filename = filename or analysis_data.get('filename', 'analysis')
        
        # Create PDF document
        pdf_buffer = BytesIO()
        doc = SimpleDocTemplate(pdf_buffer, pagesize=letter)
        story = []
        
        # Styles
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a1a'),
            spaceAfter=30,
            alignment=TA_CENTER,
            fontName='Helvetica-Bold'
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#333333'),
            spaceAfter=12,
            spaceBefore=12,
            fontName='Helvetica-Bold'
        )
        
        # Title
        title = Paragraph("MALWARE ANALYSIS REPORT", title_style)
        story.append(title)
        story.append(Spacer(1, 0.3*inch))
        
        # Executive Summary
        sec = self._build_executive_summary(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # File Information
        sec = self._build_file_info_table(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # Risk Assessment
        sec = self._build_risk_assessment(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # CAPA Behavior Analysis
        sec = self._build_capa_section(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # Add page break
        story.append(PageBreak())

        # IOC Analysis
        sec = self._build_ioc_section(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # ATT&CK Techniques
        sec = self._build_attack_section(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # Evasion Techniques
        sec = self._build_evasion_section(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # Detection Results
        sec = self._build_detections_section(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        story.append(Spacer(1, 0.2*inch))

        # Recommendations
        sec = self._build_recommendations(styles, heading_style)
        if isinstance(sec, list):
            story.extend(sec)
        else:
            story.append(sec)
        
        # Build PDF
        doc.build(story)
        pdf_buffer.seek(0)
        return pdf_buffer.getvalue()
    
    def generate_excel_report(self, analysis_data: Dict, filename: str = None) -> bytes:
        """Generate Excel report with multiple sheets"""
        if not OPENPYXL_AVAILABLE:
            raise ImportError("openpyxl not installed. Install with: pip install openpyxl")
        
        self.analysis_data = analysis_data
        self.filename = filename or analysis_data.get('filename', 'analysis')
        
        wb = Workbook()
        wb.remove(wb.active)  # Remove default sheet
        
        # Sheet 1: Summary
        self._build_summary_sheet(wb, analysis_data)
        
        # Sheet 2: IOCs
        self._build_ioc_sheet(wb, analysis_data)
        
        # Sheet 3: ATT&CK Techniques
        self._build_attack_sheet(wb, analysis_data)
        
        # Sheet 4: Detections
        self._build_detections_sheet(wb, analysis_data)
        
        # Sheet 5: Raw Data
        self._build_raw_data_sheet(wb, analysis_data)
        
        # Export to bytes
        excel_buffer = BytesIO()
        wb.save(excel_buffer)
        excel_buffer.seek(0)
        return excel_buffer.getvalue()
    
    def generate_html_report(self, analysis_data: Dict) -> str:
        """Generate interactive HTML report with User-Friendly Explanations & DeepGuard Theme"""
        self.analysis_data = analysis_data
        
        # Helper to safely get nested dicts
        def safe_get(d, keys, default=None):
            for key in keys:
                if isinstance(d, dict):
                    d = d.get(key, default)
                else:
                    return default
            return d

        risk_score = analysis_data.get('risk_score', 0)
        risk_level = analysis_data.get('risk_level', 'UNKNOWN')
        filename = analysis_data.get('filename', 'Unknown')
        file_hash = analysis_data.get('file_hash', 'N/A')
        file_size = analysis_data.get('file_size', 0)
        md5_hash = analysis_data.get('md5', 'N/A')
        if md5_hash == 'N/A': md5_hash = file_hash 
        
        # Scale Score to 1-10
        scaled_score = risk_score / 10.0
        
        # Colors - Soft Tech Palette
        colors = {
            'bg': '#0f172a',          # Slate 900
            'container': '#1e293b',   # Slate 800
            'text': '#f8fafc',        # Slate 50
            'text_dim': '#94a3b8',    # Slate 400
            'accent': '#38bdf8',      # Sky 400
            'border': '#334155',      # Slate 700
            'card_bg': '#020617',     # Slate 950
            'danger': '#ef4444',      # Red 500
            'warning': '#f59e0b',     # Amber 500
            'safe': '#10b981',        # Emerald 500
            'purple': '#a855f7'       # Purple 500
        }
        
        status_color = colors['safe']
        if risk_score >= 80: status_color = colors['danger']
        elif risk_score >= 60: status_color = colors['warning']
        elif risk_score >= 40: status_color = colors['warning']

        # Parsing Recommendation
        recommendation = safe_get(analysis_data, ['threat_report', 'summary', 'recommendation'], 'Analysis complete.')
        try:
             if isinstance(recommendation, str) and recommendation.startswith('{'):
                 rec_json = json.loads(recommendation)
                 recommendation = rec_json.get('summary', {}).get('recommendation', recommendation)
        except: pass
        
        # Verdict
        verdict = safe_get(analysis_data, ['threat_report', 'summary', 'verdict'], risk_level)

        # Technical Analysis Data Extraction
        
        # 1. CAPA
        capa = analysis_data.get('capa_analysis', {})
        capa_capabilities = capa.get('capabilities_found', []) if capa else []
        
        # 2. YARA
        yara_matches = []
        yara_data = safe_get(analysis_data, ['analysis', 'yara_hits', 'matches']) or safe_get(analysis_data, ['yara_hits', 'matches'])
        if isinstance(yara_data, list):
             yara_matches = [m.get('rule') for m in yara_data if isinstance(m, dict)]
        
        # 3. Entropy / Sections
        pe_metadata = safe_get(analysis_data, ['analysis', 'pe_metadata']) or safe_get(analysis_data, ['full_analysis', 'pe_metadata']) or {}
        sections = pe_metadata.get('sections', [])
        
        # 4. Strings (Robust Handling)
        strings_raw = analysis_data.get('strings')
        strings_list = []
        if isinstance(strings_raw, list):
            strings_list = strings_raw
        elif isinstance(strings_raw, dict):
            strings_list = list(strings_raw.values())
            
        # 5. Network (IOCs)
        ioc_analysis = analysis_data.get('ioc_analysis', {})
        if isinstance(ioc_analysis, str): 
            try: ioc_analysis = json.loads(ioc_analysis)
            except: ioc_analysis = {}
            
        ips = ioc_analysis.get('ips', [])
        domains = ioc_analysis.get('domains', [])
        
        # 6. Dynamic Sandbox Analysis
        dynamic_data = analysis_data.get('dynamic_analysis', {})
        dynamic_score = dynamic_data.get('info', {}).get('score', 0) if isinstance(dynamic_data, dict) else 0
        dynamic_signatures = dynamic_data.get('signatures', []) if isinstance(dynamic_data, dict) else []
        
        # Build Signatures HTML
        sig_html = ""
        if dynamic_signatures:
            for sig in dynamic_signatures:
                sev = sig.get('severity', 1)
                s_color = colors['danger'] if sev > 2 else colors['warning'] if sev > 1 else colors['accent']
                sig_html += f"""
                <div class="card" style="margin-bottom: 12px; border-left: 4px solid {s_color}">
                    <div style="font-weight: bold; color: {s_color}; margin-bottom: 4px;">{sig.get('name', 'Detection')}</div>
                    <div style="font-size: 13px; color: var(--text-dim);">{sig.get('description', '')}</div>
                </div>
                """
        else:
             sig_html = '<div class="text-dim text-sm italic">No red flags displayed during sandbox execution.</div>'
             
        # Build Process HTML
        processes = dynamic_data.get('behavior', {}).get('processes', []) if isinstance(dynamic_data, dict) else []
        proc_html = ""
        if processes:
             for p in processes[:15]:  # limit to 15 to prevent huge html
                  proc_html += f"""
                  <div style="font-family: 'JetBrains Mono', monospace; font-size: 12px; margin-bottom: 8px; padding: 10px; background: rgba(56, 189, 248, 0.05); border-left: 2px solid var(--accent); border-radius: 4px;">
                      <span style="color: var(--accent); font-weight: bold;">PID {p.get('process_id', '???')}</span> - <span style="color: var(--text);">{p.get('process_name', 'Unknown')}</span>
                      <br><span style="color: var(--text-dim);">{p.get('command_line', '')}</span>
                  </div>
                  """
        else:
             proc_html = '<div class="text-dim text-sm italic">No processes spawned or tracked.</div>'

        # Build Network HTML (Sandbox specific)
        dyn_network = dynamic_data.get('network', {}) if isinstance(dynamic_data, dict) else {}
        dyn_domains = dyn_network.get('domains', [])
        dyn_ips = dyn_network.get('hosts', []) or dyn_network.get('ips', [])
        net_html = ""
        if dyn_domains or dyn_ips:
             net_html += "<div class='grid grid-2' style='gap: 16px;'>"
             if dyn_domains:
                   net_html += "<div><h4 style='margin: 0 0 8px 0; color: var(--accent); font-size: 14px;'>Contacted Domains</h4><ul style='margin:0; padding-left: 20px; color: var(--text-dim); font-family: monospace; font-size: 12px;'>"
                   for d in dyn_domains[:10]:
                       domain_name = d.get('domain', str(d)) if isinstance(d, dict) else str(d)
                       net_html += f"<li>{domain_name}</li>"
                   net_html += "</ul></div>"
             if dyn_ips:
                   net_html += "<div><h4 style='margin: 0 0 8px 0; color: var(--safe); font-size: 14px;'>Contacted IPs</h4><ul style='margin:0; padding-left: 20px; color: var(--text-dim); font-family: monospace; font-size: 12px;'>"
                   for i in dyn_ips[:10]:
                       ip_addr = i.get('ip', str(i)) if isinstance(i, dict) else str(i)
                       net_html += f"<li>{ip_addr}</li>"
                   net_html += "</ul></div>"
             net_html += "</div>"
        else:
             net_html = '<div class="text-dim text-sm italic">No outgoing network connections captured.</div>'

        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DeepGuard Report: {filename}</title>
    <link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
    <style>
        :root {{
            --bg: {colors['bg']};
            --panel: {colors['container']};
            --text: {colors['text']};
            --text-dim: {colors['text_dim']};
            --accent: {colors['accent']};
            --border: {colors['border']};
            --card: {colors['card_bg']};
            --status: {status_color};
            --danger: {colors['danger']};
            --warning: {colors['warning']};
            --safe: {colors['safe']};
            --purple: {colors['purple']};
        }}
        
        * {{ box-sizing: border-box; }}
        
        body {{
            background-color: var(--bg);
            color: var(--text);
            font-family: 'Inter', sans-serif;
            margin: 0;
            padding: 40px 20px;
            line-height: 1.6;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        
        /* Header */
        header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 40px;
            padding-bottom: 20px;
            border-bottom: 1px solid var(--border);
        }}
        
        .brand {{
            font-size: 24px;
            font-weight: 700;
            letter-spacing: -0.5px;
        }}
        .brand span {{ color: var(--accent); }}
        
        .meta {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            color: var(--text-dim);
            text-align: right;
        }}

        /* Tabs */
        .tabs {{
            display: flex;
            gap: 10px;
            padding: 4px;
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 8px;
            margin-bottom: 30px;
            width: fit-content;
        }}
        
        .tab {{
            padding: 8px 16px;
            border-radius: 6px;
            cursor: pointer;
            font-size: 14px;
            font-weight: 500;
            color: var(--text-dim);
            transition: all 0.2s;
        }}
        
        .tab:hover {{ color: var(--text); }}
        .tab.active {{
            background: var(--bg);
            color: var(--text);
            box-shadow: 0 1px 3px rgba(0,0,0,0.2);
        }}
        
        /* Grid */
        .grid {{
            display: grid;
            gap: 24px;
        }}
        .grid-2 {{ grid-template-columns: 1fr 1fr; }}
        .grid-3 {{ grid-template-columns: 1fr 1fr 1fr; }}
        
        /* Cards */
        .card {{
            background: var(--panel);
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 24px;
            display: flex;
            flex-direction: column;
        }}
        
        .card-header {{
            margin-bottom: 20px;
        }}
        
        .card-title {{
            font-size: 16px;
            font-weight: 600;
            color: var(--text);
            display: flex;
            align-items: center;
            gap: 8px;
        }}
        
        .card-subtitle {{
            font-size: 12px;
            color: var(--text-dim);
            margin-top: 4px;
        }}

        /* Typography */
        h1 {{ font-size: 28px; font-weight: 800; margin: 0; }}
        h2 {{ font-size: 18px; font-weight: 600; margin: 0 0 16px 0; color: var(--text); }}
        
        .font-mono {{ font-family: 'JetBrains Mono', monospace; }}
        .text-sm {{ font-size: 14px; }}
        .text-xs {{ font-size: 12px; }}
        .text-dim {{ color: var(--text-dim); }}
        
        /* Components */
        .badge {{
            display: inline-flex;
            align-items: center;
            padding: 4px 10px;
            border-radius: 9999px;
            font-size: 12px;
            font-weight: 600;
            border: 1px solid transparent;
        }}
        
        .badge-danger {{ background: rgba(239, 68, 68, 0.1); color: var(--danger); border-color: rgba(239, 68, 68, 0.2); }}
        .badge-warning {{ background: rgba(245, 158, 11, 0.1); color: var(--warning); border-color: rgba(245, 158, 11, 0.2); }}
        .badge-safe {{ background: rgba(16, 185, 129, 0.1); color: var(--safe); border-color: rgba(16, 185, 129, 0.2); }}
        .badge-neutral {{ background: rgba(148, 163, 184, 0.1); color: var(--text-dim); border-color: rgba(148, 163, 184, 0.2); }}
        .badge-purple {{ background: rgba(168, 85, 247, 0.1); color: var(--purple); border-color: rgba(168, 85, 247, 0.2); }}

        .risk-score-large {{
            font-size: 64px;
            font-weight: 900;
            line-height: 1;
            color: var(--status);
            letter-spacing: -2px;
        }}
        
        /* Educational Info Box */
        .info-box {{
            background: rgba(56, 189, 248, 0.05); /* very light blue */
            border: 1px solid rgba(56, 189, 248, 0.2);
            border-radius: 8px;
            padding: 12px;
            margin-top: 16px;
            font-size: 13px;
            color: var(--text-dim);
            display: flex;
            gap: 10px;
        }}
        .info-icon {{ color: var(--accent); font-weight: bold; }}
        
        /* Tables */
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        
        th {{
            text-align: left;
            padding: 12px;
            color: var(--text-dim);
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            border-bottom: 1px solid var(--border);
        }}
        
        td {{
            padding: 12px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            font-size: 14px;
        }}
        
        tr:last-child td {{ border-bottom: none; }}
        
        /* Raw Data */
        .code-block {{
            background: #020617;
            padding: 20px;
            border-radius: 8px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 12px;
            color: #e2e8f0;
            overflow-x: auto;
            border: 1px solid var(--border);
        }}

        .key {{ color: var(--accent); }}
        .string {{ color: var(--safe); }}
        .number {{ color: var(--warning); }}
        .boolean {{ color: var(--purple); }}
        
        /* Utilities */
        .hidden {{ display: none; }}
        .flex-between {{ display: flex; justify-content: space-between; align-items: center; }}
        .gap-2 {{ gap: 8px; }}
        .mt-4 {{ margin-top: 16px; }}
        .mb-2 {{ margin-bottom: 8px; }}
        
        @media (max-width: 768px) {{
            .grid-2, .grid-3 {{ grid-template-columns: 1fr; }}
        }}
    </style>
    <script>
        function showTab(id) {{
            document.querySelectorAll('.tab-content').forEach(el => el.classList.add('hidden'));
            document.getElementById(id).classList.remove('hidden');
            document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
            document.getElementById('tab-' + id).classList.add('active');
        }}
    </script>
</head>
<body>
    <div class="container">
        <header>
            <div class="brand">DeepGuard<span>_INTEL</span></div>
            <div class="meta">
                REPORT ID: {file_hash[:12]}...<br>
                {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            </div>
        </header>

        <div class="tabs">
            <div id="tab-overview" class="tab active" onclick="showTab('overview')">Overview</div>
            <div id="tab-sandbox" class="tab" onclick="showTab('sandbox')">Simulation Chamber</div>
            <div id="tab-technical" class="tab" onclick="showTab('technical')">Technical Data</div>
            <div id="tab-raw" class="tab" onclick="showTab('raw')">Raw JSON</div>
        </div>

        <!-- OVERVIEW TAB -->
        <div id="overview" class="tab-content">
            <div class="grid grid-2">
                <!-- Left Column -->
                <div class="grid">
                    <!-- Risk Score -->
                    <div class="card">
                        <div class="card-header">
                            <div class="card-title">Risk Assessment</div>
                        </div>
                        <div style="text-align: center; padding: 20px 0;">
                            <div class="risk-score-large">{scaled_score:.1f}</div>
                            <div class="text-dim text-xs font-mono mt-2 uppercase tracking-widest">Risk Score / 10</div>
                            <div class="badge badge-{ 'danger' if risk_score >= 80 else 'warning' if risk_score >= 40 else 'safe' } mt-4" style="font-size: 14px;">
                                {risk_level}
                            </div>
                        </div>
                        <div class="info-box">
                            <span class="info-icon">i</span>
                            <div>
                                This score represents the likelihood that this file is malicious. 
                                {'A score above 8.0 indicates a high probability of malware.' if risk_score >= 80 else 
                                 'A moderate score suggests suspicious characteristics.' if risk_score >= 40 else 
                                 'A low score means the file appears safe, though caution is always advised.'}
                            </div>
                        </div>
                    </div>

                    <!-- File Info -->
                    <div class="card">
                        <div class="card-header">
                            <div class="card-title">Artifact Details</div>
                        </div>
                        <table>
                            <tr>
                                <td class="text-dim text-xs uppercase">Filename</td>
                                <td class="font-mono text-sm" style="text-align: right;">{filename}</td>
                            </tr>
                            <tr>
                                <td class="text-dim text-xs uppercase">Size</td>
                                <td class="font-mono text-sm" style="text-align: right;">{file_size} B</td>
                            </tr>
                            <tr>
                                <td class="text-dim text-xs uppercase">Type</td>
                                <td class="font-mono text-sm" style="text-align: right;">{analysis_data.get('file_type', 'Unknown').upper()}</td>
                            </tr>
                            <tr>
                                <td class="text-dim text-xs uppercase">MD5</td>
                                <td class="font-mono text-xs" style="text-align: right; word-break: break-all;">{md5_hash}</td>
                            </tr>
                        </table>
                    </div>
                </div>

                <!-- Right Column -->
                <div class="grid">
                    <div class="card" style="height: 100%;">
                        <div class="card-header">
                            <div class="card-title">Executive Summary</div>
                            <div class="card-subtitle">AI-Driven Analysis Narrative</div>
                        </div>
                        <div style="font-size: 14px; color: var(--text-dim); flex-grow: 1;">
                            <p style="margin-top: 0;">
                                The artifact <strong>{filename}</strong> has been analyzed and classified as 
                                <strong style="color: var(--status)">{risk_level}</strong>. 
                                {f"This file performs actions commonly associated with malicious software, specifically related to {', '.join(analysis_data.get('attack_techniques', {}).get('tactics_used', [])[:2])}." if risk_score > 60 else "The file appears to be benign, though it lists some capabilities."}
                            </p>
                            
                            <p style="background: rgba(255,255,255,0.03); padding: 12px; border-radius: 6px; border-left: 2px solid var(--accent);">
                                <strong>Recommendation:</strong> {recommendation}
                            </p>
                            
                            <div class="mt-4">
                                <div class="text-xs font-bold text-dim uppercase mb-2">Verdict & Confidence</div>
                                <div style="font-family: 'JetBrains Mono'; color: var(--text); padding: 12px; background: rgba(0,0,0,0.2); border-left: 2px solid var(--status);">
                                    {verdict.upper()}
                                </div>
                            </div>
                        </div>
                    </div>

                    <!-- Quick Threats -->
                    <div class="card">
                         <div class="card-header">
                            <div class="card-title">Threat Indicators</div>
                            <div class="card-subtitle">Recognized malicious signatures</div>
                        </div>
                        <div style="display: flex; flex-wrap: gap; gap: 8px;">
                            {''.join([f'<span class="badge badge-danger">{m}</span>' for m in yara_matches[:5]]) if yara_matches else '<span class="text-dim text-sm italic">No known malicious properties matched.</span>'}
                        </div>
                        <div class="info-box">
                            <span class="info-icon">i</span>
                            <div>
                                Indicators are based on YARA rules, which are like fingerprints for known malware families and malicious patterns.
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- SANDBOX TAB -->
        <div id="sandbox" class="tab-content hidden">
            <div class="grid grid-2">
                <div class="grid">
                    <div class="card">
                        <div class="card-header">
                            <div class="card-title">Simulation Danger Meter</div>
                            <div class="card-subtitle">Behavioral Threat Gauge based on VM Run</div>
                        </div>
                        <div style="text-align: center; padding: 20px 0;">
                            <div class="risk-score-large" style="color: {'var(--danger)' if dynamic_score >= 7 else 'var(--warning)' if dynamic_score >= 4 else 'var(--safe)'}">{dynamic_score} <span style="font-size: 32px; color: var(--text-dim);">/ 10</span></div>
                            <div class="info-box" style="text-align: left; margin-top: 24px;">
                                <span class="info-icon">i</span>
                                <div>
                                    A Sandbox is a highly secure, isolated "dummy computer". The file was executed inside this controlled environment to monitor what it actually tries to do. This exposes modern malware that attempts to hide its true intentions from basic scanners.
                                </div>
                            </div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="card-header">
                            <div class="card-title">Who Did It Try To Talk To? (Internet Map)</div>
                            <div class="card-subtitle">Secret network connections by the file</div>
                        </div>
                        <div style="max-height: 250px; overflow-y: auto; padding-right: 10px;">
                            {net_html}
                        </div>
                    </div>
                </div>
                
                <div class="grid">
                    <div class="card" style="max-height: 400px;">
                        <div class="card-header">
                            <div class="card-title">Red Flags Displayed</div>
                            <div class="card-subtitle">Suspicious behaviors detected during simulation</div>
                        </div>
                        <div style="max-height: 300px; overflow-y: auto; padding-right: 10px;">
                            {sig_html}
                        </div>
                    </div>
                    
                    <div class="card" style="max-height: 400px;">
                        <div class="card-header">
                            <div class="card-title">Did It Run Secret Programs? (Process Map)</div>
                            <div class="card-subtitle">Secondary operations launched by the file</div>
                        </div>
                        <div style="max-height: 300px; overflow-y: auto; padding-right: 10px;">
                            {proc_html}
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- TECHNICAL TAB -->
        <div id="technical" class="tab-content hidden">
            <div class="grid grid-2">
                
                <!-- ENTROPY ANALYSIS -->
                <div class="card">
                    <div class="card-header">
                        <div class="card-title">Section Entropy</div>
                        <div class="card-subtitle">Code structure analysis</div>
                    </div>
                    {f'''
                    <table>
                        <thead>
                            <tr>
                                <th>Section</th>
                                <th style="text-align: right;">Entropy</th>
                                <th style="text-align: right;">Status</th>
                            </tr>
                        </thead>
                        <tbody>
                            {''.join([
                                f'<tr><td class="font-mono">{s.get("name", "?")}</td><td class="font-mono" style="text-align: right;">{s.get("entropy", 0):.3f}</td><td style="text-align: right;"><span class="badge badge-{"danger" if s.get("entropy", 0) > 7.0 else "neutral"}">{"PACKED" if s.get("entropy", 0) > 7.0 else "NORMAL"}</span></td></tr>' 
                                for s in sections
                            ])}
                        </tbody>
                    </table>
                    ''' if sections else '<div class="text-dim text-sm italic">No section data available.</div>'}
                    
                    <div class="info-box">
                        <span class="info-icon">!</span>
                        <div>
                            <strong>What is Entropy?</strong> It measures randomness. Normal code has medium entropy. High entropy (marked PACKED) often means the file is compressed or encrypted to hide malicious code from antivirus scanners.
                        </div>
                    </div>
                </div>

                <!-- CAPABILITIES -->
                <div class="card">
                    <div class="card-header">
                        <div class="card-title">CAPA Capabilities</div>
                        <div class="card-subtitle">Detected behaviors</div>
                    </div>
                    <div style="display: flex; flex-wrap: wrap; gap: 8px;">
                        {''.join([f'<span class="badge badge-purple">{c.get("name") if isinstance(c, dict) else c}</span>' for c in capa_capabilities]) if capa_capabilities else '<span class="text-dim text-sm italic">No significant capabilities detected.</span>'}
                    </div>
                    <div class="info-box">
                        <span class="info-icon">i</span>
                        <div>
                            The CAPA engine analyzes the file's code to determine what it isn <em>capable</em> of doing, such as "connect to the internet" or "modify files".
                        </div>
                    </div>
                </div>
                
                <!-- NETWORK IO ISOLATION -->
                 <div class="card">
                    <div class="card-header">
                        <div class="card-title">Network Activity</div>
                        <div class="card-subtitle">Attempted connections</div>
                    </div>
                    {
                        f'''<div class="grid grid-2" style="gap: 10px;">
                            <div>
                                <div class="text-xs font-bold text-dim uppercase mb-2">Domains</div>
                                <div class="font-mono text-sm">{'<br>'.join([d.get('domain') for d in domains[:5]]) if domains else 'No domains.'}</div>
                            </div>
                            <div>
                                <div class="text-xs font-bold text-dim uppercase mb-2">IP Addresses</div>
                                <div class="font-mono text-sm">{'<br>'.join([i.get('ip') for i in ips[:5]]) if ips else 'No IPs.'}</div>
                            </div>
                        </div>''' if (ips or domains) else '<div class="text-dim text-sm italic">No network indicators found.</div>'
                    }
                </div>


                <!-- STRINGS -->
                <div class="card" style="grid-column: span 2;">
                    <div class="card-header">
                        <div class="card-title">Strings (First 50)</div>
                    </div>
                    <div class="code-block" style="max-height: 300px; overflow-y: auto;">
                        {'<br>'.join(strings_list[:50]) if strings_list else 'No strings extracted.'}
                    </div>
                </div>

            </div>
        </div>

        <!-- RAW DATA TAB -->
        <div id="raw" class="tab-content hidden">
            <div class="card">
                 <div class="card-header">
                    <div class="card-title">Full Analysis JSON</div>
                </div>
                <div class="info-box" style="margin-top: 0; margin-bottom: 20px;">
                    <span class="info-icon">i</span>
                    <div>
                        This is the raw data output from our backend analysis engine. It contains all the technical details used to generate this report.
                    </div>
                </div>
                <!-- Simple JSON coloring script support could go here, for now plain text -->
                <div class="code-block" style="white-space: pre-wrap;">
{json.dumps(analysis_data, indent=2, default=str)}
                </div>
            </div>
        </div>

    </div>
</body>
</html>
"""
        return html
    
    # PDF Helper Methods
    def _build_executive_summary(self, styles, heading_style):
        """Build executive summary section"""
        elements = []
        elements.append(Paragraph("Executive Summary", heading_style))
        
        risk_score = self.analysis_data.get('risk_score', 0)
        risk_level = self.analysis_data.get('risk_level', 'UNKNOWN')
        
        threat_report = self.analysis_data.get('threat_report', {})
        if isinstance(threat_report, str):
            threat_report = json.loads(threat_report)
        
        verdict = threat_report.get('summary', {}).get('verdict', 'Unknown')
        recommendation = threat_report.get('summary', {}).get('recommendation', '')
        
        summary_text = f"<b>Verdict:</b> {verdict}<br/><b>Risk Score:</b> {risk_score:.1f}/100 ({risk_level})<br/><b>Recommendation:</b> {recommendation}<br/><b>Analysis Date:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        
        elements.append(Paragraph(summary_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_file_info_table(self, styles, heading_style):
        """Build file information table"""
        elements = []
        elements.append(Paragraph("File Information", heading_style))
        
        filename = self.analysis_data.get('filename', 'Unknown')
        file_hash = self.analysis_data.get('file_hash', 'N/A')
        file_size = self.analysis_data.get('file_size', 0)
        
        data = [
            ['Property', 'Value'],
            ['Filename', filename],
            ['SHA256', file_hash],
            ['File Size', f'{file_size} bytes'],
            ['Analysis Date', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
        ]
        
        table = Table(data, colWidths=[2*inch, 4*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('GRID', (0, 0), (-1, -1), 1, colors.black),
        ]))
        
        elements.append(table)
        return elements[0] if len(elements) == 1 else elements
    
    def _build_risk_assessment(self, styles, heading_style):
        """Build risk assessment section"""
        elements = []
        elements.append(Paragraph("Risk Assessment", heading_style))
        
        risk_score = self.analysis_data.get('risk_score', 0)
        risk_level = self.analysis_data.get('risk_level', 'UNKNOWN')
        
        assessment_text = f"<b>Risk Level:</b> {risk_level}<br/><b>Risk Score:</b> {risk_score:.1f}/100"
        
        elements.append(Paragraph(assessment_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_ioc_section(self, styles, heading_style):
        """Build IOC section"""
        elements = []
        elements.append(Paragraph("Indicators of Compromise (IOCs)", heading_style))
        
        ioc_analysis = self.analysis_data.get('ioc_analysis', {})
        if isinstance(ioc_analysis, str):
            ioc_analysis = json.loads(ioc_analysis)
        
        ioc_categories = ioc_analysis.get('ioc_summary', {}).get('ioc_categories', {})
        
        ioc_text = f"<b>IPs:</b> {ioc_categories.get('ips', 0)}<br/><b>Domains:</b> {ioc_categories.get('domains', 0)}"
        
        elements.append(Paragraph(ioc_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_attack_section(self, styles, heading_style):
        """Build ATT&CK techniques section"""
        elements = []
        elements.append(Paragraph("MITRE ATT&CK Techniques", heading_style))
        
        attack_techniques = self.analysis_data.get('attack_techniques', {})
        if isinstance(attack_techniques, str):
            attack_techniques = json.loads(attack_techniques)
        
        tactics = attack_techniques.get('tactics_used', [])
        techniques_text = f"<b>Tactics Identified:</b> {', '.join(tactics) if tactics else 'None'}"
        
        elements.append(Paragraph(techniques_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_evasion_section(self, styles, heading_style):
        """Build evasion techniques section"""
        elements = []
        elements.append(Paragraph("Evasion Techniques", heading_style))
        
        evasion_analysis = self.analysis_data.get('evasion_analysis', {})
        if isinstance(evasion_analysis, str):
            evasion_analysis = json.loads(evasion_analysis)
        
        evasion_score = evasion_analysis.get('evasion_score', {})
        score = evasion_score.get('score', 0)
        level = evasion_score.get('level', 'UNKNOWN')
        
        evasion_text = f"<b>Evasion Level:</b> {level}<br/><b>Evasion Score:</b> {score:.1f}/100"
        
        elements.append(Paragraph(evasion_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_detections_section(self, styles, heading_style):
        """Build detections section"""
        elements = []
        elements.append(Paragraph("Detection Results", heading_style))
        
        analysis = self.analysis_data.get('analysis', {})
        if isinstance(analysis, str):
            analysis = json.loads(analysis)
        
        yara_results = analysis.get('yara_hits', {})
        if isinstance(yara_results, str):
            yara_results = json.loads(yara_results)
        
        matched_rules = yara_results.get('matched_rules', 0)
        
        detection_text = f"<b>YARA Rules Matched:</b> {matched_rules}"
        
        elements.append(Paragraph(detection_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements
    
    def _build_recommendations(self, styles, heading_style):
        """Build recommendations section"""
        elements = []
        elements.append(Paragraph("Recommendations", heading_style))
        
        threat_report = self.analysis_data.get('threat_report', {})
        if isinstance(threat_report, str):
            threat_report = json.loads(threat_report)
        
        recommendations = threat_report.get('summary', {}).get('recommendation', 'Quarantine and analyze further')
        
        rec_text = f"<b>Action Required:</b> {recommendations}"
        
        elements.append(Paragraph(rec_text, styles['Normal']))
        return elements[0] if len(elements) == 1 else elements

    def _build_capa_section(self, styles, heading_style):
        """Build CAPA behavior analysis section"""
        capa_analysis = self.analysis_data.get('capa_analysis', {})
        
        if not capa_analysis:
            return [Paragraph("CAPA Analysis: Not performed", heading_style)]
        
        story = [Paragraph("CAPA Behavior Analysis", heading_style)]
        
        # Status
        status = capa_analysis.get('analysis_status', 'unknown')
        if status != 'success':
            story.append(Paragraph(f"Analysis Status: {status}", styles['Normal']))
            return story

        # Capabilities found
        capabilities = capa_analysis.get('capabilities_found', [])
        if capabilities:
            story.append(Paragraph(f"Total Capabilities Detected: {len(capabilities)}", styles['Normal']))
        
        return story

    # Excel Helper Methods
    def _build_summary_sheet(self, wb, analysis_data):
        """Build summary worksheet"""
        ws = wb.create_sheet("Summary")
        
        headers = ["Property", "Value"]
        ws.append(headers)
        
        data = [
            ["Filename", analysis_data.get('filename', 'Unknown')],
            ["SHA256", analysis_data.get('file_hash', 'N/A')],
            ["File Size", f"{analysis_data.get('file_size', 0)} bytes"],
            ["Risk Score", f"{analysis_data.get('risk_score', 0):.1f}/100"],
            ["Risk Level", analysis_data.get('risk_level', 'UNKNOWN')],
            ["Analysis Date", datetime.now().isoformat()],
        ]
        
        for row in data:
            ws.append(row)
        
        self._format_excel_sheet(ws)
    
    def _build_ioc_sheet(self, wb, analysis_data):
        """Build IOC worksheet"""
        ws = wb.create_sheet("IOCs")
        
        ioc_analysis = analysis_data.get('ioc_analysis', {})
        if isinstance(ioc_analysis, str):
            ioc_analysis = json.loads(ioc_analysis)
        
        ws.append(["Type", "Value", "Risk"])
        
        for ip in ioc_analysis.get('ips', [])[:20]:
            ws.append(["IP", ip.get('ip', ''), "High"])
        
        for domain in ioc_analysis.get('domains', [])[:20]:
            ws.append(["Domain", domain.get('domain', ''), "High"])
        
        self._format_excel_sheet(ws)
    
    def _build_attack_sheet(self, wb, analysis_data):
        """Build ATT&CK worksheet"""
        ws = wb.create_sheet("ATT&CK")
        
        attack_techniques = analysis_data.get('attack_techniques', {})
        if isinstance(attack_techniques, str):
            attack_techniques = json.loads(attack_techniques)
        
        ws.append(["Tactic", "Technique", "ID", "Severity"])
        
        for attack_chain in attack_techniques.get('attack_chain', []):
            tactic = attack_chain.get('tactic', '')
            for tech in attack_chain.get('techniques', [])[:5]:
                ws.append([
                    tactic,
                    tech.get('technique_name', ''),
                    tech.get('technique', ''),
                    tech.get('severity', '')
                ])
        
        self._format_excel_sheet(ws)
    
    def _build_detections_sheet(self, wb, analysis_data):
        """Build detections worksheet"""
        ws = wb.create_sheet("Detections")
        
        ws.append(["Engine", "Result", "Count"])
        
        analysis = analysis_data.get('analysis', {})
        if isinstance(analysis, str):
            analysis = json.loads(analysis)
        
        yara = analysis.get('yara_hits', {})
        if isinstance(yara, str):
            yara = json.loads(yara)
        
        ws.append(["YARA", "Rules Matched", yara.get('matched_rules', 0)])
        
        self._format_excel_sheet(ws)
    
    def _build_raw_data_sheet(self, wb, analysis_data):
        """Build raw data worksheet"""
        ws = wb.create_sheet("Raw Data")
        
        ws.append(["Key", "Value"])
        
        for key, value in analysis_data.items():
            if not isinstance(value, (dict, list)):
                ws.append([key, str(value)[:100]])
        
        self._format_excel_sheet(ws)
    
    def _format_excel_sheet(self, ws):
        """Apply formatting to worksheet"""
        fill = PatternFill(start_color="1a73e8", end_color="1a73e8", fill_type="solid")
        font = Font(bold=True, color="FFFFFF")
        
        for cell in ws[1]:
            cell.fill = fill
            cell.font = font
