from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.platypus import BaseDocTemplate, PageTemplate, Frame, Paragraph, Spacer, Table, TableStyle, PageBreak, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.lib.units import inch, mm
from io import BytesIO
from datetime import datetime

class ProfessionalPDFGenerator:
    """
    Enterprise-Grade Report Generator
    Focus: Branding, Structure, and Professionalism.
    """

    def __init__(self):
        # Branding Colors
        self.primary = colors.HexColor('#0F172A')  # Dark Slate (Brand)
        self.accent = colors.HexColor('#7C3AED')   # Purple (Brand)
        self.text_main = colors.HexColor('#334155')
        self.text_light = colors.HexColor('#94A3B8')
        self.bg_light = colors.HexColor('#F8FAFC')
        
        # Risk Colors
        self.c_mal = colors.HexColor('#EF4444')
        self.c_sus = colors.HexColor('#F97316')
        self.c_safe = colors.HexColor('#10B981')

    def generate_report(self, data):
        buffer = BytesIO()
        
        # Create Custom Doc Template for Header/Footers
        doc = BaseDocTemplate(buffer, pagesize=A4, rightMargin=72, leftMargin=72, topMargin=72, bottomMargin=72)
        
        # Define Frames
        frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id='normal')
        
        # Define Templates
        # 1. Cover Page (No Header)
        cover_template = PageTemplate(id='Cover', frames=frame, onPage=self._header_cover)
        # 2. Content Page (With Header)
        content_template = PageTemplate(id='Content', frames=frame, onPage=self._header_content)
        
        doc.addPageTemplates([cover_template, content_template])
        
        # Style Sheet
        styles = getSampleStyleSheet()
        self._add_styles(styles)
        
        elements = []
        
        # --- COVER PAGE CONTENT ---
        # Note: The visual elements are mostly in _header_cover, but we need some spacers to push content if needed
        # Actually, let's put the main text here.
        
        elements.append(Spacer(1, 2 * inch))
        elements.append(Paragraph("MALWARE ANALYSIS REPORT", styles['CoverTitle']))
        elements.append(Spacer(1, 0.2 * inch))
        elements.append(Paragraph(f"ARTIFACT: {data.get('filename', 'Unknown')}", styles['CoverSubtitle']))
        
        elements.append(Spacer(1, 3 * inch))
        
        # Verdict on Cover
        risk_score = data.get('risk_score', 0)
        v_title, _, v_col, _ = self._get_verdict_info(risk_score)
        
        elements.append(Paragraph("VERDICT ASSESSMENT", styles['LabelSmall']))
        elements.append(Paragraph(v_title, styles['VerdictHuge']))
        elements.append(Spacer(1, 0.5 * inch))
        
        elements.append(Paragraph("PREPARED BY DEEPGUARD AUTOMATED DEFENSE", styles['LabelSmall']))
        elements.append(Paragraph(datetime.now().strftime('%B %d, %Y'), styles['LabelSmall']))
        
        elements.append(PageBreak())
        
        # --- CONTENT PAGE 1: EXECUTIVE ---
        # Switch to Content Template
        elements.append(Paragraph("Executive Summary", styles['H1']))
        
        narrative = self._get_narrative(data)
        elements.append(Paragraph(narrative, styles['CustomBodyText']))
        elements.append(Spacer(1, 20))
        
        # File Details Box
        elements.append(Paragraph("ARTIFACT DETAILS", styles['H3']))
        f_details = [
            ["Hash (MD5)", data.get('md5', 'N/A')],
            ["Hash (SHA256)", (data.get('sha256') or data.get('file_hash') or 'N/A')[:32] + "..."],
            ["File Size", f"{data.get('file_size',0):,} bytes"],
            ["File Type", data.get('file_type', 'Unknown')],
        ]
        t = Table(f_details, colWidths=[120, 330])
        t.setStyle(TableStyle([
            ('FONTNAME', (0,0), (0,-1), 'Helvetica-Bold'),
            ('FONTNAME', (1,0), (1,-1), 'Courier'),
            ('TEXTCOLOR', (0,0), (-1,-1), self.text_main),
            ('FONTSIZE', (0,0), (-1,-1), 9),
            ('BOTTOMPADDING', (0,0), (-1,-1), 6),
            ('TOPPADDING', (0,0), (-1,-1), 6),
            ('LINEBELOW', (0,0), (-1,-1), 0.5, self.bg_light),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 25))
        
        # Key Findings (Qualitative)
        elements.append(Paragraph("KEY FINDINGS", styles['H3']))
        findings = self._get_key_findings(data)
        if findings:
            for f in findings:
                 elements.append(Paragraph(f"• {f}", styles['BodyList']))
        else:
             elements.append(Paragraph("No significant threats detected.", styles['CustomBodyText']))
             
        elements.append(Spacer(1, 15))
             
        # Recommendations
        elements.append(Paragraph("RECOMMENDATIONS", styles['H3']))
        recs = self._get_recommendations(risk_score)
        for r in recs:
            elements.append(Paragraph(f"• {r}", styles['BodyList']))
            
        elements.append(PageBreak())
        
        # --- CONTENT PAGE 2: TECHNICAL ---
        elements.append(Paragraph("Technical Analysis", styles['H1']))
        
        # Entropy
        elements.append(Paragraph("ENTROPY ANALYSIS", styles['H3']))
        elements.append(Paragraph(
            "Entropy measures code randomness. High entropy (>7.0) typically indicates packed or encrypted malware sections.",
            styles['BodySmall']
        ))
        elements.append(Spacer(1, 10))
        
        pe_secs = self._get_pe_sections(data)
        if pe_secs:
            t_data = [["SECTION", "ENTROPY", "STATUS"]]
            for s in pe_secs:
                ent = s.get('entropy', 0)
                is_high = ent > 7.0
                status = "PACKED" if is_high else "NORMAL"
                t_data.append([
                    s.get('name','.text'),
                    f"{ent:.2f}",
                    status
                ])
                
            t_ent = Table(t_data, colWidths=[150, 100, 200])
            t_ent.setStyle(TableStyle([
                ('FONTNAME', (0,0), (-1,0), 'Helvetica-Bold'),
                ('BACKGROUND', (0,0), (-1,0), self.bg_light),
                ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
                ('FONTSIZE', (0,0), (-1,-1), 9),
                ('BOTTOMPADDING', (0,0), (-1,-1), 8),
                ('TOPPADDING', (0,0), (-1,-1), 8),
                ('TEXTCOLOR', (0,1), (-1,-1), self.text_main),
            ]))
            elements.append(t_ent)
        else:
             elements.append(Paragraph("Not applicable for this file type.", styles['CustomBodyText']))
             
        # Build
        doc.build(elements)
        buffer.seek(0)
        return buffer

    # --- CANVAS DRAWING (HEADER/FOOTER) ---
    def _header_cover(self, canvas, doc):
        canvas.saveState()
        # Top Bar
        canvas.setFillColor(self.primary)
        canvas.rect(0, A4[1] - 150, A4[0], 150, fill=1, stroke=0)
        
        # Logo Text
        canvas.setFillColor(colors.white)
        canvas.setFont("Helvetica-Bold", 30)
        canvas.drawString(72, A4[1] - 80, "DeepGuard")
        canvas.setFont("Helvetica", 12)
        canvas.drawString(72, A4[1] - 100, "Advanced Threat Intelligence")
        
        # Bottom Line
        canvas.setStrokeColor(self.accent)
        canvas.setLineWidth(4)
        canvas.line(0, 100, A4[0], 100)
        
        canvas.restoreState()

    def _header_content(self, canvas, doc):
        canvas.saveState()
        # Header
        canvas.setFillColor(self.primary)
        canvas.setFont("Helvetica-Bold", 10)
        canvas.drawString(72, A4[1] - 40, "DeepGuard Security Report")
        
        canvas.setStrokeColor(self.accent)
        canvas.setLineWidth(1)
        canvas.line(72, A4[1] - 50, A4[0] - 72, A4[1] - 50)
        
        # Footer
        page_num = doc.page
        canvas.setFont("Helvetica", 9)
        canvas.setFillColor(self.text_light)
        canvas.drawString(72, 40, f"Confidential Analysis Generated on {datetime.now().strftime('%Y-%m-%d')}")
        canvas.drawRightString(A4[0] - 72, 40, f"Page {page_num}")
        
        canvas.restoreState()

    # --- HELPERS ---
    def _get_verdict_info(self, score):
        if score >= 6.0: return "MALICIOUS", "Critical Threat", self.c_mal, colors.white
        if score >= 3.0: return "SUSPICIOUS", "Potential Risk", self.c_sus, colors.white
        return "SAFE", "Verified Safe", self.c_safe, colors.white

    def _get_narrative(self, data):
        score = data.get('risk_score', 0)
        name = data.get('filename', 'The file')
        if score >= 6.0:
            return f"{name} exhibits behavior consistent with malicious software. Analysis detected specific threat signatures and/or dangerous capabilities that warrant immediate containment."
        elif score >= 3.0:
            return f"{name} shows anomalous characteristics. While not definitively malicious, it performs actions uncommon for standard software."
        else:
            return f"{name} appears to be benign. No threats were detected."

    def _get_key_findings(self, data):
        f = []
        # YARA
        yara = data.get('yara_hits', {}).get('matches', []) or data.get('yara_matches', [])
        for y in yara:
             r = y.get('rule', y) if isinstance(y, dict) else y
             f.append(f"Signature Match: {r}")
        # CAPA
        capa = data.get('capa_analysis', {}).get('techniques', [])
        for c in capa:
             n = c.get('name', str(c)) if isinstance(c, dict) else c
             f.append(f"Behavior: {n}")
        return f[:5]
        
    def _get_recommendations(self, score):
        if score >= 6.0: return ["Isolate machine", "Block file hash", "Investigate source"]
        if score >= 3.0: return ["Restrict execution", "Monitor network traffic"]
        return ["No action needed"]

    def _get_pe_sections(self, data):
        return data.get('pe_metadata', {}).get('sections', []) or data.get('analysis', {}).get('pe_metadata', {}).get('sections', [])

    def _add_styles(self, styles):
        styles.add(ParagraphStyle('CoverTitle', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=26, textColor=self.primary, leading=30))
        styles.add(ParagraphStyle('CoverSubtitle', parent=styles['Normal'], fontName='Helvetica', fontSize=14, textColor=self.text_light))
        styles.add(ParagraphStyle('VerdictHuge', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=20, textColor=self.primary))
        styles.add(ParagraphStyle('LabelSmall', parent=styles['Normal'], fontName='Helvetica-Bold', fontSize=8, textColor=self.accent, textTransform='uppercase', spaceAfter=6))
        
        styles.add(ParagraphStyle('H1', parent=styles['Heading1'], fontName='Helvetica-Bold', fontSize=18, textColor=self.primary, spaceAfter=12))
        styles.add(ParagraphStyle('H3', parent=styles['Heading3'], fontName='Helvetica-Bold', fontSize=10, textColor=self.text_light, spaceAfter=8, textTransform='uppercase'))
        styles.add(ParagraphStyle('CustomBodyText', parent=styles['Normal'], fontSize=10, textColor=self.text_main, leading=14))
        styles.add(ParagraphStyle('BodyList', parent=styles['CustomBodyText'], leftIndent=10, spaceAfter=4))
        styles.add(ParagraphStyle('BodySmall', parent=styles['Normal'], fontSize=9, textColor=self.text_light))
