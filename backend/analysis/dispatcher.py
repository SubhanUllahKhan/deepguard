import logging
from pathlib import Path

logger = logging.getLogger(__name__)


def _calculate_generic_risk_score(analysis_result):
    """Calculate a risk score (0-10) for non-binary analyzers based on indicators."""
    score = 0.0
    
    # Check for risk indicators
    risk_indicators = analysis_result.get('risk_indicators', [])
    score += min(len(risk_indicators) * 2.0, 5.0)
    
    # File type specific scoring
    if analysis_result.get('file_type') == 'pdf':
        if analysis_result.get('has_javascript'):
            score += 3.0
        if len(analysis_result.get('suspicious_objects', [])) > 0:
            score += 2.0
    
    elif analysis_result.get('file_type') == 'office':
        if analysis_result.get('has_macros'):
            score += 4.0
        if len(analysis_result.get('auto_exec_keywords', [])) > 0:
            score += 2.0
    
    elif analysis_result.get('file_type') == 'archive':
        if analysis_result.get('is_password_protected'):
            score += 2.0
        if len(analysis_result.get('executable_content', [])) > 0:
            score += 3.0
    
    elif analysis_result.get('file_type') == 'script':
        if len(analysis_result.get('encoded_payloads', [])) > 0:
            score += 3.0
        if len(analysis_result.get('dangerous_apis', [])) > 0:
            score += 3.0
    
    return min(score, 10.0)

def _get_risk_level(score):
    if score >= 8.0: return 'CRITICAL'
    elif score >= 6.0: return 'HIGH'
    elif score >= 4.0: return 'MEDIUM'
    elif score >= 1.0: return 'LOW'
    return 'BENIGN'

def analyze_file(file_path, analysis_types=None):
    """Detect file type and dispatch to a specialized analyzer when available."""
    p = Path(file_path)
    ext = p.suffix.lower()

    # executables logic remains same but ensuring we skip to default if needed
    exe_ext = {'.exe', '.dll', '.sys', '.com', '.scr', '.bin', '.elf', '.so', '.o', '.macho', '.mach-o', '.dylib'}
    try:
        # Fallback to MalwareAnalyzer (Static) for EXEs
        if ext in exe_ext:
            pass 
        elif ext == '.pdf':
            try:
                from analysis.pdf_analyzer import PDFAnalyzer
                analyzer = PDFAnalyzer()
                result = analyzer.analyze(file_path)
                result['risk_score'] = _calculate_generic_risk_score(result)
                result['risk_level'] = _get_risk_level(result['risk_score'])
                return result
            except Exception as e:
                logger.warning(f"pdf_analyzer not available or failed: {e}")
        
        elif ext in {'.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx'}:
            try:
                from analysis.office_analyzer import OfficeAnalyzer
                analyzer = OfficeAnalyzer()
                result = analyzer.analyze(file_path)
                result['risk_score'] = _calculate_generic_risk_score(result)
                result['risk_level'] = _get_risk_level(result['risk_score'])
                return result
            except Exception as e:
                logger.warning(f"office_analyzer not available or failed: {e}")

        elif ext in {'.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.iso'}:
            try:
                from analysis.archive_analyzer import ArchiveAnalyzer
                analyzer = ArchiveAnalyzer()
                result = analyzer.analyze(file_path)
                result['risk_score'] = _calculate_generic_risk_score(result)
                result['risk_level'] = _get_risk_level(result['risk_score'])
                return result
            except Exception as e:
                logger.warning(f"archive_analyzer not available or failed: {e}")
        
        elif ext in {'.js', '.ps1', '.vbs', '.bat', '.cmd', '.py', '.sh'}:
            try:
                from analysis.script_analyzer import ScriptAnalyzer
                analyzer = ScriptAnalyzer()
                result = analyzer.analyze(file_path)
                result['risk_score'] = _calculate_generic_risk_score(result)
                result['risk_level'] = _get_risk_level(result['risk_score'])
                return result
            except Exception as e:
                logger.warning(f"script_analyzer not available or failed: {e}")
        
        # Fallback to the lightweight MalwareAnalyzer
        from analysis.analyzer_simple import MalwareAnalyzer
        ma = MalwareAnalyzer()
        return ma.analyze_file(file_path) # analysis_types ignored
    except Exception as e:
        logger.exception(f"Dispatcher failed for {file_path}: {e}")
        return {'error': str(e)}
