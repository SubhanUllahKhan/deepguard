import logging
from utils.validators import calculate_file_hash, get_file_size
from analysis.pe_parser import PEFileParser
from analysis.lief_parser import LEIFParser

logger = logging.getLogger(__name__)


def _extract_strings(path, min_len=4, max_items=100):
    strs = []
    try:
        with open(path, 'rb') as f:
            data = f.read()
        current = []
        for b in data:
            if 32 <= b <= 126:
                current.append(chr(b))
            else:
                if len(current) >= min_len:
                    s = ''.join(current)
                    strs.append(s)
                    if len(strs) >= max_items:
                        break
                current = []
        # final flush
        if len(strs) < max_items and len(current) >= min_len:
            strs.append(''.join(current))
    except Exception:
        logger.exception('Failed to extract strings')
    return strs


class BinaryAnalyzer:
    """Basic binary analyzer using existing PE/LIEF parsers.

    This module provides a conservative summary (sections, entropy,
    imports/exports, strings sample, basic packer heuristics) and is
    intentionally lightweight so it behaves reliably in constrained
    environments.
    """

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def analyze(self, file_path):
        result = {
            'file_hash': calculate_file_hash(file_path),
            'file_size': get_file_size(file_path),
            'file_type': 'binary',
            'sections': {},
            'entropy': {},
            'imports': [],
            'exports': [],
            'strings_sample': [],
            'packed': False,
            'packers': [],
        }

        # Try PE parser first (fast path for Windows binaries)
        try:
            pe_info = PEFileParser.parse(file_path)
            result['file_type'] = 'pe'
            result['imports'] = pe_info.get('imports', {})
            result['sections'] = pe_info.get('sections', {}) if 'sections' in pe_info else {}
        except Exception:
            # Try LIEF generic parse
            try:
                lief_info = LEIFParser.parse(file_path)
                result['file_type'] = 'binary'
                result['imports'] = lief_info.get('imports', [])
                result['exports'] = lief_info.get('exports', [])
                result['sections'] = lief_info.get('sections', {})
                result['entropy'] = lief_info.get('entropy', {})
            except Exception:
                logger.warning('Binary parsers failed; returning limited summary')

        # Basic string extraction
        result['strings_sample'] = _extract_strings(file_path, min_len=4, max_items=200)

        # Simple packer heuristics
        try:
            combined_text = ' '.join(result.get('strings_sample', [])[:50]).lower()
            packers = []
            if 'upx' in combined_text:
                packers.append('UPX')
            if 'mfold' in combined_text or 'mpress' in combined_text:
                packers.append('mpress/mfold')
            result['packers'] = packers
            result['packed'] = len(packers) > 0
        except Exception:
            logger.debug('Packer heuristics failed')

        return result
