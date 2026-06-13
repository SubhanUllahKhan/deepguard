import yara
import os
from utils.errors import YARAAnalysisError
from config import Config


class YaraRunner:
    """
    Wrapper for YARA malware signature scanning.

    NOTE:
    - This class name intentionally matches the import in `analysis.analyzer`.
    - The public `scan()` method returns a *list of rule names* for simple
      risk-scoring, while `run()` returns the full structured result.
    """

    def __init__(self):
        self.rules_path = Config.YARA_RULES_PATH
        self.rules = self._load_rules()

    def run(self, file_path):
        """
        Scan file with YARA rules and return structured results.

        Returns a dict:
        {
            'matches': [
                {
                    'rule': str,
                    'tags': list[str],
                    'strings': [{'offset': str, 'matched_string': str}, ...]
                },
                ...
            ],
            'total_rules': int,
            'status': 'success' | 'no_rules'
        }
        """
        try:
            if self.rules is None:
                return {'matches': [], 'total_rules': 0, 'status': 'no_rules'}

            matches = self.rules.match(file_path)
            results = []

            for match in matches:
                result = {
                    'rule': match.rule,
                    'tags': match.tags,
                    'strings': [
                        {'offset': str(s[0]), 'matched_string': s[2]}
                        for s in match.strings
                    ][:10],
                }
                results.append(result)

            return {
                'matches': results,
                'total_rules': len(results),
                'status': 'success',
            }
        except yara.Error as e:
            raise YARAAnalysisError(f"YARA scan failed: {str(e)}")
        except Exception as e:
            raise YARAAnalysisError(f"Unexpected error during YARA scan: {str(e)}")

    # Backwards‑compatible API expected by `MalwareAnalyzer`
    def scan(self, file_path):
        """
        Lightweight scan API used by `MalwareAnalyzer`.

        Returns:
            list[str]: list of matched rule names for easy risk scoring.
        """
        result = self.run(file_path)
        return [m['rule'] for m in result.get('matches', [])]
    
    def _load_rules(self):
        """Load YARA rules from directory"""
        try:
            if not os.path.exists(self.rules_path):
                os.makedirs(self.rules_path, exist_ok=True)
                return None
            
            rule_files = [f for f in os.listdir(self.rules_path) if f.endswith('.yar')]
            
            if not rule_files:
                return None
            
            filepaths = {}
            for rule_file in rule_files:
                rule_path = os.path.join(self.rules_path, rule_file)
                filepaths[rule_file] = rule_path
            
            return yara.compile(filepaths=filepaths)
        except Exception as e:
            print(f"Error loading YARA rules: {e}")
            return None
