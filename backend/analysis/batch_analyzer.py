"""
Batch Analysis Module
Handles bulk file uploads and comparative analysis with progress tracking
"""

import os
import json
from typing import Dict, List, Tuple
from datetime import datetime
import threading


class BatchAnalyzer:
    """Manages batch file analysis with progress tracking"""
    
    def __init__(self, analyzer, db, logger):
        self.analyzer = analyzer
        self.db = db
        self.logger = logger
        self.batch_jobs = {}  # In-memory batch job tracking
    
    def create_batch_job(self, batch_id: str, file_count: int) -> Dict:
        """Create a new batch analysis job"""
        job = {
            'batch_id': batch_id,
            'total_files': file_count,
            'processed_files': 0,
            'completed_files': 0,
            'failed_files': 0,
            'results': [],
            'status': 'running',
            'start_time': datetime.now(),
            'end_time': None,
            'errors': [],
        }
        
        self.batch_jobs[batch_id] = job
        return job
    
    def analyze_batch(self, file_paths: List[str], batch_id: str) -> Dict:
        """Analyze multiple files in batch"""
        job = self.create_batch_job(batch_id, len(file_paths))
        
        analysis_results = []
        comparison_data = {
            'total_files': len(file_paths),
            'risk_distribution': {},
            'common_iocs': {},
            'common_attacks': [],
            'evasion_summary': {},
        }
        
        for file_path in file_paths:
            if not os.path.exists(file_path):
                job['failed_files'] += 1
                job['errors'].append(f"File not found: {file_path}")
                continue
            
            try:
                # Analyze file
                analysis_data = self.analyzer.analyze_file(file_path)
                analysis_results.append(analysis_data)
                job['completed_files'] += 1
                
                # Update statistics
                risk_level = analysis_data.get('risk_level', 'MINIMAL')
                comparison_data['risk_distribution'][risk_level] = \
                    comparison_data['risk_distribution'].get(risk_level, 0) + 1
                
            except Exception as e:
                job['failed_files'] += 1
                job['errors'].append(f"Error analyzing {file_path}: {str(e)}")
                self.logger.error(f"Batch analysis error for {file_path}: {str(e)}")
            
            job['processed_files'] += 1
        
        # Generate comparison analysis
        comparison_data = self._generate_comparison(analysis_results)
        
        job['status'] = 'completed'
        job['end_time'] = datetime.now()
        job['comparison'] = comparison_data
        job['results'] = analysis_results
        
        return job
    
    def _generate_comparison(self, results: List[Dict]) -> Dict:
        """Generate comparative analysis across multiple files"""
        comparison = {
            'total_files': len(results),
            'risk_distribution': {},
            'highest_risk_score': 0,
            'lowest_risk_score': 100,
            'average_risk_score': 0,
            'common_patterns': {
                'apis': {},
                'commands': {},
                'domains': {},
            },
            'threat_profiles': [],
        }
        
        total_risk = 0
        all_apis = {}
        all_commands = {}
        all_domains = {}
        
        for result in results:
            risk_score = result.get('risk_score', 0)
            risk_level = result.get('risk_level', 'MINIMAL')
            
            # Track risk distribution
            comparison['risk_distribution'][risk_level] = \
                comparison['risk_distribution'].get(risk_level, 0) + 1
            
            # Track risk score
            total_risk += risk_score
            comparison['highest_risk_score'] = max(comparison['highest_risk_score'], risk_score)
            comparison['lowest_risk_score'] = min(comparison['lowest_risk_score'], risk_score)
            
            # Extract common patterns
            ioc_analysis = result.get('ioc_analysis', {})
            if isinstance(ioc_analysis, str):
                ioc_analysis = json.loads(ioc_analysis)
            
            # Count APIs
            for api in ioc_analysis.get('suspicious_apis', []):
                api_name = api.get('api', '')
                all_apis[api_name] = all_apis.get(api_name, 0) + 1
            
            # Count commands
            for cmd in ioc_analysis.get('command_lines', []):
                cmd_name = cmd.get('base_command', '')
                all_commands[cmd_name] = all_commands.get(cmd_name, 0) + 1
            
            # Count domains
            for domain in ioc_analysis.get('domains', []):
                domain_name = domain.get('domain', '')
                all_domains[domain_name] = all_domains.get(domain_name, 0) + 1
        
        # Calculate average risk
        if results:
            comparison['average_risk_score'] = total_risk / len(results)
        
        # Find common patterns (appearing in multiple files)
        comparison['common_patterns']['apis'] = {
            k: v for k, v in all_apis.items() if v > 1
        }
        comparison['common_patterns']['commands'] = {
            k: v for k, v in all_commands.items() if v > 1
        }
        comparison['common_patterns']['domains'] = {
            k: v for k, v in all_domains.items() if v > 1
        }
        
        # Identify threat profiles
        comparison['threat_profiles'] = self._identify_threat_profiles(results)
        
        return comparison
    
    def _identify_threat_profiles(self, results: List[Dict]) -> List[Dict]:
        """Identify common threat profiles across files"""
        profiles = []
        
        if not results:
            return profiles
        
        # Group by tactics
        tactics_map = {}
        
        for result in results:
            attack_techniques = result.get('attack_techniques', {})
            if isinstance(attack_techniques, str):
                attack_techniques = json.loads(attack_techniques)
            
            tactics = attack_techniques.get('tactics_used', [])
            for tactic in tactics:
                if tactic not in tactics_map:
                    tactics_map[tactic] = []
                tactics_map[tactic].append(result.get('file_hash', 'unknown'))
        
        # Create profiles for common tactic combinations
        for tactic, files in tactics_map.items():
            if len(files) > 1:
                profiles.append({
                    'tactic': tactic,
                    'affected_files': len(files),
                    'description': f'{len(files)} files exhibit {tactic} behavior',
                })
        
        return profiles
    
    def get_batch_status(self, batch_id: str) -> Dict:
        """Get batch job status"""
        if batch_id not in self.batch_jobs:
            return {'error': 'Batch job not found'}
        
        job = self.batch_jobs[batch_id]
        
        progress_percent = 0
        if job['total_files'] > 0:
            progress_percent = (job['processed_files'] / job['total_files']) * 100
        
        return {
            'batch_id': batch_id,
            'status': job['status'],
            'progress': progress_percent,
            'processed': job['processed_files'],
            'total': job['total_files'],
            'completed': job['completed_files'],
            'failed': job['failed_files'],
            'start_time': job['start_time'].isoformat(),
            'end_time': job['end_time'].isoformat() if job['end_time'] else None,
        }
    
    def get_batch_results(self, batch_id: str) -> Dict:
        """Get complete batch results with comparison"""
        if batch_id not in self.batch_jobs:
            return {'error': 'Batch job not found'}
        
        job = self.batch_jobs[batch_id]
        
        return {
            'batch_id': batch_id,
            'status': job['status'],
            'summary': {
                'total_files': job['total_files'],
                'completed': job['completed_files'],
                'failed': job['failed_files'],
                'duration_seconds': (job['end_time'] - job['start_time']).total_seconds() if job['end_time'] else None,
            },
            'comparison': job.get('comparison', {}),
            'individual_results': job.get('results', []),
            'errors': job.get('errors', []),
        }
    
    def generate_batch_report(self, batch_id: str, format: str = 'json') -> str:
        """Generate batch analysis report in requested format"""
        job = self.batch_jobs.get(batch_id)
        if not job:
            return json.dumps({'error': 'Batch not found'})
        
        report = {
            'batch_id': batch_id,
            'analysis_date': datetime.now().isoformat(),
            'summary': {
                'total_files_analyzed': job['completed_files'],
                'total_files_failed': job['failed_files'],
                'analysis_duration': (job['end_time'] - job['start_time']).total_seconds() if job['end_time'] else 0,
            },
            'risk_analysis': {
                'distribution': job.get('comparison', {}).get('risk_distribution', {}),
                'average_risk_score': job.get('comparison', {}).get('average_risk_score', 0),
                'highest_risk': job.get('comparison', {}).get('highest_risk_score', 0),
                'lowest_risk': job.get('comparison', {}).get('lowest_risk_score', 0),
            },
            'threat_patterns': {
                'common_apis': job.get('comparison', {}).get('common_patterns', {}).get('apis', {}),
                'common_commands': job.get('comparison', {}).get('common_patterns', {}).get('commands', {}),
                'common_domains': job.get('comparison', {}).get('common_patterns', {}).get('domains', {}),
            },
            'threat_profiles': job.get('comparison', {}).get('threat_profiles', []),
            'recommendations': self._generate_batch_recommendations(job),
        }
        
        return json.dumps(report, indent=2)
    
    def _generate_batch_recommendations(self, job: Dict) -> List[str]:
        """Generate recommendations based on batch analysis"""
        recommendations = []
        
        comparison = job.get('comparison', {})
        risk_dist = comparison.get('risk_distribution', {})
        
        critical_count = risk_dist.get('CRITICAL', 0)
        high_count = risk_dist.get('HIGH', 0)
        
        if critical_count > 0:
            recommendations.append(
                f"CRITICAL: {critical_count} file(s) detected as critical threats. Immediate isolation and analysis required."
            )
        
        if high_count > 0:
            recommendations.append(
                f"HIGH: {high_count} file(s) detected as high-risk threats. Quarantine and investigate.",
            )
        
        common_patterns = comparison.get('common_patterns', {})
        if common_patterns.get('domains'):
            recommendations.append(
                "Multiple files contact the same C2 domains. Perform network isolation and block domains."
            )
        
        threat_profiles = comparison.get('threat_profiles', [])
        if threat_profiles:
            recommendations.append(
                f"Detected {len(threat_profiles)} common threat profiles across files. This suggests coordinated malware campaign."
            )
        
        if not recommendations:
            recommendations.append("All files appear benign. Continue monitoring.")
        
        return recommendations
    
    def cleanup_batch_job(self, batch_id: str):
        """Remove batch job from memory"""
        if batch_id in self.batch_jobs:
            del self.batch_jobs[batch_id]
    
    def get_all_batch_jobs(self) -> List[Dict]:
        """Get all active batch jobs"""
        return [
            {
                'batch_id': batch_id,
                'status': job['status'],
                'progress': (job['processed_files'] / job['total_files'] * 100) if job['total_files'] > 0 else 0,
                'created': job['start_time'].isoformat(),
            }
            for batch_id, job in self.batch_jobs.items()
        ]
