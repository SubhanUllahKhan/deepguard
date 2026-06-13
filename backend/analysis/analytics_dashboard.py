"""
Analytics Dashboard Module
Creates executive dashboard with threat trends, attack patterns, and KPIs
"""

import json
from typing import Dict, List
from datetime import datetime, timedelta
from sqlalchemy import func


class AnalyticsDashboard:
    """Generates analytics and dashboard data"""
    
    def __init__(self, db, AnalysisResult):
        self.db = db
        self.AnalysisResult = AnalysisResult
    
    def get_dashboard_metrics(self) -> Dict:
        """Get all dashboard metrics"""
        return {
            'key_metrics': self._get_key_metrics(),
            'threat_trends': self._get_threat_trends(),
            'risk_distribution': self._get_risk_distribution(),
            'top_threats': self._get_top_threats(),
            'most_common_iocs': self._get_most_common_iocs(),
            'attack_patterns': self._get_attack_patterns(),
            'analysis_timeline': self._get_analysis_timeline(),
            'detection_statistics': self._get_detection_statistics(),
        }
    
    def _get_key_metrics(self) -> Dict:
        """Get key performance indicators"""
        try:
            total_analyses = self.AnalysisResult.query.count()
            
            malware_count = self.AnalysisResult.query.filter(
                self.AnalysisResult.risk_level.in_(['CRITICAL', 'HIGH'])
            ).count()
            
            critical_count = self.AnalysisResult.query.filter_by(
                risk_level='CRITICAL'
            ).count()
            
            high_count = self.AnalysisResult.query.filter_by(
                risk_level='HIGH'
            ).count()
            
            avg_risk_score = self.db.session.query(
                func.avg(self.AnalysisResult.risk_score)
            ).scalar() or 0
            
            max_risk_score = self.db.session.query(
                func.max(self.AnalysisResult.risk_score)
            ).scalar() or 0
            
            # Files analyzed today
            today = datetime.utcnow().date()
            today_count = self.AnalysisResult.query.filter(
                func.date(self.AnalysisResult.created_at) == today
            ).count()
            
            # Detection rate
            detection_rate = (malware_count / total_analyses * 100) if total_analyses > 0 else 0
            
            return {
                'total_files_analyzed': total_analyses,
                'malware_detected': malware_count,
                'detection_rate_percent': round(detection_rate, 2),
                'critical_threats': critical_count,
                'high_threats': high_count,
                'average_risk_score': round(float(avg_risk_score), 2),
                'maximum_risk_score': round(float(max_risk_score), 2),
                'files_analyzed_today': today_count,
            }
        except Exception as e:
            return {'error': str(e)}
    
    def _get_threat_trends(self, days: int = 30) -> Dict:
        """Get threat trends over time"""
        try:
            trends = {
                'total_by_day': [],
                'malware_by_day': [],
                'critical_by_day': [],
                'average_risk_by_day': [],
            }
            
            for i in range(days, 0, -1):
                date = (datetime.utcnow() - timedelta(days=i)).date()
                
                total = self.AnalysisResult.query.filter(
                    func.date(self.AnalysisResult.created_at) == date
                ).count()
                
                malware = self.AnalysisResult.query.filter(
                    func.date(self.AnalysisResult.created_at) == date,
                    self.AnalysisResult.risk_level.in_(['CRITICAL', 'HIGH'])
                ).count()
                
                critical = self.AnalysisResult.query.filter(
                    func.date(self.AnalysisResult.created_at) == date,
                    self.AnalysisResult.risk_level == 'CRITICAL'
                ).count()
                
                avg_risk = self.db.session.query(
                    func.avg(self.AnalysisResult.risk_score)
                ).filter(
                    func.date(self.AnalysisResult.created_at) == date
                ).scalar() or 0
                
                trends['total_by_day'].append({
                    'date': date.isoformat(),
                    'count': total
                })
                
                trends['malware_by_day'].append({
                    'date': date.isoformat(),
                    'count': malware
                })
                
                trends['critical_by_day'].append({
                    'date': date.isoformat(),
                    'count': critical
                })
                
                trends['average_risk_by_day'].append({
                    'date': date.isoformat(),
                    'score': round(float(avg_risk), 2)
                })
            
            return trends
        except Exception as e:
            return {'error': str(e)}
    
    def _get_risk_distribution(self) -> Dict:
        """Get distribution of risk levels"""
        try:
            distribution = {}
            
            for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL']:
                count = self.AnalysisResult.query.filter_by(risk_level=level).count()
                distribution[level] = count
            
            return distribution
        except Exception as e:
            return {'error': str(e)}
    
    def _get_top_threats(self, limit: int = 10) -> List[Dict]:
        """Get top malicious files by risk score"""
        try:
            top_files = self.AnalysisResult.query.order_by(
                self.AnalysisResult.risk_score.desc()
            ).limit(limit).all()
            
            threats = []
            for file in top_files:
                threats.append({
                    'id': file.id,
                    'filename': file.filename,
                    'hash': file.file_hash,
                    'risk_score': file.risk_score,
                    'risk_level': file.risk_level,
                    'analyzed_at': file.created_at.isoformat(),
                })
            
            return threats
        except Exception as e:
            return [{'error': str(e)}]
    
    def _get_most_common_iocs(self) -> Dict:
        """Get most frequently appearing IOCs"""
        try:
            all_iocs = {
                'ips': {},
                'domains': {},
                'apis': {},
                'commands': {},
            }
            
            analyses = self.AnalysisResult.query.all()
            
            for analysis in analyses:
                try:
                    ioc_data = json.loads(analysis.ioc_analysis)
                    
                    # Count IPs
                    for ip in ioc_data.get('ips', []):
                        ip_addr = ip.get('ip', '')
                        all_iocs['ips'][ip_addr] = all_iocs['ips'].get(ip_addr, 0) + 1
                    
                    # Count Domains
                    for domain in ioc_data.get('domains', []):
                        domain_name = domain.get('domain', '')
                        all_iocs['domains'][domain_name] = all_iocs['domains'].get(domain_name, 0) + 1
                    
                    # Count APIs
                    for api in ioc_data.get('suspicious_apis', []):
                        api_name = api.get('api', '')
                        all_iocs['apis'][api_name] = all_iocs['apis'].get(api_name, 0) + 1
                    
                    # Count Commands
                    for cmd in ioc_data.get('command_lines', []):
                        cmd_name = cmd.get('base_command', '')
                        all_iocs['commands'][cmd_name] = all_iocs['commands'].get(cmd_name, 0) + 1
                
                except:
                    pass
            
            # Get top IOCs
            result = {
                'top_ips': sorted(all_iocs['ips'].items(), key=lambda x: x[1], reverse=True)[:5],
                'top_domains': sorted(all_iocs['domains'].items(), key=lambda x: x[1], reverse=True)[:5],
                'top_apis': sorted(all_iocs['apis'].items(), key=lambda x: x[1], reverse=True)[:5],
                'top_commands': sorted(all_iocs['commands'].items(), key=lambda x: x[1], reverse=True)[:5],
            }
            
            return result
        except Exception as e:
            return {'error': str(e)}
    
    def _get_attack_patterns(self) -> Dict:
        """Identify common attack patterns"""
        try:
            patterns = {
                'tactics': {},
                'threat_profiles': [],
            }
            
            analyses = self.AnalysisResult.query.all()
            
            for analysis in analyses:
                try:
                    attack_data = json.loads(analysis.attack_techniques)
                    
                    for tactic in attack_data.get('tactics_used', []):
                        patterns['tactics'][tactic] = patterns['tactics'].get(tactic, 0) + 1
                
                except:
                    pass
            
            # Top tactics
            patterns['top_tactics'] = sorted(
                patterns['tactics'].items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
            
            # Threat profile summary
            threat_profile = attack_data.get('threat_profile', {})
            patterns['threat_profiles'].append({
                'sophistication': threat_profile.get('attack_sophistication', 'Unknown'),
                'type': threat_profile.get('threat_actor_likely_type', 'Unknown'),
                'objectives': threat_profile.get('likely_objectives', []),
            })
            
            return patterns
        except Exception as e:
            return {'error': str(e)}
    
    def _get_analysis_timeline(self) -> List[Dict]:
        """Get recent analysis activity timeline"""
        try:
            recent = self.AnalysisResult.query.order_by(
                self.AnalysisResult.created_at.desc()
            ).limit(20).all()
            
            timeline = []
            for analysis in recent:
                timeline.append({
                    'timestamp': analysis.created_at.isoformat(),
                    'filename': analysis.filename,
                    'risk_level': analysis.risk_level,
                    'risk_score': analysis.risk_score,
                    'action': 'malware_detected' if analysis.risk_level in ['CRITICAL', 'HIGH'] else 'file_analyzed',
                })
            
            return timeline
        except Exception as e:
            return [{'error': str(e)}]
    
    def _get_detection_statistics(self) -> Dict:
        """Get detection engine statistics"""
        try:
            stats = {
                'yara_matches': 0,
                'behavioral_detections': 0,
                'entropy_anomalies': 0,
                'evasion_techniques': 0,
                'attack_techniques': 0,
            }
            
            analyses = self.AnalysisResult.query.all()
            
            for analysis in analyses:
                try:
                    # YARA hits
                    yara_data = json.loads(analysis.yara_hits)
                    if yara_data.get('matched_rules', 0) > 0:
                        stats['yara_matches'] += 1
                    
                    # Behavioral
                    behavioral_data = json.loads(analysis.behavioral_analysis)
                    if behavioral_data:
                        stats['behavioral_detections'] += 1
                    
                    # Entropy
                    entropy_data = json.loads(analysis.entropy_data)
                    if entropy_data.get('suspicious'):
                        stats['entropy_anomalies'] += 1
                    
                    # Evasion
                    evasion_data = json.loads(analysis.evasion_analysis)
                    if evasion_data.get('evasion_score', {}).get('score', 0) > 30:
                        stats['evasion_techniques'] += 1
                    
                    # ATT&CK
                    attack_data = json.loads(analysis.attack_techniques)
                    if attack_data.get('techniques_found'):
                        stats['attack_techniques'] += 1
                
                except:
                    pass
            
            return stats
        except Exception as e:
            return {'error': str(e)}
    
    def generate_executive_summary(self) -> Dict:
        """Generate executive summary for decision makers"""
        try:
            metrics = self._get_key_metrics()
            trends = self._get_threat_trends(days=7)  # Last 7 days
            top_threats = self._get_top_threats(limit=5)
            
            # Calculate trend
            if trends.get('malware_by_day'):
                recent_days = trends['malware_by_day'][-7:]
                if len(recent_days) >= 2:
                    trend_direction = 'increasing' if recent_days[-1]['count'] > recent_days[-2]['count'] else 'decreasing'
                else:
                    trend_direction = 'stable'
            else:
                trend_direction = 'unknown'
            
            summary = {
                'report_date': datetime.utcnow().isoformat(),
                'key_findings': {
                    'total_files_analyzed': metrics.get('total_files_analyzed', 0),
                    'malware_detected': metrics.get('malware_detected', 0),
                    'detection_rate': f"{metrics.get('detection_rate_percent', 0):.1f}%",
                    'critical_threats': metrics.get('critical_threats', 0),
                },
                'threat_trend': trend_direction,
                'top_threats': top_threats,
                'risk_assessment': {
                    'average_risk': metrics.get('average_risk_score', 0),
                    'maximum_risk': metrics.get('maximum_risk_score', 0),
                },
                'recommendations': self._generate_exec_recommendations(metrics),
            }
            
            return summary
        except Exception as e:
            return {'error': str(e)}
    
    def _generate_exec_recommendations(self, metrics: Dict) -> List[str]:
        """Generate executive recommendations"""
        recommendations = []
        
        if metrics.get('critical_threats', 0) > 0:
            recommendations.append(
                f"CRITICAL: {metrics['critical_threats']} critical threats detected. Immediate action required."
            )
        
        if metrics.get('detection_rate_percent', 0) > 50:
            recommendations.append(
                "High malware detection rate detected. Consider enhanced endpoint security."
            )
        
        if metrics.get('average_risk_score', 0) > 50:
            recommendations.append(
                "Average risk score is elevated. Review security posture and incident response procedures."
            )
        
        if not recommendations:
            recommendations.append("Current threat level is normal. Continue monitoring.")
        
        return recommendations
