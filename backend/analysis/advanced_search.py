"""
Advanced Search & Filtering Module
Provides powerful search with hash lookup, metadata search, YARA matching, and IOC correlation
"""

import json
from typing import Dict, List, Tuple
from sqlalchemy import or_, and_, func
from datetime import datetime, timedelta


class AdvancedSearchEngine:
    """Advanced search and filtering for analysis results"""
    
    def __init__(self, db, AnalysisResult):
        self.db = db
        self.AnalysisResult = AnalysisResult
    
    def search_by_hash(self, hash_value: str, hash_type: str = 'sha256') -> Dict:
        """Search analysis results by file hash"""
        try:
            result = self.AnalysisResult.query.filter_by(file_hash=hash_value).first()
            
            if not result:
                return {
                    'found': False,
                    'message': f'No analysis found for {hash_type}: {hash_value}'
                }
            
            return {
                'found': True,
                'result': result.to_dict_full(),
                'cached': True,
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_filename(self, filename: str, partial: bool = True) -> List[Dict]:
        """Search analysis results by filename"""
        try:
            if partial:
                query = self.AnalysisResult.query.filter(
                    self.AnalysisResult.filename.ilike(f'%{filename}%')
                )
            else:
                query = self.AnalysisResult.query.filter_by(filename=filename)
            
            results = query.limit(50).all()
            
            return {
                'total': len(results),
                'results': [r.to_dict() for r in results]
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_risk_level(self, risk_level: str, operator: str = 'equal') -> Dict:
        """Search by risk level"""
        try:
            risk_levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL']
            
            if risk_level not in risk_levels:
                return {'error': f'Invalid risk level. Choose from: {", ".join(risk_levels)}'}
            
            if operator == 'equal':
                query = self.AnalysisResult.query.filter_by(risk_level=risk_level)
            elif operator == 'equal_or_higher':
                level_index = risk_levels.index(risk_level)
                higher_levels = risk_levels[:level_index + 1]
                query = self.AnalysisResult.query.filter(
                    self.AnalysisResult.risk_level.in_(higher_levels)
                )
            elif operator == 'equal_or_lower':
                level_index = risk_levels.index(risk_level)
                lower_levels = risk_levels[level_index:]
                query = self.AnalysisResult.query.filter(
                    self.AnalysisResult.risk_level.in_(lower_levels)
                )
            else:
                return {'error': 'Invalid operator'}
            
            results = query.limit(100).all()
            
            return {
                'total': len(results),
                'risk_level': risk_level,
                'operator': operator,
                'results': [r.to_dict() for r in results]
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_ioc(self, ioc_value: str, ioc_type: str = 'auto') -> Dict:
        """Search by indicators of compromise"""
        try:
            results = []
            detected_ioc_type = ioc_type
            
            # Auto-detect IOC type
            if ioc_type == 'auto':
                if self._is_ip(ioc_value):
                    detected_ioc_type = 'ip'
                elif self._is_domain(ioc_value):
                    detected_ioc_type = 'domain'
                elif self._is_hash(ioc_value):
                    detected_ioc_type = 'hash'
                else:
                    detected_ioc_type = 'unknown'
            
            # Query all analyses
            all_analyses = self.AnalysisResult.query.all()
            
            for analysis in all_analyses:
                try:
                    ioc_data = json.loads(analysis.ioc_analysis)
                    
                    if self._match_ioc(ioc_data, ioc_value, detected_ioc_type):
                        results.append({
                            'analysis_id': analysis.id,
                            'filename': analysis.filename,
                            'file_hash': analysis.file_hash,
                            'risk_score': analysis.risk_score,
                            'risk_level': analysis.risk_level,
                            'created_at': analysis.created_at.isoformat(),
                        })
                except:
                    pass
            
            return {
                'total': len(results),
                'ioc_type': detected_ioc_type,
                'ioc_value': ioc_value,
                'results': results
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_yara_rule(self, rule_name: str, partial: bool = True) -> Dict:
        """Search by YARA rule matches"""
        try:
            results = []
            all_analyses = self.AnalysisResult.query.all()
            
            for analysis in all_analyses:
                try:
                    yara_data = json.loads(analysis.yara_hits)
                    
                    if self._match_yara_rule(yara_data, rule_name, partial):
                        results.append({
                            'analysis_id': analysis.id,
                            'filename': analysis.filename,
                            'file_hash': analysis.file_hash,
                            'risk_score': analysis.risk_score,
                            'yara_matches': yara_data.get('matched_rules', []),
                        })
                except:
                    pass
            
            return {
                'total': len(results),
                'rule_name': rule_name,
                'partial_match': partial,
                'results': results
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_metadata(self, metadata_filter: Dict) -> Dict:
        """Advanced metadata search"""
        try:
            query = self.AnalysisResult.query
            
            # File size range
            if 'file_size_min' in metadata_filter:
                query = query.filter(
                    self.AnalysisResult.file_size >= metadata_filter['file_size_min']
                )
            
            if 'file_size_max' in metadata_filter:
                query = query.filter(
                    self.AnalysisResult.file_size <= metadata_filter['file_size_max']
                )
            
            # Date range
            if 'date_from' in metadata_filter:
                date_from = datetime.fromisoformat(metadata_filter['date_from'])
                query = query.filter(self.AnalysisResult.created_at >= date_from)
            
            if 'date_to' in metadata_filter:
                date_to = datetime.fromisoformat(metadata_filter['date_to'])
                query = query.filter(self.AnalysisResult.created_at <= date_to)
            
            # Risk score range
            if 'risk_score_min' in metadata_filter:
                query = query.filter(
                    self.AnalysisResult.risk_score >= metadata_filter['risk_score_min']
                )
            
            if 'risk_score_max' in metadata_filter:
                query = query.filter(
                    self.AnalysisResult.risk_score <= metadata_filter['risk_score_max']
                )
            
            # Analysis status
            if 'status' in metadata_filter:
                query = query.filter_by(analysis_status=metadata_filter['status'])
            
            results = query.limit(100).all()
            
            return {
                'total': len(results),
                'filter': metadata_filter,
                'results': [r.to_dict() for r in results]
            }
        except Exception as e:
            return {'error': str(e)}
    
    def advanced_filter(self, filters: Dict) -> Dict:
        """Apply multiple filters simultaneously"""
        try:
            query = self.AnalysisResult.query
            applied_filters = []
            
            # Filename filter
            if 'filename' in filters:
                query = query.filter(
                    self.AnalysisResult.filename.ilike(f'%{filters["filename"]}%')
                )
                applied_filters.append(f'filename like {filters["filename"]}')
            
            # Risk level filter
            if 'risk_levels' in filters:
                query = query.filter(
                    self.AnalysisResult.risk_level.in_(filters['risk_levels'])
                )
                applied_filters.append(f'risk_level in {filters["risk_levels"]}')
            
            # Risk score range
            if 'min_risk_score' in filters:
                query = query.filter(
                    self.AnalysisResult.risk_score >= filters['min_risk_score']
                )
                applied_filters.append(f'risk_score >= {filters["min_risk_score"]}')
            
            if 'max_risk_score' in filters:
                query = query.filter(
                    self.AnalysisResult.risk_score <= filters['max_risk_score']
                )
                applied_filters.append(f'risk_score <= {filters["max_risk_score"]}')
            
            # Date range
            if 'days_back' in filters:
                date_cutoff = datetime.utcnow() - timedelta(days=filters['days_back'])
                query = query.filter(self.AnalysisResult.created_at >= date_cutoff)
                applied_filters.append(f'analyzed in last {filters["days_back"]} days')
            
            # Analysis status
            if 'status' in filters:
                query = query.filter_by(analysis_status=filters['status'])
                applied_filters.append(f'status = {filters["status"]}')
            
            # File size range
            if 'min_file_size' in filters:
                query = query.filter(self.AnalysisResult.file_size >= filters['min_file_size'])
                applied_filters.append(f'file_size >= {filters["min_file_size"]}')
            
            if 'max_file_size' in filters:
                query = query.filter(self.AnalysisResult.file_size <= filters['max_file_size'])
                applied_filters.append(f'file_size <= {filters["max_file_size"]}')
            
            # Sort
            sort_by = filters.get('sort_by', 'created_at')
            sort_order = filters.get('sort_order', 'desc')
            
            if sort_by == 'risk_score':
                query = query.order_by(
                    self.AnalysisResult.risk_score.desc() if sort_order == 'desc' else self.AnalysisResult.risk_score.asc()
                )
            else:
                query = query.order_by(
                    self.AnalysisResult.created_at.desc() if sort_order == 'desc' else self.AnalysisResult.created_at.asc()
                )
            
            # Pagination
            page = filters.get('page', 1)
            per_page = filters.get('per_page', 20)
            
            pagination = query.paginate(page=page, per_page=per_page)
            
            return {
                'total': pagination.total,
                'pages': pagination.pages,
                'current_page': page,
                'applied_filters': applied_filters,
                'results': [r.to_dict() for r in pagination.items]
            }
        except Exception as e:
            return {'error': str(e)}
    
    def search_by_attack_technique(self, technique_id: str) -> Dict:
        """Search by MITRE ATT&CK technique"""
        try:
            results = []
            all_analyses = self.AnalysisResult.query.all()
            
            for analysis in all_analyses:
                try:
                    attack_data = json.loads(analysis.attack_techniques)
                    techniques = attack_data.get('techniques_found', [])
                    
                    for tech in techniques:
                        if tech.get('technique') == technique_id:
                            results.append({
                                'analysis_id': analysis.id,
                                'filename': analysis.filename,
                                'file_hash': analysis.file_hash,
                                'risk_score': analysis.risk_score,
                                'technique': tech,
                            })
                            break
                except:
                    pass
            
            return {
                'total': len(results),
                'technique_id': technique_id,
                'results': results
            }
        except Exception as e:
            return {'error': str(e)}
    
    # Helper methods
    def _is_ip(self, value: str) -> bool:
        """Check if value is an IP address"""
        parts = value.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except:
            return False
    
    def _is_domain(self, value: str) -> bool:
        """Check if value is a domain"""
        return '.' in value and not self._is_ip(value) and not self._is_hash(value)
    
    def _is_hash(self, value: str) -> bool:
        """Check if value is a file hash"""
        return len(value) in [32, 40, 64, 128] and all(c in '0123456789abcdefABCDEF' for c in value)
    
    def _match_ioc(self, ioc_data: Dict, ioc_value: str, ioc_type: str) -> bool:
        """Check if IOC matches in analysis data"""
        if ioc_type == 'ip':
            for ip in ioc_data.get('ips', []):
                if ip.get('ip') == ioc_value:
                    return True
        elif ioc_type == 'domain':
            for domain in ioc_data.get('domains', []):
                if domain.get('domain') == ioc_value:
                    return True
        elif ioc_type == 'hash':
            hashes = ioc_data.get('hashes', {})
            return ioc_value in [hashes.get('md5'), hashes.get('sha1'), hashes.get('sha256')]
        
        return False
    
    def _match_yara_rule(self, yara_data: Dict, rule_name: str, partial: bool) -> bool:
        """Check if YARA rule matches"""
        matched_rules = yara_data.get('matched_rules', [])
        
        for rule in matched_rules:
            rule_str = str(rule)
            if partial:
                if rule_name.lower() in rule_str.lower():
                    return True
            else:
                if rule_name == rule_str:
                    return True
        
        return False
    
    def get_search_statistics(self) -> Dict:
        """Get overall search statistics"""
        try:
            total_analyses = self.AnalysisResult.query.count()
            
            risk_distribution = {}
            for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL']:
                count = self.AnalysisResult.query.filter_by(risk_level=level).count()
                risk_distribution[level] = count
            
            avg_risk_score = self.db.session.query(
                func.avg(self.AnalysisResult.risk_score)
            ).scalar() or 0
            
            return {
                'total_analyses': total_analyses,
                'risk_distribution': risk_distribution,
                'average_risk_score': float(avg_risk_score),
            }
        except Exception as e:
            return {'error': str(e)}
