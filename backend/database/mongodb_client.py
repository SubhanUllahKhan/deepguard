"""MongoDB integration for saving analysis results"""

import logging
from datetime import datetime
from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
import json

logger = logging.getLogger(__name__)

class MongoDBClient:
    """Client for MongoDB operations"""
    
    def __init__(self, uri="mongodb://localhost:27017", db_name="virus_detection"):
        """
        Initialize MongoDB client
        
        Args:
            uri: MongoDB connection string
            db_name: Database name
        """
        self.uri = uri
        self.db_name = db_name
        self.client = None
        self.db = None
        self._connected = False
        
    def connect(self):
        """Establish connection to MongoDB"""
        try:
            self.client = MongoClient(
                self.uri,
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=5000,
                socketTimeoutMS=5000
            )
            # Test connection
            self.client.admin.command('ping')
            self.db = self.client[self.db_name]
            self._connected = True
            
            # Create indexes
            self._create_indexes()
            logger.info(f"Connected to MongoDB: {self.db_name}")
            return True
        except (ConnectionFailure, ServerSelectionTimeoutError) as e:
            logger.warning(f"MongoDB connection failed: {e}. Operating without MongoDB.")
            self._connected = False
            return False
        except Exception as e:
            logger.error(f"MongoDB error: {e}")
            self._connected = False
            return False
    
    def _create_indexes(self):
        """Create database indexes for optimal querying"""
        try:
            collection = self.db['analysis_results']
            collection.create_index('file_hash')
            collection.create_index('filename')
            collection.create_index('risk_score')
            collection.create_index('created_at')
            collection.create_index('risk_level')
            logger.info("MongoDB indexes created")
        except Exception as e:
            logger.warning(f"Could not create indexes: {e}")
    
    def save_analysis(self, analysis_data):
        """
        Save analysis result to MongoDB
        
        Args:
            analysis_data: Dictionary with analysis results
            
        Returns:
            bool: True if successful, False otherwise
        """
        if not self._connected:
            logger.debug("MongoDB not connected, skipping save")
            return False
            
        try:
            collection = self.db['analysis_results']
            
            # Prepare document
            document = {
                'filename': analysis_data.get('filename', 'unknown'),
                'file_hash': analysis_data.get('file_hash', ''),
                'file_size': analysis_data.get('file_size', 0),
                'risk_score': analysis_data.get('risk_score', 0.0),
                'risk_level': analysis_data.get('risk_level', 'MINIMAL'),
                'analysis_status': analysis_data.get('analysis_status', 'success'),
                'analysis_duration_seconds': analysis_data.get('analysis_duration_seconds', 0),
                'created_at': datetime.utcnow(),
                'updated_at': datetime.utcnow(),
                
                # Analysis results
                'packer_info': analysis_data.get('analysis', {}).get('die', {}),
                'pe_metadata': analysis_data.get('analysis', {}).get('pe_metadata', {}),
                'lief_data': analysis_data.get('analysis', {}).get('lief_data', {}),
                'strings': analysis_data.get('analysis', {}).get('strings', {}),
                'yara_hits': analysis_data.get('analysis', {}).get('yara_hits', []),
                
                # Advanced detection
                'advanced_detections': analysis_data.get('advanced_detections', {}),
                'behavioral_analysis': analysis_data.get('advanced_detections', {}).get('behavioral', {}),
                'entropy_data': analysis_data.get('advanced_detections', {}).get('entropy', {}),
                
                # Security analysis
                'ioc_analysis': analysis_data.get('ioc_analysis', {}),
                'attack_techniques': analysis_data.get('attack_techniques', {}),
                'resource_analysis': analysis_data.get('resource_analysis', {}),
                'evasion_analysis': analysis_data.get('evasion_analysis', {}),
                'evasion_analysis': analysis_data.get('evasion_analysis', {}),
                'capa_analysis': analysis_data.get('capa_analysis', {}),
                'cuckoo_analysis': analysis_data.get('cuckoo_analysis', {}),
                
                # Report
                'threat_report': analysis_data.get('threat_report', {}),
                'error_message': analysis_data.get('error_message', ''),
            }
            
            result = collection.insert_one(document)
            logger.info(f"Saved analysis to MongoDB: {result.inserted_id}")
            return True
            
        except Exception as e:
            logger.error(f"Error saving to MongoDB: {e}")
            return False
    
    def get_analysis(self, file_hash):
        """
        Retrieve analysis result from MongoDB
        
        Args:
            file_hash: File hash to search for
            
        Returns:
            dict: Analysis result or None
        """
        if not self._connected:
            return None
            
        try:
            collection = self.db['analysis_results']
            result = collection.find_one({'file_hash': file_hash}, sort=[('created_at', -1)])
            if result:
                result['_id'] = str(result['_id'])  # Convert ObjectId to string
            return result
        except Exception as e:
            logger.error(f"Error retrieving from MongoDB: {e}")
            return None
    
    def get_statistics(self):
        """
        Get analysis statistics from MongoDB
        
        Returns:
            dict: Statistics
        """
        if not self._connected:
            return {}
            
        try:
            collection = self.db['analysis_results']
            total = collection.count_documents({})
            
            stats = {
                'total_analyses': total,
                'by_risk_level': {},
                'average_risk_score': 0,
                'recent_analyses': []
            }
            
            # Risk level breakdown
            for level in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'MINIMAL']:
                count = collection.count_documents({'risk_level': level})
                stats['by_risk_level'][level] = count
            
            # Average risk score
            result = collection.aggregate([
                {'$group': {'_id': None, 'avg_score': {'$avg': '$risk_score'}}}
            ])
            result_list = list(result)
            if result_list:
                stats['average_risk_score'] = round(result_list[0]['avg_score'], 2)
            
            # Recent analyses (last 10)
            recent = collection.find({}, sort=[('created_at', -1)]).limit(10)
            stats['recent_analyses'] = [
                {
                    'filename': r.get('filename'),
                    'risk_level': r.get('risk_level'),
                    'risk_score': r.get('risk_score'),
                    'created_at': str(r.get('created_at', ''))
                }
                for r in recent
            ]
            
            return stats
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {}
    
    def save_user_event(self, event_type, user_data):
        """
        Save user event (login, signup, logout) to MongoDB
        
        Args:
            event_type: 'login', 'signup', 'logout'
            user_data: Dictionary with user event data
            
        Returns:
            bool: True if successful, False otherwise
        """
        if not self._connected:
            logger.debug("MongoDB not connected, skipping user event save")
            return False
            
        try:
            collection = self.db['user_events']
            
            # Prepare document
            document = {
                'event_type': event_type,
                'user_id': user_data.get('user_id'),
                'username': user_data.get('username'),
                'email': user_data.get('email'),
                'ip_address': user_data.get('ip_address'),
                'user_agent': user_data.get('user_agent'),
                'timestamp': datetime.utcnow(),
                'session_token': user_data.get('session_token'),
                'additional_data': user_data.get('additional_data', {})
            }
            
            result = collection.insert_one(document)
            logger.info(f"Saved user event to MongoDB: {event_type} for user {user_data.get('username')}")
            return True
            
        except Exception as e:
            logger.error(f"Error saving user event to MongoDB: {e}")
            return False
    
    def get_user_events(self, user_id=None, event_type=None, limit=50):
        """
        Retrieve user events from MongoDB
        
        Args:
            user_id: Filter by user ID
            event_type: Filter by event type
            limit: Maximum number of events to return
            
        Returns:
            list: List of user events
        """
        if not self._connected:
            return []
            
        try:
            collection = self.db['user_events']
            query = {}
            if user_id:
                query['user_id'] = user_id
            if event_type:
                query['event_type'] = event_type
            
            results = list(collection.find(query).sort('timestamp', -1).limit(limit))
            for result in results:
                result['_id'] = str(result['_id'])
            return results
        except Exception as e:
            logger.error(f"Error retrieving user events from MongoDB: {e}")
            return []
    
    def disconnect(self):
        """Close MongoDB connection"""
        if self.client:
            self.client.close()
            self._connected = False
            logger.info("Disconnected from MongoDB")


# Global instance
_mongo_client = None

def get_mongo_client():
    """Get or create MongoDB client instance"""
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = MongoDBClient()
        _mongo_client.connect()
    return _mongo_client
