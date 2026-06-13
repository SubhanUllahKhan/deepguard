"""
Performance optimization module
Improves analysis speed and efficiency
"""

import os
import time
import threading
from typing import Callable, Dict, Any, Optional, List
from functools import wraps
from concurrent.futures import ThreadPoolExecutor, as_completed
import logging


class AnalysisOptimizer:
    """Optimize analysis pipeline for better performance"""
    
    def __init__(self, max_workers: int = 4):
        self.max_workers = max_workers
        self.executor = ThreadPoolExecutor(max_workers=max_workers)
        self.logger = logging.getLogger(__name__)
    
    def parallel_analysis(self, analyzers: List[tuple[str, Callable]], file_path: str) -> Dict[str, Any]:
        """
        Run multiple analyzers in parallel
        
        Args:
            analyzers: List of (name, analyzer_func) tuples
            file_path: Path to file being analyzed
            
        Returns:
            Dictionary with results from each analyzer
        """
        results = {}
        futures = {}
        
        try:
            # Submit all analysis tasks
            for name, analyzer_func in analyzers:
                future = self.executor.submit(analyzer_func, file_path)
                futures[future] = name
            
            # Collect results as they complete
            for future in as_completed(futures, timeout=300):  # 5 minute timeout
                analyzer_name = futures[future]
                try:
                    result = future.result()
                    results[analyzer_name] = result
                    self.logger.info(f"✓ {analyzer_name} analysis completed")
                except Exception as e:
                    self.logger.error(f"✗ {analyzer_name} analysis failed: {e}")
                    results[analyzer_name] = {'error': str(e)}
        
        except Exception as e:
            self.logger.error(f"Parallel analysis error: {e}")
        
        return results
    
    def batch_analysis(self, files: List[str], analyzer_func: Callable) -> Dict[str, Any]:
        """
        Analyze multiple files in batches
        
        Args:
            files: List of file paths
            analyzer_func: Analysis function to apply
            
        Returns:
            Dictionary mapping file paths to results
        """
        results = {}
        
        try:
            futures = {
                self.executor.submit(analyzer_func, file): file 
                for file in files
            }
            
            for future in as_completed(futures):
                file_path = futures[future]
                try:
                    result = future.result()
                    results[file_path] = result
                except Exception as e:
                    self.logger.error(f"Batch analysis error for {file_path}: {e}")
                    results[file_path] = {'error': str(e)}
        
        except Exception as e:
            self.logger.error(f"Batch processing error: {e}")
        
        return results


class CachingStrategy:
    """Intelligent caching for analysis results"""
    
    def __init__(self):
        self.cache = {}
        self.access_times = {}
        self.max_cache_size = 100
    
    def get_cached(self, key: str) -> Optional[Dict]:
        """Get cached result if available"""
        if key in self.cache:
            self.access_times[key] = time.time()
            return self.cache[key]
        return None
    
    def cache_result(self, key: str, result: Dict) -> None:
        """Cache analysis result with LRU eviction"""
        if len(self.cache) >= self.max_cache_size:
            # Remove least recently used
            lru_key = min(self.access_times, key=self.access_times.get)
            del self.cache[lru_key]
            del self.access_times[lru_key]
        
        self.cache[key] = result
        self.access_times[key] = time.time()
    
    def clear_cache(self) -> None:
        """Clear all cached results"""
        self.cache.clear()
        self.access_times.clear()


class ResourceMonitor:
    """Monitor system resources during analysis"""
    
    @staticmethod
    def get_memory_usage() -> Dict[str, float]:
        """Get current memory usage"""
        try:
            import psutil
            process = psutil.Process()
            mem_info = process.memory_info()
            return {
                'rss_mb': mem_info.rss / (1024 * 1024),  # Resident Set Size
                'vms_mb': mem_info.vms / (1024 * 1024),  # Virtual Memory Size
                'percent': process.memory_percent()
            }
        except ImportError:
            return {'error': 'psutil not installed'}
    
    @staticmethod
    def get_cpu_usage() -> Dict[str, float]:
        """Get current CPU usage"""
        try:
            import psutil
            return {
                'percent': psutil.cpu_percent(interval=1),
                'count': psutil.cpu_count()
            }
        except ImportError:
            return {'error': 'psutil not installed'}
    
    @staticmethod
    def check_disk_space(path: str) -> Dict[str, Any]:
        """Check available disk space"""
        try:
            import shutil
            stat = shutil.disk_usage(path)
            total_gb = stat.total / (1024 ** 3)
            used_gb = stat.used / (1024 ** 3)
            free_gb = stat.free / (1024 ** 3)
            
            return {
                'total_gb': round(total_gb, 2),
                'used_gb': round(used_gb, 2),
                'free_gb': round(free_gb, 2),
                'percent_used': round((stat.used / stat.total) * 100, 1)
            }
        except Exception as e:
            return {'error': str(e)}


class AnalysisScheduler:
    """Schedule and prioritize analysis tasks"""
    
    def __init__(self, max_queue_size: int = 50):
        self.queue = []
        self.max_queue_size = max_queue_size
        self.processing = False
        self.lock = threading.Lock()
    
    def add_task(self, task: Dict[str, Any], priority: int = 0) -> bool:
        """
        Add analysis task to queue
        
        Args:
            task: Task dictionary with file info
            priority: Higher = earlier execution
            
        Returns:
            True if added, False if queue is full
        """
        with self.lock:
            if len(self.queue) >= self.max_queue_size:
                return False
            
            task['priority'] = priority
            task['timestamp'] = time.time()
            self.queue.append(task)
            
            # Sort by priority (descending) then by timestamp
            self.queue.sort(
                key=lambda x: (-x.get('priority', 0), x.get('timestamp', 0))
            )
            
            return True
    
    def get_next_task(self) -> Optional[Dict]:
        """Get next task from queue"""
        with self.lock:
            return self.queue.pop(0) if self.queue else None
    
    def get_queue_status(self) -> Dict[str, Any]:
        """Get current queue status"""
        with self.lock:
            return {
                'pending_tasks': len(self.queue),
                'max_queue_size': self.max_queue_size,
                'is_processing': self.processing,
                'next_task': self.queue[0] if self.queue else None
            }


def measure_performance(func: Callable) -> Callable:
    """Decorator to measure function performance"""
    @wraps(func)
    def wrapper(*args, **kwargs) -> tuple[Any, float]:
        start_time = time.time()
        try:
            result = func(*args, **kwargs)
            elapsed = time.time() - start_time
            logging.info(f"{func.__name__} completed in {elapsed:.2f} seconds")
            return result, elapsed
        except Exception as e:
            elapsed = time.time() - start_time
            logging.error(f"{func.__name__} failed after {elapsed:.2f} seconds: {e}")
            raise
    
    return wrapper


class AnalysisTimings:
    """Track analysis timings for optimization"""
    
    def __init__(self):
        self.timings = {}
        self.lock = threading.Lock()
    
    def start(self, analysis_id: str, component: str):
        """Start timing a component"""
        with self.lock:
            if analysis_id not in self.timings:
                self.timings[analysis_id] = {}
            
            self.timings[analysis_id][f"{component}_start"] = time.time()
    
    def stop(self, analysis_id: str, component: str):
        """Stop timing a component"""
        with self.lock:
            if analysis_id in self.timings:
                start = self.timings[analysis_id].get(f"{component}_start")
                if start:
                    elapsed = time.time() - start
                    self.timings[analysis_id][f"{component}_time"] = elapsed
                    logging.debug(f"{component} took {elapsed:.2f}s")
    
    def get_timings(self, analysis_id: str) -> Dict[str, float]:
        """Get all timings for an analysis"""
        with self.lock:
            return {
                k: v for k, v in self.timings.get(analysis_id, {}).items()
                if k.endswith('_time')
            }
    
    def cleanup(self, analysis_id: str):
        """Clean up timings for completed analysis"""
        with self.lock:
            self.timings.pop(analysis_id, None)


# Global optimization instances
analysis_optimizer = AnalysisOptimizer()
caching_strategy = CachingStrategy()
resource_monitor = ResourceMonitor()
analysis_scheduler = AnalysisScheduler()
analysis_timings = AnalysisTimings()
