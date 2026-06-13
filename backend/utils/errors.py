class AnalysisError(Exception):
    """Base exception for analysis errors"""
    pass

class FileValidationError(AnalysisError):
    """Exception for file validation errors"""
    pass

class DIEAnalysisError(AnalysisError):
    """Exception for DIE analysis errors"""
    pass

class LEIFAnalysisError(AnalysisError):
    """Exception for LIEF analysis errors"""
    pass

class PEFileAnalysisError(AnalysisError):
    """Exception for pefile analysis errors"""
    pass

class FLOSSAnalysisError(AnalysisError):
    """Exception for FLOSS analysis errors"""
    pass

class YARAAnalysisError(AnalysisError):
    """Exception for YARA analysis errors"""
    pass

class DatabaseError(AnalysisError):
    """Exception for database operations"""
    pass
