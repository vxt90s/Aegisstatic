"""Aegisstatic - Calibrated Static PE & YARA-X Malware Analyzer."""

__version__ = "1.0.0"

from .analyzer import analyze_file, analyze_directory
from .models import AnalysisReport

__all__ = ["analyze_file", "analyze_directory", "AnalysisReport", "__version__"]
