from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime
from enum import Enum


class ScanStatus(str, Enum):
    """Scan status enumeration"""
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class VulnerabilitySeverity(str, Enum):
    """Vulnerability severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class PluginInfo(BaseModel):
    """WordPress plugin information"""
    name: str
    version: str
    active: bool
    path: str
    slug: str  # Plugin directory name (e.g., 'contact-form-7')


class ThemeInfo(BaseModel):
    """WordPress theme information"""
    name: str
    version: str
    active: bool
    slug: str


class ScanRequest(BaseModel):
    """Request model for starting a scan"""
    site_url: str
    wp_version: str
    plugins: List[PluginInfo]
    themes: List[ThemeInfo]


class Vulnerability(BaseModel):
    """Vulnerability model"""
    id: Optional[str] = None
    type: str
    severity: VulnerabilitySeverity
    title: str
    description: str
    affected_component: str
    location: Optional[str] = None
    recommendation: str
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    ai_analysis: Optional[str] = None
    detected_at: datetime = Field(default_factory=datetime.utcnow)


class ScanResult(BaseModel):
    """Scan result model"""
    scan_id: str
    site_url: str
    status: ScanStatus
    started_at: datetime = Field(default_factory=datetime.utcnow)
    completed_at: Optional[datetime] = None
    wp_version: str
    total_vulnerabilities: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    vulnerabilities: List[Vulnerability] = []
    scan_summary: Optional[str] = None
    ai_recommendations: Optional[str] = None
    error_message: Optional[str] = None


class ScanStatusResponse(BaseModel):
    """Response model for scan status"""
    scan_id: str
    status: ScanStatus
    progress: int  # 0-100
    message: str
    result: Optional[ScanResult] = None


class ReportSummary(BaseModel):
    """Report summary model"""
    report_id: str
    scan_id: str
    site_url: str
    created_at: datetime
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    status: ScanStatus


class ChatRequest(BaseModel):
    """Request model for AI chat"""
    message: str
    scan_id: Optional[str] = None
    context: Optional[Dict[str, Any]] = None


class ChatResponse(BaseModel):
    """Response model for AI chat"""
    response: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
