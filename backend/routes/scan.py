from fastapi import APIRouter, HTTPException, BackgroundTasks
from models.scan import ScanRequest, ScanResult, ScanStatus, ScanStatusResponse, ChatRequest, ChatResponse
from models.database import get_scans_collection
from services.scanner import VulnerabilityScanner
from services.ai_analyzer import AIAnalyzer
from datetime import datetime
import uuid

router = APIRouter(prefix="/api/scan", tags=["Scanning"])

# Store active scans in memory (in production, use Redis or similar)
active_scans = {}


async def perform_scan(scan_id: str, scan_request: ScanRequest):
    """Background task to perform the actual scan"""
    scans_collection = await get_scans_collection()
    
    try:
        # Update scan status to running
        active_scans[scan_id] = {
            "status": ScanStatus.RUNNING,
            "progress": 10,
            "message": "Initializing scan..."
        }
        
        # Initialize scanner
        scanner = VulnerabilityScanner()
        
        # Update progress
        active_scans[scan_id]["progress"] = 30
        active_scans[scan_id]["message"] = "Scanning for vulnerabilities..."
        
        # Perform scan
        vulnerabilities = await scanner.scan_wordpress_site(scan_request)
        
        # Update progress
        active_scans[scan_id]["progress"] = 70
        active_scans[scan_id]["message"] = "Analyzing results with AI..."
        
        # AI Analysis
        ai_analyzer = AIAnalyzer()
        site_info = {
            "site_url": scan_request.site_url,
            "wp_version": scan_request.wp_version
        }
        ai_results = await ai_analyzer.analyze_vulnerabilities(vulnerabilities, site_info)
        
        # Count vulnerabilities by severity
        severity_counts = {
            "critical": sum(1 for v in vulnerabilities if v.severity.value == "critical"),
            "high": sum(1 for v in vulnerabilities if v.severity.value == "high"),
            "medium": sum(1 for v in vulnerabilities if v.severity.value == "medium"),
            "low": sum(1 for v in vulnerabilities if v.severity.value == "low"),
            "info": sum(1 for v in vulnerabilities if v.severity.value == "info")
        }
        
        # Create scan result
        scan_result = ScanResult(
            scan_id=scan_id,
            site_url=scan_request.site_url,
            status=ScanStatus.COMPLETED,
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(),
            wp_version=scan_request.wp_version,
            total_vulnerabilities=len(vulnerabilities),
            critical_count=severity_counts["critical"],
            high_count=severity_counts["high"],
            medium_count=severity_counts["medium"],
            low_count=severity_counts["low"],
            info_count=severity_counts["info"],
            vulnerabilities=vulnerabilities,
            scan_summary=ai_results["summary"],
            ai_recommendations=ai_results["recommendations"]
        )
        
        # Save to database
        await scans_collection.insert_one(scan_result.dict())
        
        # Update active scans
        active_scans[scan_id] = {
            "status": ScanStatus.COMPLETED,
            "progress": 100,
            "message": "Scan completed successfully",
            "result": scan_result
        }
        
    except Exception as e:
        # Handle errors
        error_message = str(e)
        active_scans[scan_id] = {
            "status": ScanStatus.FAILED,
            "progress": 0,
            "message": f"Scan failed: {error_message}"
        }
        
        # Save failed scan to database
        scan_result = ScanResult(
            scan_id=scan_id,
            site_url=scan_request.site_url,
            status=ScanStatus.FAILED,
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(),
            wp_version=scan_request.wp_version,
            error_message=error_message
        )
        await scans_collection.insert_one(scan_result.dict())


@router.post("/start", response_model=dict)
async def start_scan(scan_request: ScanRequest, background_tasks: BackgroundTasks):
    """
    Start a new security scan
    """
    # Generate unique scan ID
    scan_id = str(uuid.uuid4())
    
    # Initialize scan status
    active_scans[scan_id] = {
        "status": ScanStatus.PENDING,
        "progress": 0,
        "message": "Scan queued"
    }
    
    # Add scan to background tasks
    background_tasks.add_task(perform_scan, scan_id, scan_request)
    
    return {
        "success": True,
        "scan_id": scan_id,
        "message": "Scan started successfully"
    }


@router.get("/status/{scan_id}", response_model=ScanStatusResponse)
async def get_scan_status(scan_id: str):
    """
    Get the status of a running or completed scan
    """
    if scan_id not in active_scans:
        # Check database for completed scans
        scans_collection = await get_scans_collection()
        scan_data = await scans_collection.find_one({"scan_id": scan_id})
        
        if not scan_data:
            raise HTTPException(status_code=404, detail="Scan not found")
        
        scan_result = ScanResult(**scan_data)
        return ScanStatusResponse(
            scan_id=scan_id,
            status=scan_result.status,
            progress=100 if scan_result.status == ScanStatus.COMPLETED else 0,
            message="Scan completed" if scan_result.status == ScanStatus.COMPLETED else "Scan failed",
            result=scan_result
        )
    
    scan_info = active_scans[scan_id]
    
    return ScanStatusResponse(
        scan_id=scan_id,
        status=scan_info["status"],
        progress=scan_info["progress"],
        message=scan_info["message"],
        result=scan_info.get("result")
    )


@router.get("/result/{scan_id}", response_model=ScanResult)
async def get_scan_result(scan_id: str):
    """
    Get the detailed result of a completed scan
    """
    scans_collection = await get_scans_collection()
    scan_data = await scans_collection.find_one({"scan_id": scan_id})
    
    if not scan_data:
        raise HTTPException(status_code=404, detail="Scan not found")
    
    return ScanResult(**scan_data)


@router.post("/chat", response_model=ChatResponse)
async def chat_with_ai(request: ChatRequest):
    """
    Chat with AI about security findings
    """
    scan_context = None
    
    # If scan_id is provided, get scan context
    if request.scan_id:
        # Check active scans first
        if request.scan_id in active_scans and active_scans[request.scan_id].get("result"):
            scan_result = active_scans[request.scan_id]["result"]
            scan_context = scan_result.dict()
        else:
            # Check database
            scans_collection = await get_scans_collection()
            scan_data = await scans_collection.find_one({"scan_id": request.scan_id})
            if scan_data:
                scan_context = scan_data
    
    # If context provided directly in request
    if request.context:
        scan_context = request.context
        
    # Generate AI response
    ai_analyzer = AIAnalyzer()
    response_text = await ai_analyzer.chat_with_ai(request.message, scan_context)
    
    return ChatResponse(response=response_text)
