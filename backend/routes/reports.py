from fastapi import APIRouter, HTTPException, Response
from models.scan import ReportSummary, ScanResult
from models.database import get_scans_collection
from typing import List
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.units import inch
import io
import csv
from services.ai_analyzer import AIAnalyzer

router = APIRouter(prefix="/api/reports", tags=["Reports"])


@router.get("/list", response_model=List[ReportSummary])
async def list_reports(limit: int = 50):
    """
    Get list of all scan reports
    """
    scans_collection = await get_scans_collection()
    
    # Fetch recent scans
    cursor = scans_collection.find().sort("started_at", -1).limit(limit)
    scans = await cursor.to_list(length=limit)
    
    reports = []
    for scan in scans:
        reports.append(ReportSummary(
            report_id=scan["scan_id"],
            scan_id=scan["scan_id"],
            site_url=scan["site_url"],
            created_at=scan["started_at"],
            total_vulnerabilities=scan.get("total_vulnerabilities", 0),
            critical_count=scan.get("critical_count", 0),
            high_count=scan.get("high_count", 0),
            medium_count=scan.get("medium_count", 0),
            low_count=scan.get("low_count", 0),
            status=scan["status"]
        ))
    
    return reports


@router.get("/detail/{report_id}", response_model=ScanResult)
async def get_report_detail(report_id: str):
    """
    Get detailed report for a specific scan
    """
    scans_collection = await get_scans_collection()
    scan_data = await scans_collection.find_one({"scan_id": report_id})
    
    if not scan_data:
        raise HTTPException(status_code=404, detail="Report not found")
    
    return ScanResult(**scan_data)


@router.post("/analyze/{report_id}", response_model=ScanResult)
async def analyze_report(report_id: str):
    """
    Trigger AI analysis for a specific report
    """
    scans_collection = await get_scans_collection()
    scan_data = await scans_collection.find_one({"scan_id": report_id})
    
    if not scan_data:
        raise HTTPException(status_code=404, detail="Report not found")
    
    scan_result = ScanResult(**scan_data)
    
    # Perform AI Analysis
    ai_analyzer = AIAnalyzer()
    site_info = {
        "site_url": scan_result.site_url,
        "wp_version": scan_result.wp_version
    }
    
    ai_results = await ai_analyzer.analyze_vulnerabilities(scan_result.vulnerabilities, site_info)
    
    # Update scan result with new AI analysis
    scan_result.scan_summary = ai_results["summary"]
    scan_result.ai_recommendations = ai_results["recommendations"]
    
    # Save updated result to database
    await scans_collection.update_one(
        {"scan_id": report_id},
        {"$set": {
            "scan_summary": scan_result.scan_summary,
            "ai_recommendations": scan_result.ai_recommendations
        }}
    )
    
    return scan_result


@router.get("/export/{report_id}/pdf")
async def export_report_pdf(report_id: str):
    """
    Export report as PDF
    """
    scans_collection = await get_scans_collection()
    scan_data = await scans_collection.find_one({"scan_id": report_id})
    
    if not scan_data:
        raise HTTPException(status_code=404, detail="Report not found")
    
    scan_result = ScanResult(**scan_data)
    
    # Create PDF
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    elements = []
    styles = getSampleStyleSheet()
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#1a1a1a'),
        spaceAfter=30,
    )
    elements.append(Paragraph("Security Scan Report", title_style))
    elements.append(Spacer(1, 0.2 * inch))
    
    # Site Information
    site_info = [
        ["Site URL:", scan_result.site_url],
        ["WordPress Version:", scan_result.wp_version],
        ["Scan Date:", scan_result.started_at.strftime("%Y-%m-%d %H:%M:%S")],
        ["Total Vulnerabilities:", str(scan_result.total_vulnerabilities)]
    ]
    
    site_table = Table(site_info, colWidths=[2*inch, 4*inch])
    site_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.grey),
        ('TEXTCOLOR', (0, 0), (0, -1), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, -1), 'Helvetica'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    elements.append(site_table)
    elements.append(Spacer(1, 0.3 * inch))
    
    # Severity Summary
    elements.append(Paragraph("Severity Summary", styles['Heading2']))
    severity_data = [
        ["Severity", "Count"],
        ["Critical", str(scan_result.critical_count)],
        ["High", str(scan_result.high_count)],
        ["Medium", str(scan_result.medium_count)],
        ["Low", str(scan_result.low_count)],
        ["Info", str(scan_result.info_count)]
    ]
    
    severity_table = Table(severity_data, colWidths=[3*inch, 3*inch])
    severity_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 10),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 12),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    elements.append(severity_table)
    elements.append(Spacer(1, 0.3 * inch))
    
    # AI Summary
    if scan_result.scan_summary:
        elements.append(Paragraph("Executive Summary", styles['Heading2']))
        elements.append(Paragraph(scan_result.scan_summary, styles['BodyText']))
        elements.append(Spacer(1, 0.2 * inch))
    
    # AI Recommendations
    if scan_result.ai_recommendations:
        elements.append(Paragraph("Recommendations", styles['Heading2']))
        elements.append(Paragraph(scan_result.ai_recommendations.replace('\n', '<br/>'), styles['BodyText']))
        elements.append(Spacer(1, 0.3 * inch))
    
    # Vulnerabilities
    if scan_result.vulnerabilities:
        elements.append(PageBreak())
        elements.append(Paragraph("Detailed Vulnerabilities", styles['Heading2']))
        
        for i, vuln in enumerate(scan_result.vulnerabilities, 1):
            elements.append(Spacer(1, 0.2 * inch))
            elements.append(Paragraph(f"{i}. {vuln.title}", styles['Heading3']))
            
            vuln_details = [
                ["Severity:", vuln.severity.value.upper()],
                ["Type:", vuln.type],
                ["Component:", vuln.affected_component],
                ["Description:", vuln.description],
                ["Recommendation:", vuln.recommendation]
            ]
            
            vuln_table = Table(vuln_details, colWidths=[1.5*inch, 4.5*inch])
            vuln_table.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (0, -1), colors.lightgrey),
                ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                ('FONTSIZE', (0, 0), (-1, -1), 9),
                ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                ('GRID', (0, 0), (-1, -1), 1, colors.black),
                ('VALIGN', (0, 0), (-1, -1), 'TOP')
            ]))
            elements.append(vuln_table)
    
    # Build PDF
    doc.build(elements)
    buffer.seek(0)
    
    return Response(
        content=buffer.getvalue(),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f"attachment; filename=security_report_{report_id}.pdf"
        }
    )


@router.get("/export/{report_id}/csv")
async def export_report_csv(report_id: str):
    """
    Export report as CSV
    """
    scans_collection = await get_scans_collection()
    scan_data = await scans_collection.find_one({"scan_id": report_id})
    
    if not scan_data:
        raise HTTPException(status_code=404, detail="Report not found")
    
    scan_result = ScanResult(**scan_data)
    
    # Create CSV
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write headers
    writer.writerow([
        "Vulnerability Title",
        "Severity",
        "Type",
        "Affected Component",
        "Description",
        "Recommendation",
        "Location",
        "CVE ID",
        "CVSS Score"
    ])
    
    # Write vulnerability data
    for vuln in scan_result.vulnerabilities:
        writer.writerow([
            vuln.title,
            vuln.severity.value.upper(),
            vuln.type,
            vuln.affected_component,
            vuln.description,
            vuln.recommendation,
            vuln.location or "N/A",
            vuln.cve_id or "N/A",
            vuln.cvss_score or "N/A"
        ])
    
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=security_report_{report_id}.csv"
        }
    )
