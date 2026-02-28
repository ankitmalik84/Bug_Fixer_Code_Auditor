"""Generate PDF reports from AuditReport data."""
import os
import json
from datetime import datetime, timezone
from fpdf import FPDF
from agent.schemas import AuditReport

def create_pdf_report(report_data: dict, output_dir: str) -> str:
    """Create a PDF file from the structured report data.
    
    Args:
        report_data: Dictionary dumped from AuditReport schema.
        output_dir: Directory to save the PDF.
        
    Returns:
        The URL/path where the PDF can be accessed.
    """
    class ReportPDF(FPDF):
        def header(self):
            self.set_font('helvetica', 'B', 16)
            self.cell(0, 10, 'Bug Fixer & Code Auditor Report', border=False, align='C', new_x="LMARGIN", new_y="NEXT")
            self.set_font('helvetica', 'I', 10)
            self.cell(0, 8, f'Generated: {datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}', align='C', new_x="LMARGIN", new_y="NEXT")
            self.ln(5)
            
        def footer(self):
            self.set_y(-15)
            self.set_font('helvetica', 'I', 8)
            self.cell(0, 10, f'Page {self.page_no()}', align='C')

    pdf = ReportPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()
    
    # Title & summary
    pdf.set_font('helvetica', 'B', 14)
    pdf.cell(0, 10, f"Project: {report_data.get('project_name', 'Unknown')}", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)
    
    def clean_text(txt):
        if not isinstance(txt, str):
            txt = str(txt)
        return txt.encode('latin-1', 'replace').decode('latin-1')
    
    summary = report_data.get('summary', {})
    
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 8, "Executive Summary:", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font('helvetica', '', 11)
    pdf.set_x(15)
    pdf.multi_cell(w=0, h=6, text=clean_text(summary.get('executive_summary', 'No summary provided.')))
    pdf.ln(5)
    
    # Stats
    pdf.set_font('helvetica', 'B', 12)
    pdf.cell(0, 8, "Audit Statistics:", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font('helvetica', '', 11)
    
    stats = [
        f"Health Status: {summary.get('overall_health', 'Unknown')}",
        f"Total Files Scanned: {summary.get('total_files_scanned', 0)}",
        f"Total Findings: {summary.get('total_findings', 0)}",
        f"Critical: {summary.get('critical_count', 0)} | High: {summary.get('high_count', 0)} | Medium: {summary.get('medium_count', 0)} | Low: {summary.get('low_count', 0)}",
        f"Languages: {', '.join(summary.get('languages_detected', []))}"
    ]
    
    for stat in stats:
        pdf.cell(0, 6, clean_text(f"- {stat}"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(5)
    
    # Top Recommendations
    recs = report_data.get('top_recommendations', [])
    if recs:
        pdf.set_font('helvetica', 'B', 12)
        pdf.cell(0, 8, "Top Recommendations:", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font('helvetica', '', 11)
        for i, rec in enumerate(recs, 1):
            pdf.set_x(15)
            pdf.multi_cell(w=0, h=6, text=clean_text(f"{i}. {rec}"))
        pdf.ln(5)
        
    # Findings
    findings = report_data.get('findings', [])
    if findings:
        pdf.add_page()
        pdf.set_font('helvetica', 'B', 14)
        pdf.cell(0, 10, "Detailed Findings", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(5)
        
        for i, f in enumerate(findings, 1):
            # Check for page break
            if pdf.get_y() > 250:
                pdf.add_page()
                
            pdf.set_font('helvetica', 'B', 12)
            title = f"{i}. [{f.get('severity', 'UNKNOWN').upper()}] {f.get('title', 'Issue')} ({f.get('category', 'unknown')})"
            pdf.set_x(15)
            pdf.multi_cell(w=0, h=8, text=clean_text(title))
            
            pdf.set_font('helvetica', '', 10)
            loc = f"Location: {f.get('file', 'Unknown')} at line {f.get('line', '?')}"
            pdf.set_x(15)
            pdf.multi_cell(w=0, h=6, text=clean_text(loc))
            
            pdf.set_font('helvetica', 'B', 10)
            pdf.set_x(15)
            pdf.cell(w=0, h=6, text="Description:", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font('helvetica', '', 10)
            pdf.set_x(15)
            pdf.multi_cell(w=0, h=5, text=clean_text(f.get('description', '')))
            
            pdf.set_font('helvetica', 'B', 10)
            pdf.set_x(15)
            pdf.cell(w=0, h=6, text="Fix Suggestion:", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font('helvetica', 'I', 10)
            pdf.set_x(15)
            pdf.multi_cell(w=0, h=5, text=clean_text(f.get('fix_suggestion', '')))
            
            ref = f.get('reference', '')
            if ref:
                pdf.set_font('helvetica', 'B', 9)
                pdf.set_x(15)
                pdf.cell(w=0, h=6, text=clean_text(f"Reference: {ref}"), new_x="LMARGIN", new_y="NEXT")
                
            pdf.ln(5)
            # Separator line
            pdf.line(pdf.get_x(), pdf.get_y(), pdf.w - pdf.get_x(), pdf.get_y())
            pdf.ln(5)
            
    # Save PDF
    os.makedirs(output_dir, exist_ok=True)
    filename = f"AuditReport_{int(datetime.now().timestamp())}.pdf"
    filepath = os.path.join(output_dir, filename)
    pdf.output(filepath)
    
    return f"/reports/{filename}"
