"""Pydantic schemas for structured audit output."""

from pydantic import BaseModel, Field


class Finding(BaseModel):
    file: str = Field(description="File path where the issue was found")
    line: int = Field(description="Line number of the issue")
    severity: str = Field(description="Critical, High, Medium, Low, or Info")
    category: str = Field(description="security, bug, performance, quality, dependency, or production")
    title: str = Field(description="Short title summarizing the issue")
    description: str = Field(description="Detailed explanation of what's wrong and why it matters")
    fix_suggestion: str = Field(description="Concrete code fix or guidance on how to resolve")
    reference: str = Field(default="", description="Relevant standard or best practice reference")


class AuditSummary(BaseModel):
    total_files_scanned: int = Field(description="Number of source files analyzed")
    total_findings: int = Field(description="Total number of issues found")
    critical_count: int = Field(default=0, description="Number of Critical severity findings")
    high_count: int = Field(default=0, description="Number of High severity findings")
    medium_count: int = Field(default=0, description="Number of Medium severity findings")
    low_count: int = Field(default=0, description="Number of Low severity findings")
    info_count: int = Field(default=0, description="Number of Info severity findings")
    languages_detected: list[str] = Field(default_factory=list, description="Programming languages found")
    overall_health: str = Field(
        description="Overall project health: Healthy, Needs Attention, At Risk, or Critical"
    )
    executive_summary: str = Field(
        description="2-3 sentence executive summary of the audit findings"
    )


class AuditReport(BaseModel):
    """Complete structured audit report from the Bug Fixer & Code Auditor agent."""
    project_name: str = Field(description="Name or path of the audited project")
    summary: AuditSummary = Field(description="High-level audit summary with counts and health status")
    findings: list[Finding] = Field(default_factory=list, description="List of all findings")
    top_recommendations: list[str] = Field(
        default_factory=list,
        description="Top 3-5 prioritized recommendations for the developer",
    )
