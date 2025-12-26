import asyncio
import json
import re
from datetime import datetime, date
from typing import List, Dict, Optional, Tuple, Any

import google.generativeai as genai

from config import get_settings
from models.scan import Vulnerability, VulnerabilitySeverity

settings = get_settings()


def json_serial(obj: Any):
    """JSON serializer for objects not serializable by default json code"""
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    raise TypeError(f"Type {type(obj)} not serializable")


def _redact_sensitive(obj: Any) -> Any:
    """
    Redact common sensitive fields in dict/list structures before sending to AI.
    This helps avoid leaking tokens/cookies/passwords to the model.
    """
    SENSITIVE_KEYS = {
        "password", "pass", "pwd",
        "token", "access_token", "refresh_token", "api_key", "apikey", "secret",
        "cookie", "set-cookie", "authorization", "auth", "bearer",
        "nonce", "session", "sessionid"
    }

    if isinstance(obj, dict):
        redacted = {}
        for k, v in obj.items():
            key_lower = str(k).lower()
            if key_lower in SENSITIVE_KEYS:
                redacted[k] = "***REDACTED***"
            else:
                redacted[k] = _redact_sensitive(v)
        return redacted

    if isinstance(obj, list):
        return [_redact_sensitive(x) for x in obj]

    return obj


class AIAnalyzer:
    """AI-powered vulnerability analyzer using Google Gemini"""

    def __init__(self, model_name: str = "gemini-flash-latest"):
        """Initialize Gemini AI client"""
        genai.configure(api_key=settings.gemini_api_key)
        self.model = genai.GenerativeModel(model_name)

    async def _generate_text(self, prompt: str) -> str:
        """
        Run the (sync) Gemini SDK call in a worker thread so it doesn't block async servers.
        """
        def _call():
            resp = self.model.generate_content(prompt)
            return getattr(resp, "text", "") or ""

        return await asyncio.to_thread(_call)

    # -------------------------
    # Main: Analyze full scan
    # -------------------------
    async def analyze_vulnerabilities(
        self,
        vulnerabilities: List[Vulnerability],
        site_info: Dict
    ) -> Dict[str, str]:

        if not vulnerabilities:
            return {
                "summary": "No vulnerabilities detected. Your WordPress site appears to be secure.",
                "recommendations": "Continue monitoring your site regularly and keep all plugins and themes updated."
            }

        vuln_data = self._prepare_vulnerability_data(vulnerabilities)

        # token 控制：避免把太多漏洞一次塞进去导致 prompt 超长
        vuln_data_for_prompt = self._cap_vulns_for_prompt(vuln_data, max_items=30)

        prompt = self._create_analysis_prompt(vuln_data_for_prompt, site_info)

        try:
            analysis_text = await self._generate_text(prompt)
            summary, recommendations = self._parse_ai_response(analysis_text)

            # 如果模型输出很怪，保证不会返回空内容
            if not summary:
                summary = self._generate_fallback_summary(vulnerabilities)
            if not recommendations:
                recommendations = self._generate_fallback_recommendations(vulnerabilities)

            return {"summary": summary, "recommendations": recommendations}

        except Exception as e:
            print(f"AI analysis error: {str(e)}")
            return {
                "summary": self._generate_fallback_summary(vulnerabilities),
                "recommendations": self._generate_fallback_recommendations(vulnerabilities)
            }

    # -------------------------
    # Analyze single vuln
    # -------------------------
    async def analyze_single_vulnerability(self, vuln_type: str, context: Dict) -> str:
        safe_context = _redact_sensitive(context)

        prompt = f"""
            You are a WordPress security expert.

            Analyze this WordPress security vulnerability:

            Type: {vuln_type}
            Context (redacted):
            {json.dumps(safe_context, indent=2, default=json_serial)}

            Provide:
            1) Explanation
            2) Impact/Risk
            3) Step-by-step remediation
            4) Prevention best practices

            Keep the response concise and actionable.
            """

        try:
            return await self._generate_text(prompt)
        except Exception as e:
            print(f"AI analysis error: {str(e)}")
            return f"Unable to generate AI analysis for {vuln_type}. Please refer to security best practices."

    # -------------------------
    # Prepare data
    # -------------------------
    def _prepare_vulnerability_data(self, vulnerabilities: List[Vulnerability]) -> List[Dict]:
        return [
            {
                "type": v.type,
                "severity": v.severity.value,  # critical/high/...
                "title": v.title,
                "description": v.description,
                "component": v.affected_component,
                "location": v.location,
                "cve_id": v.cve_id,
                "cvss_score": v.cvss_score,
            }
            for v in vulnerabilities
        ]

    def _cap_vulns_for_prompt(self, vuln_data: List[Dict], max_items: int = 30) -> List[Dict]:
        """
        Keep only the most important vulnerabilities for the prompt to reduce token usage.
        Rule: sort by severity then take top N.
        """
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        return sorted(
            vuln_data,
            key=lambda v: order.get(v.get("severity", "info"), 99)
        )[:max_items]

    # -------------------------
    # Prompt
    # -------------------------
    def _create_analysis_prompt(self, vuln_data: List[Dict], site_info: Dict) -> str:
        severity_counts = self._count_by_severity(vuln_data)

        prompt = f"""
            You are a WordPress security consultant analyzing a penetration test report.

            Site Information:
            - URL: {site_info.get('site_url', 'N/A')}
            - WordPress Version: {site_info.get('wp_version', 'N/A')}
            - Total Vulnerabilities (in this prompt): {len(vuln_data)}

            Severity Breakdown:
            - Critical: {severity_counts.get('critical', 0)}
            - High: {severity_counts.get('high', 0)}
            - Medium: {severity_counts.get('medium', 0)}
            - Low: {severity_counts.get('low', 0)}
            - Info: {severity_counts.get('info', 0)}

            Detected Vulnerabilities:
            {json.dumps(vuln_data, indent=2, default=json_serial)}

            Return STRICTLY in this format:

            SUMMARY:
            <2-3 sentences>

            RECOMMENDATIONS:
            1. <action>
            2. <action>
            3. <action>
            4. <action>
            5. <action>

            Notes:
            - Recommendations must be specific to WordPress remediation steps.
            - Mention the highest severity items first.
            """
        return prompt

    # -------------------------
    # Parsing: more robust
    # -------------------------
    def _parse_ai_response(self, response_text: str) -> Tuple[str, str]:
        text = (response_text or "").strip()

        # Normalize headings (case-insensitive)
        # Try to find "SUMMARY:" and "RECOMMENDATIONS:" even if spacing varies
        summary_match = re.search(r"(?is)\bsummary\s*:\s*(.*?)\brecommendations\s*:\s*", text)
        rec_match = re.search(r"(?is)\brecommendations\s*:\s*(.*)$", text)

        if summary_match and rec_match:
            summary = summary_match.group(1).strip()
            recommendations = rec_match.group(1).strip()
            return summary, recommendations

        # Fallback: if it doesn't follow format, do a simple heuristic split
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            return "", ""

        summary = " ".join(lines[:2])
        recommendations = "\n".join(lines[2:])
        return summary, recommendations

    # -------------------------
    # Utilities
    # -------------------------
    def _count_by_severity(self, vuln_data: List[Dict]) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for vuln in vuln_data:
            severity = (vuln.get("severity") or "info").lower()
            counts[severity] = counts.get(severity, 0) + 1
        return counts

    def _generate_fallback_summary(self, vulnerabilities: List[Vulnerability]) -> str:
        total = len(vulnerabilities)
        critical = sum(1 for v in vulnerabilities if v.severity == VulnerabilitySeverity.CRITICAL)
        high = sum(1 for v in vulnerabilities if v.severity == VulnerabilitySeverity.HIGH)

        if critical > 0:
            return f"Security scan detected {total} vulnerabilities, including {critical} critical issues requiring immediate attention."
        if high > 0:
            return f"Security scan detected {total} vulnerabilities, including {high} high-severity issues that should be addressed promptly."
        return f"Security scan detected {total} vulnerabilities of medium to low severity. Review and address as needed."

    def _generate_fallback_recommendations(self, vulnerabilities: List[Vulnerability]) -> str:
        return "\n".join([
            "1. Update WordPress core to the latest version",
            "2. Update all plugins and themes to their latest versions",
            "3. Remove unused plugins and themes",
            "4. Implement strong password policies",
            "5. Enable two-factor authentication",
            "6. Regular security audits and monitoring",
            "7. Implement Web Application Firewall (WAF)"
        ])

    # -------------------------
    # Chat: with context
    # -------------------------
    async def chat_with_ai(self, message: str, scan_context: Optional[Dict] = None) -> str:
        context_str = ""
        if scan_context:
            safe_ctx = _redact_sensitive(scan_context)

            vuln_count = len(safe_ctx.get("vulnerabilities", []))
            context_str = f"""
                CONTEXT - CURRENT SCAN RESULTS:
                - Total Vulnerabilities: {vuln_count}
                - Critical: {safe_ctx.get('critical_count', 0)}
                - High: {safe_ctx.get('high_count', 0)}

                VULNERABILITY DETAILS (top 5):
                {json.dumps(safe_ctx.get('vulnerabilities', [])[:5], indent=2, default=json_serial)}
                """

            prompt = f"""
                You are an expert WordPress Security Consultant named "Sentinel AI".

                {context_str}

                USER QUESTION: "{message}"

                INSTRUCTIONS:
                1) Answer directly and concisely.
                2) If context is provided, refer to specific vulnerabilities found in the scan.
                3) Provide actionable technical advice (CLI commands, code snippets, plugin recommendations).
                4) Be encouraging but realistic about security risks.
                5) If the user asks something unrelated to WordPress security, steer back politely.

                RESPONSE:
                """

        try:
            return await self._generate_text(prompt)
        except Exception as e:
            print(f"AI chat error: {str(e)}")
            return "I'm having trouble connecting to the AI service right now. Please try again."
