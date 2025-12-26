import aiohttp
import asyncio
from typing import List, Dict, Optional
from datetime import datetime
from models.scan import (
    Vulnerability, VulnerabilitySeverity, ScanRequest, 
    PluginInfo, ThemeInfo
)
from bs4 import BeautifulSoup
import re
import os
from services.wpscan_client import WPScanClient
from config import get_settings


class VulnerabilityScanner:
    """Core vulnerability scanning engine"""
    
    def __init__(self):
        self.vulnerabilities: List[Vulnerability] = []
        settings = get_settings()
        self.wpscan_client = WPScanClient(settings.wpscan_api_key)
    
    async def scan_wordpress_site(self, scan_request: ScanRequest) -> List[Vulnerability]:
        """
        Main scanning function that orchestrates all vulnerability checks
        
        Args:
            scan_request: Scan request with site information
            
        Returns:
            List of detected vulnerabilities
        """
        self.vulnerabilities = []
        
        # Run all scanning modules
        await asyncio.gather(
            self.check_wordpress_version(scan_request.wp_version),
            self.scan_plugins(scan_request.plugins),
            self.scan_themes(scan_request.themes),
            self.check_common_vulnerabilities(scan_request.site_url),
            self.check_security_headers(scan_request.site_url),
            self.check_exposed_files(scan_request.site_url)
        )
        
        return self.vulnerabilities
    
    async def check_wordpress_version(self, wp_version: str):
        """Check if WordPress version is outdated"""
        # Latest WordPress version (you should update this or fetch from WordPress API)
        latest_version = "6.4.2"
        
        if self._compare_versions(wp_version, latest_version) < 0:
            self.vulnerabilities.append(Vulnerability(
                type="Outdated Software",
                severity=VulnerabilitySeverity.HIGH,
                title="Outdated WordPress Version",
                description=f"WordPress version {wp_version} is outdated. Latest version is {latest_version}.",
                affected_component="WordPress Core",
                location=f"Version: {wp_version}",
                recommendation="Update WordPress to the latest version immediately to patch known security vulnerabilities.",
                cvss_score=7.5
            ))
    
    async def scan_plugins(self, plugins: List[PluginInfo]):
        """Scan installed plugins for vulnerabilities"""
        for plugin in plugins:
            # Check for known vulnerable plugins (simplified - in production, use WPScan API)
            if plugin.active:
                # Check for outdated plugins
                await self._check_plugin_vulnerabilities(plugin)
    
    async def scan_themes(self, themes: List[ThemeInfo]):
        """Scan installed themes for vulnerabilities"""
        for theme in themes:
            if theme.active:
                # Check for outdated themes
                await self._check_theme_vulnerabilities(theme)
    
    async def check_common_vulnerabilities(self, site_url: str):
        """Check for common WordPress vulnerabilities"""
        try:
            async with aiohttp.ClientSession() as session:
                # Check for XML-RPC enabled
                await self._check_xmlrpc(session, site_url)
                
                # Check for user enumeration
                await self._check_user_enumeration(session, site_url)
                
                # Check for directory listing
                await self._check_directory_listing(session, site_url)
                
        except Exception as e:
            print(f"Error checking common vulnerabilities: {str(e)}")
    
    async def check_security_headers(self, site_url: str):
        """Check for missing security headers"""
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(site_url, timeout=10) as response:
                    headers = response.headers
                    
                    # Check for important security headers
                    security_headers = {
                        'X-Frame-Options': 'Clickjacking Protection',
                        'X-Content-Type-Options': 'MIME-Sniffing Protection',
                        'X-XSS-Protection': 'XSS Protection',
                        'Strict-Transport-Security': 'HTTPS Enforcement',
                        'Content-Security-Policy': 'Content Security Policy'
                    }
                    
                    for header, description in security_headers.items():
                        if header not in headers:
                            self.vulnerabilities.append(Vulnerability(
                                type="Missing Security Header",
                                severity=VulnerabilitySeverity.MEDIUM,
                                title=f"Missing {header} Header",
                                description=f"The {header} security header is not set, which could expose the site to {description.lower()} attacks.",
                                affected_component="Web Server Configuration",
                                location="HTTP Headers",
                                recommendation=f"Add the {header} header to your web server configuration."
                            ))
        except Exception as e:
            print(f"Error checking security headers: {str(e)}")
    
    async def check_exposed_files(self, site_url: str):
        """Check for exposed sensitive files"""
        sensitive_files = [
            'wp-config.php.bak',
            'wp-config.php~',
            '.git/config',
            '.env',
            'readme.html',
            'license.txt',
            '.htaccess.bak'
        ]
        
        try:
            async with aiohttp.ClientSession() as session:
                for file in sensitive_files:
                    url = f"{site_url}/{file}"
                    try:
                        async with session.get(url, timeout=5) as response:
                            if response.status == 200:
                                self.vulnerabilities.append(Vulnerability(
                                    type="Information Disclosure",
                                    severity=VulnerabilitySeverity.MEDIUM,
                                    title=f"Exposed File: {file}",
                                    description=f"Sensitive file {file} is publicly accessible.",
                                    affected_component="File System",
                                    location=url,
                                    recommendation=f"Remove or restrict access to {file}."
                                ))
                    except:
                        pass  # File not accessible, which is good
        except Exception as e:
            print(f"Error checking exposed files: {str(e)}")
    
    async def _check_xmlrpc(self, session: aiohttp.ClientSession, site_url: str):
        """Check if XML-RPC is enabled"""
        try:
            xmlrpc_url = f"{site_url}/xmlrpc.php"
            async with session.post(xmlrpc_url, timeout=5) as response:
                if response.status == 200:
                    self.vulnerabilities.append(Vulnerability(
                        type="Configuration Issue",
                        severity=VulnerabilitySeverity.MEDIUM,
                        title="XML-RPC Enabled",
                        description="XML-RPC is enabled and can be exploited for brute force attacks and DDoS amplification.",
                        affected_component="WordPress Core",
                        location=xmlrpc_url,
                        recommendation="Disable XML-RPC if not needed, or implement rate limiting and authentication.",
                        cvss_score=5.3
                    ))
        except:
            pass  # XML-RPC not accessible
    
    async def _check_user_enumeration(self, session: aiohttp.ClientSession, site_url: str):
        """Check for user enumeration vulnerability"""
        try:
            # Try to enumerate users via REST API
            api_url = f"{site_url}/wp-json/wp/v2/users"
            async with session.get(api_url, timeout=5) as response:
                if response.status == 200:
                    data = await response.json()
                    if data and len(data) > 0:
                        self.vulnerabilities.append(Vulnerability(
                            type="Information Disclosure",
                            severity=VulnerabilitySeverity.LOW,
                            title="User Enumeration via REST API",
                            description="WordPress REST API exposes user information, allowing attackers to enumerate usernames.",
                            affected_component="WordPress REST API",
                            location=api_url,
                            recommendation="Disable user endpoints in REST API or implement authentication requirements.",
                            cvss_score=3.7
                        ))
        except:
            pass
    
    async def _check_directory_listing(self, session: aiohttp.ClientSession, site_url: str):
        """Check for directory listing enabled"""
        directories = [
            '/wp-content/uploads/',
            '/wp-content/plugins/',
            '/wp-content/themes/'
        ]
        
        for directory in directories:
            try:
                url = f"{site_url}{directory}"
                async with session.get(url, timeout=5) as response:
                    if response.status == 200:
                        text = await response.text()
                        if 'Index of' in text or '<title>Index of' in text:
                            self.vulnerabilities.append(Vulnerability(
                                type="Information Disclosure",
                                severity=VulnerabilitySeverity.LOW,
                                title=f"Directory Listing Enabled: {directory}",
                                description=f"Directory listing is enabled for {directory}, exposing file structure.",
                                affected_component="Web Server Configuration",
                                location=url,
                                recommendation="Disable directory listing in web server configuration."
                            ))
            except:
                pass
    
    async def _check_plugin_vulnerabilities(self, plugin: PluginInfo):
        """
        Comprehensive plugin vulnerability checking:
        1. WPScan API - Check against known vulnerabilities
        2. Code Pattern Analysis - Detect malware/backdoors
        3. WordPress.org - Check for updates
        """
        # 1. Check WPScan Vulnerability Database
        await self._check_wpscan_vulnerabilities(plugin)
        
        # 2. Scan plugin code for malicious patterns
        await self._scan_plugin_code(plugin)
        
        # 3. Check if plugin is outdated
        await self._check_plugin_updates(plugin)
    
    async def _check_wpscan_vulnerabilities(self, plugin: PluginInfo):
        """Check plugin against WPScan vulnerability database"""
        if not self.wpscan_client.enabled:
            return
        
        try:
            data = await self.wpscan_client.check_plugin(plugin.slug)
            vulnerabilities = data.get('vulnerabilities', [])
            
            for vuln in vulnerabilities:
                # Check if current plugin version is affected
                if self._is_version_vulnerable(plugin.version, vuln):
                    # Map CVSS score to severity
                    cvss = vuln.get('cvss', {}).get('score', 0)
                    severity = self._map_cvss_to_severity(cvss)
                    
                    # Get fixed version
                    fixed_in = vuln.get('fixed_in')
                    recommendation = f"Update to version {fixed_in} or higher" if fixed_in else "Update to the latest version or remove the plugin"
                    
                    self.vulnerabilities.append(Vulnerability(
                        type="Known Vulnerability",
                        severity=severity,
                        title=f"{plugin.name}: {vuln.get('title', 'Security Vulnerability')}",
                        description=vuln.get('description', 'No description available'),
                        affected_component=plugin.name,
                        location=f"{plugin.path} (v{plugin.version})",
                        recommendation=recommendation,
                        cvss_score=cvss,
                        cve_id=vuln.get('cve')
                    ))
        except Exception as e:
            print(f"Error checking WPScan for {plugin.name}: {str(e)}")
    
    async def _scan_plugin_code(self, plugin: PluginInfo):
        """Scan plugin code for malicious patterns"""
        suspicious_patterns = {
            r'eval\s*\(\s*base64_decode': ('Obfuscated Code Execution', VulnerabilitySeverity.CRITICAL),
            r'eval\s*\(\s*\$_(GET|POST|REQUEST)': ('Remote Code Execution', VulnerabilitySeverity.CRITICAL),
            r'system\s*\(': ('System Command Execution', VulnerabilitySeverity.HIGH),
            r'exec\s*\(': ('Code Execution', VulnerabilitySeverity.HIGH),
            r'shell_exec\s*\(': ('Shell Command Execution', VulnerabilitySeverity.HIGH),
            r'passthru\s*\(': ('Command Execution', VulnerabilitySeverity.HIGH),
            r'<iframe[^>]*\s+style\s*=\s*["\'][^"\']*display\s*:\s*none': ('Hidden Iframe (Malware)', VulnerabilitySeverity.CRITICAL),
            
            # Improved file operation checks - catching $_FILES and any usage in arguments
            r'file_put_contents\s*\([^)]*\$_(GET|POST|REQUEST|FILES)': ('Arbitrary File Upload', VulnerabilitySeverity.CRITICAL),
            r'move_uploaded_file\s*\([^)]*\$_(GET|POST|REQUEST|FILES)': ('Unrestricted File Upload', VulnerabilitySeverity.CRITICAL),
            
            # Improved SQL Injection checks - catching any variable usage in deprecated functions
            r'mysql_query\s*\([^)]*\$': ('SQL Injection Risk', VulnerabilitySeverity.HIGH),
            r'\$wpdb->query\s*\([^)]*\$': ('SQL Injection Risk', VulnerabilitySeverity.HIGH),
            
            # Added XSS detection
            r'(echo|print|printf)\s+[^;]*\$_(GET|POST|REQUEST)': ('Cross-Site Scripting (XSS)', VulnerabilitySeverity.HIGH),
            # Heuristic for indirect XSS: flagging variable assignment from raw input
            r'\$[a-zA-Z0-9_]+\s*=\s*\$_(GET|POST|REQUEST)': ('Cross-Site Scripting (Indirect)', VulnerabilitySeverity.HIGH),
        }
        
        # Get WordPress plugins directory path
        settings = get_settings()
        plugin_path = os.path.join(settings.wp_plugin_dir, plugin.slug)
        
        # Check if plugin directory exists (it might not in scan request)
        if not os.path.exists(plugin_path):
            return
        
        try:
            for root, dirs, files in os.walk(plugin_path):
                for file in files:
                    if file.endswith('.php'):
                        file_path = os.path.join(root, file)
                        try:
                            with open(file_path, 'r', errors='ignore') as f:
                                content = f.read()
                                
                                for pattern, (description, severity) in suspicious_patterns.items():
                                    if re.search(pattern, content, re.IGNORECASE):
                                        self.vulnerabilities.append(Vulnerability(
                                            type="Suspicious Code Pattern",
                                            severity=severity,
                                            title=f"Suspicious Pattern in {plugin.name}",
                                            description=f"{description} detected in {file}",
                                            affected_component=plugin.name,
                                            location=file_path,
                                            recommendation="Review the code manually or remove the plugin immediately. This pattern is commonly used in malware."
                                        ))
                        except Exception as e:
                            continue
        except Exception as e:
            print(f"Error scanning plugin code for {plugin.name}: {str(e)}")
    
    async def _check_plugin_updates(self, plugin: PluginInfo):
        """Check if plugin is outdated by comparing with WordPress.org"""
        try:
            url = f"https://api.wordpress.org/plugins/info/1.0/{plugin.slug}.json"
            
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        latest_version = data.get('version')
                        
                        if latest_version and self._compare_versions(plugin.version, latest_version) < 0:
                            # Calculate how outdated it is
                            version_diff = self._get_version_difference(plugin.version, latest_version)
                            
                            # Determine severity based on how outdated
                            if version_diff >= 2:  # 2+ major versions behind
                                severity = VulnerabilitySeverity.HIGH
                            elif version_diff >= 1:  # 1+ major version behind
                                severity = VulnerabilitySeverity.MEDIUM
                            else:
                                severity = VulnerabilitySeverity.LOW
                            
                            self.vulnerabilities.append(Vulnerability(
                                type="Outdated Plugin",
                                severity=severity,
                                title=f"Outdated Plugin: {plugin.name}",
                                description=f"Plugin version {plugin.version} is outdated. Latest version is {latest_version}. Outdated plugins may contain unpatched security vulnerabilities.",
                                affected_component=plugin.name,
                                location=plugin.path,
                                recommendation=f"Update {plugin.name} to version {latest_version} from the WordPress admin panel."
                            ))
        except Exception as e:
            # Plugin might not be in WordPress.org repository (premium plugin)
            pass
    
    def _is_version_vulnerable(self, current_version: str, vulnerability: dict) -> bool:
        """Check if current version is affected by vulnerability"""
        # WPScan API provides affected versions in different formats
        # This is a simplified check - in production, handle all formats
        fixed_in = vulnerability.get('fixed_in')
        
        if not fixed_in:
            # No fix available, assume vulnerable
            return True
        
        # If current version is less than fixed version, it's vulnerable
        return self._compare_versions(current_version, fixed_in) < 0
    
    def _map_cvss_to_severity(self, cvss_score: float) -> VulnerabilitySeverity:
        """Map CVSS score to severity level"""
        if cvss_score >= 9.0:
            return VulnerabilitySeverity.CRITICAL
        elif cvss_score >= 7.0:
            return VulnerabilitySeverity.HIGH
        elif cvss_score >= 4.0:
            return VulnerabilitySeverity.MEDIUM
        else:
            return VulnerabilitySeverity.LOW
    
    def _get_version_difference(self, version1: str, version2: str) -> int:
        """Get major version difference between two versions"""
        def extract_numeric_version(version: str) -> List[int]:
            numeric_match = re.match(r'^([\d.]+)', version)
            if numeric_match:
                version_str = numeric_match.group(1)
                return [int(x) for x in version_str.split('.') if x.isdigit()]
            return [0]
        
        v1_parts = extract_numeric_version(version1)
        v2_parts = extract_numeric_version(version2)
        
        if len(v1_parts) > 0 and len(v2_parts) > 0:
            return abs(v2_parts[0] - v1_parts[0])
        return 0
    
    async def _check_theme_vulnerabilities(self, theme: ThemeInfo):
        """Check individual theme for vulnerabilities"""
        if theme.active:
            self.vulnerabilities.append(Vulnerability(
                type="Theme Security",
                severity=VulnerabilitySeverity.INFO,
                title=f"Active Theme: {theme.name}",
                description=f"Theme {theme.name} (v{theme.version}) is active. Ensure it's updated regularly.",
                affected_component=theme.name,
                location=theme.slug,
                recommendation=f"Keep {theme.name} updated to the latest version."
            ))
    
    def _compare_versions(self, version1: str, version2: str) -> int:
        """
        Compare two version strings, handling RC/beta/dev versions
        Returns: -1 if version1 < version2, 0 if equal, 1 if version1 > version2
        """
        def extract_numeric_version(version: str) -> List[int]:
            """Extract numeric version parts only (e.g., "6.9-RC2-61274" -> [6, 9])"""
            # Remove everything after first dash or non-numeric character (except dots)
            numeric_match = re.match(r'^([\d.]+)', version)
            if numeric_match:
                version_str = numeric_match.group(1)
                # Split by dots and convert to integers, filtering out empty strings
                return [int(x) for x in version_str.split('.') if x.isdigit()]
            return [0]
        
        v1_parts = extract_numeric_version(version1)
        v2_parts = extract_numeric_version(version2)
        
        # Pad shorter version with zeros
        max_len = max(len(v1_parts), len(v2_parts))
        v1_parts += [0] * (max_len - len(v1_parts))
        v2_parts += [0] * (max_len - len(v2_parts))
        
        for v1, v2 in zip(v1_parts, v2_parts):
            if v1 < v2:
                return -1
            elif v1 > v2:
                return 1
        
        return 0

