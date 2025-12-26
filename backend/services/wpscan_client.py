"""
WPScan API Client for WordPress Vulnerability Database
"""
import aiohttp
from typing import Dict, List, Optional
import logging

logger = logging.getLogger(__name__)


class WPScanClient:
    """Client for WPScan Vulnerability Database API"""
    
    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key
        self.base_url = "https://wpscan.com/api/v3"
        self.enabled = api_key is not None
    
    async def check_plugin(self, slug: str) -> Dict:
        """
        Check plugin against WPScan vulnerability database
        
        Args:
            slug: Plugin slug (directory name)
            
        Returns:
            Dictionary containing vulnerability data
        """
        if not self.enabled:
            return {}
        
        url = f"{self.base_url}/plugins/{slug}"
        headers = {"Authorization": f"Token token={self.api_key}"}
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        return data.get(slug, {})
                    elif response.status == 404:
                        # Plugin not found in database
                        return {}
                    elif response.status == 401:
                        logger.error("WPScan API: Invalid API key")
                        return {}
                    elif response.status == 429:
                        logger.warning("WPScan API: Rate limit exceeded")
                        return {}
                    else:
                        logger.error(f"WPScan API error: {response.status}")
                        return {}
        except Exception as e:
            logger.error(f"WPScan API request failed: {str(e)}")
            return {}
    
    async def check_theme(self, slug: str) -> Dict:
        """
        Check theme against WPScan vulnerability database
        
        Args:
            slug: Theme slug (directory name)
            
        Returns:
            Dictionary containing vulnerability data
        """
        if not self.enabled:
            return {}
        
        url = f"{self.base_url}/themes/{slug}"
        headers = {"Authorization": f"Token token={self.api_key}"}
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=10) as response:
                    if response.status == 200:
                        data = await response.json()
                        return data.get(slug, {})
                    elif response.status == 404:
                        return {}
                    else:
                        logger.error(f"WPScan API error: {response.status}")
                        return {}
        except Exception as e:
            logger.error(f"WPScan API request failed: {str(e)}")
            return {}
    
    async def check_wordpress(self, version: str) -> Dict:
        """
        Check WordPress core version for vulnerabilities
        
        Args:
            version: WordPress version number
            
        Returns:
            Dictionary containing vulnerability data
        """
        if not self.enabled:
            return {}
        
        url = f"{self.base_url}/wordpresses/{version.replace('.', '')}"
        headers = {"Authorization": f"Token token={self.api_key}"}
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers=headers, timeout=10) as response:
                    if response.status == 200:
                        return await response.json()
                    else:
                        return {}
        except Exception as e:
            logger.error(f"WPScan API request failed: {str(e)}")
            return {}
