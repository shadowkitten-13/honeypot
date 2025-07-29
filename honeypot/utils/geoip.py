"""
Geolocation and IP intelligence utilities for the honeypot system.
"""

import json
import os
from typing import Any, Dict, Optional

import requests
from geoip2.database import Reader
from geoip2.errors import AddressNotFoundError

from ..config import get_settings


class GeoIPManager:
    """Manages IP geolocation and intelligence lookups."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = None  # Will be initialized when needed
        self.geoip_reader = None
        self._init_geoip()
    
    def _init_geoip(self):
        """Initialize GeoIP database reader."""
        if not self.settings.monitoring.geoip_enabled:
            return
        
        geoip_path = self.settings.monitoring.geoip_database_path
        if os.path.exists(geoip_path):
            try:
                self.geoip_reader = Reader(geoip_path)
            except Exception as e:
                print(f"Warning: Failed to load GeoIP database: {e}")
        else:
            print(f"Warning: GeoIP database not found at {geoip_path}")
    
    def get_geoip_data(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get geolocation data for an IP address."""
        if not self.geoip_reader:
            return self._get_fallback_geoip_data(ip_address)
        
        try:
            response = self.geoip_reader.city(ip_address)
            
            return {
                "ip": ip_address,
                "country": {
                    "name": response.country.name,
                    "iso_code": response.country.iso_code,
                    "confidence": response.country.confidence
                },
                "city": {
                    "name": response.city.name,
                    "confidence": response.city.confidence
                },
                "location": {
                    "latitude": response.location.latitude,
                    "longitude": response.location.longitude,
                    "accuracy_radius_km": response.location.accuracy_radius
                },
                "postal": {
                    "code": response.postal.code,
                    "confidence": response.postal.confidence
                },
                "subdivisions": [
                    {
                        "name": subdivision.name,
                        "iso_code": subdivision.iso_code,
                        "confidence": subdivision.confidence
                    }
                    for subdivision in response.subdivisions
                ],
                "traits": {
                    "is_anonymous": response.traits.is_anonymous,
                    "is_anonymous_proxy": response.traits.is_anonymous_proxy,
                    "is_anonymous_vpn": response.traits.is_anonymous_vpn,
                    "is_hosting_provider": response.traits.is_hosting_provider,
                    "is_public_proxy": response.traits.is_public_proxy,
                    "is_satellite_provider": response.traits.is_satellite_provider,
                    "is_tor_exit_node": response.traits.is_tor_exit_node,
                    "isp": response.traits.isp,
                    "organization": response.traits.organization,
                    "autonomous_system_number": response.traits.autonomous_system_number,
                    "autonomous_system_organization": response.traits.autonomous_system_organization
                }
            }
        
        except AddressNotFoundError:
            return self._get_fallback_geoip_data(ip_address)
        except Exception as e:
            if self.logger:
                self.logger.warning("GeoIP lookup failed", error=str(e), ip_address=ip_address)
            return self._get_fallback_geoip_data(ip_address)
    
    def _get_fallback_geoip_data(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get fallback geolocation data using external API."""
        try:
            # Use ipapi.co as fallback
            response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=5)
            if response.status_code == 200:
                data = response.json()
                
                if data.get("status") == "success":
                    return {
                        "ip": ip_address,
                        "country": {
                            "name": data.get("country"),
                            "iso_code": data.get("countryCode"),
                            "confidence": None
                        },
                        "city": {
                            "name": data.get("city"),
                            "confidence": None
                        },
                        "location": {
                            "latitude": data.get("lat"),
                            "longitude": data.get("lon"),
                            "accuracy_radius_km": None
                        },
                        "postal": {
                            "code": data.get("zip"),
                            "confidence": None
                        },
                        "subdivisions": [
                            {
                                "name": data.get("regionName"),
                                "iso_code": data.get("region"),
                                "confidence": None
                            }
                        ] if data.get("regionName") else [],
                        "traits": {
                            "is_anonymous": None,
                            "is_anonymous_proxy": None,
                            "is_anonymous_vpn": None,
                            "is_hosting_provider": None,
                            "is_public_proxy": None,
                            "is_satellite_provider": None,
                            "is_tor_exit_node": None,
                            "isp": data.get("isp"),
                            "organization": data.get("org"),
                            "autonomous_system_number": data.get("as"),
                            "autonomous_system_organization": data.get("as")
                        }
                    }
        
        except Exception as e:
            if self.logger:
                self.logger.warning("Fallback GeoIP lookup failed", error=str(e), ip_address=ip_address)
        
        return None
    
    def is_private_ip(self, ip_address: str) -> bool:
        """Check if an IP address is private."""
        try:
            parts = ip_address.split('.')
            if len(parts) != 4:
                return False
            
            first_octet = int(parts[0])
            second_octet = int(parts[1])
            
            # Private IP ranges
            if first_octet == 10:
                return True
            elif first_octet == 172 and 16 <= second_octet <= 31:
                return True
            elif first_octet == 192 and second_octet == 168:
                return True
            elif first_octet == 127:
                return True  # Loopback
            
            return False
        
        except (ValueError, IndexError):
            return False
    
    def is_suspicious_ip(self, ip_address: str, geo_data: Optional[Dict[str, Any]] = None) -> bool:
        """Check if an IP address is suspicious based on various factors."""
        if not geo_data:
            geo_data = self.get_geoip_data(ip_address)
        
        if not geo_data:
            return False
        
        # Check for private IPs
        if self.is_private_ip(ip_address):
            return False
        
        # Check for suspicious traits
        traits = geo_data.get("traits", {})
        suspicious_traits = [
            traits.get("is_anonymous", False),
            traits.get("is_anonymous_proxy", False),
            traits.get("is_anonymous_vpn", False),
            traits.get("is_public_proxy", False),
            traits.get("is_tor_exit_node", False),
            traits.get("is_satellite_provider", False)
        ]
        
        if any(suspicious_traits):
            return True
        
        # Check for hosting providers (often used by attackers)
        if traits.get("is_hosting_provider", False):
            return True
        
        # Check for known suspicious countries (configurable)
        suspicious_countries = ["XX", "YY", "ZZ"]  # Add actual country codes
        country_code = geo_data.get("country", {}).get("iso_code")
        if country_code in suspicious_countries:
            return True
        
        return False
    
    def get_asn_info(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Get ASN information for an IP address."""
        if not self.geoip_reader:
            return None
        
        try:
            response = self.geoip_reader.asn(ip_address)
            
            return {
                "autonomous_system_number": response.autonomous_system_number,
                "autonomous_system_organization": response.autonomous_system_organization
            }
        
        except AddressNotFoundError:
            return None
        except Exception as e:
            if self.logger:
                self.logger.warning("ASN lookup failed", error=str(e), ip_address=ip_address)
            return None
    
    def get_threat_score(self, ip_address: str) -> int:
        """Calculate a threat score for an IP address (0-100)."""
        score = 0
        
        # Check if it's a private IP
        if self.is_private_ip(ip_address):
            return 0
        
        # Get geolocation data
        geo_data = self.get_geoip_data(ip_address)
        if not geo_data:
            score += 10  # Unknown location
        
        # Check for suspicious traits
        if geo_data:
            traits = geo_data.get("traits", {})
            
            if traits.get("is_anonymous", False):
                score += 30
            if traits.get("is_anonymous_proxy", False):
                score += 40
            if traits.get("is_anonymous_vpn", False):
                score += 35
            if traits.get("is_public_proxy", False):
                score += 45
            if traits.get("is_tor_exit_node", False):
                score += 50
            if traits.get("is_satellite_provider", False):
                score += 25
            if traits.get("is_hosting_provider", False):
                score += 20
        
        # Check for suspicious countries
        if geo_data:
            suspicious_countries = ["XX", "YY", "ZZ"]  # Add actual country codes
            country_code = geo_data.get("country", {}).get("iso_code")
            if country_code in suspicious_countries:
                score += 25
        
        return min(score, 100)
    
    def format_location_string(self, geo_data: Optional[Dict[str, Any]]) -> str:
        """Format geolocation data as a human-readable string."""
        if not geo_data:
            return "Unknown"
        
        parts = []
        
        city = geo_data.get("city", {}).get("name")
        if city:
            parts.append(city)
        
        country = geo_data.get("country", {}).get("name")
        if country:
            parts.append(country)
        
        if parts:
            return ", ".join(parts)
        
        return "Unknown"


# Global GeoIP manager instance
geoip_manager = GeoIPManager()


def get_geoip_data(ip_address: str) -> Optional[Dict[str, Any]]:
    """Get geolocation data for an IP address."""
    return geoip_manager.get_geoip_data(ip_address)


def is_private_ip(ip_address: str) -> bool:
    """Check if an IP address is private."""
    return geoip_manager.is_private_ip(ip_address)


def is_suspicious_ip(ip_address: str, geo_data: Optional[Dict[str, Any]] = None) -> bool:
    """Check if an IP address is suspicious."""
    return geoip_manager.is_suspicious_ip(ip_address, geo_data)


def get_threat_score(ip_address: str) -> int:
    """Get threat score for an IP address."""
    return geoip_manager.get_threat_score(ip_address)


def format_location_string(geo_data: Optional[Dict[str, Any]]) -> str:
    """Format geolocation data as a string."""
    return geoip_manager.format_location_string(geo_data) 