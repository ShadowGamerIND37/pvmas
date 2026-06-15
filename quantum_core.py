import os
import json
import time
import threading
import logging
import sqlite3
from datetime import datetime, timedelta
from collections import defaultdict, deque
import ipaddress
import re

logger = logging.getLogger('quantum_core')

class QuantumCore:
    def __init__(self, db_path='pvm.db'):
        self.db_path = db_path
        self.enabled = False
        self.ddos_protection_enabled = True
        self.waf_enabled = True
        self.rate_limiting_enabled = True
        
        # Rate limiting
        self.rate_limit_requests = 100
        self.rate_limit_window = 60
        self.request_counts = defaultdict(lambda: deque(maxlen=1000))
        
        # DDoS protection
        self.connection_counts = defaultdict(int)
        self.banned_ips = set()
        self.banned_ips_lock = threading.Lock()
        
        # WAF rules
        self.waf_rules = [
            r"(?i)<script.*?>",
            r"(?i)javascript:",
            r"(?i)on\w+=",
            r"(?i)UNION.*SELECT",
            r"(?i)DROP\s+TABLE",
            r"(?i)INSERT\s+INTO",
            r"(?i)OR\s+1\s*=\s*1",
            r"(?i)AND\s+1\s*=\s*1",
            r"(?i)--",
            r"(?i)/\*",
            r"(?i)\*/",
        ]
        
        # Start background thread for cleanup
        self.cleanup_thread = threading.Thread(target=self._cleanup_task, daemon=True)
        self.cleanup_thread.start()
        
        self._load_settings()
    
    def _get_db(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn
    
    def _load_settings(self):
        try:
            with self._get_db() as conn:
                cur = conn.cursor()
                cur.execute("SELECT key, value FROM settings WHERE key LIKE 'quantum_%'")
                rows = cur.fetchall()
                
                for row in rows:
                    key = row['key']
                    value = row['value']
                    if key == 'quantum_core_enabled':
                        self.enabled = value == '1'
                    elif key == 'quantum_ddos_enabled':
                        self.ddos_protection_enabled = value == '1'
                    elif key == 'quantum_waf_enabled':
                        self.waf_enabled = value == '1'
                    elif key == 'quantum_rate_limit_enabled':
                        self.rate_limiting_enabled = value == '1'
                    elif key == 'quantum_rate_limit_requests':
                        self.rate_limit_requests = int(value)
                    elif key == 'quantum_rate_limit_window':
                        self.rate_limit_window = int(value)
        except Exception as e:
            logger.error(f"Failed to load Quantum Core settings: {e}")
    
    def _save_setting(self, key, value):
        try:
            with self._get_db() as conn:
                cur = conn.cursor()
                cur.execute('''INSERT OR REPLACE INTO settings (key, value, description, updated_at)
                            VALUES (?, ?, ?, ?)''',
                           (key, str(value), '', datetime.now().isoformat()))
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to save setting {key}: {e}")
    
    def enable(self):
        self.enabled = True
        self._save_setting('quantum_core_enabled', '1')
        logger.info("Quantum Core enabled")
    
    def disable(self):
        self.enabled = False
        self._save_setting('quantum_core_enabled', '0')
        logger.info("Quantum Core disabled")
    
    def enable_ddos_protection(self):
        self.ddos_protection_enabled = True
        self._save_setting('quantum_ddos_enabled', '1')
        logger.info("DDoS protection enabled")
    
    def disable_ddos_protection(self):
        self.ddos_protection_enabled = False
        self._save_setting('quantum_ddos_enabled', '0')
        logger.info("DDoS protection disabled")
    
    def enable_waf(self):
        self.waf_enabled = True
        self._save_setting('quantum_waf_enabled', '1')
        logger.info("WAF enabled")
    
    def disable_waf(self):
        self.waf_enabled = False
        self._save_setting('quantum_waf_enabled', '0')
        logger.info("WAF disabled")
    
    def enable_rate_limiting(self):
        self.rate_limiting_enabled = True
        self._save_setting('quantum_rate_limit_enabled', '1')
        logger.info("Rate limiting enabled")
    
    def disable_rate_limiting(self):
        self.rate_limiting_enabled = False
        self._save_setting('quantum_rate_limit_enabled', '0')
        logger.info("Rate limiting disabled")
    
    def set_rate_limit(self, requests, window_seconds):
        self.rate_limit_requests = requests
        self.rate_limit_window = window_seconds
        self._save_setting('quantum_rate_limit_requests', requests)
        self._save_setting('quantum_rate_limit_window', window_seconds)
        logger.info(f"Rate limit set to {requests} requests per {window_seconds} seconds")
    
    def check_request(self, ip_address, request_data=None):
        if not self.enabled:
            return True, None
        
        # Check if IP is banned
        if self._is_ip_banned(ip_address):
            return False, "IP address is banned"
        
        # Rate limiting check
        if self.rate_limiting_enabled:
            if not self._check_rate_limit(ip_address):
                self._ban_ip(ip_address, reason="Rate limit exceeded")
                return False, "Rate limit exceeded"
        
        # WAF check
        if self.waf_enabled and request_data:
            if not self._check_waf(request_data):
                return False, "Request blocked by WAF"
        
        # Connection count check (DDoS)
        if self.ddos_protection_enabled:
            if not self._check_connection_count(ip_address):
                self._ban_ip(ip_address, reason="Too many connections")
                return False, "Too many connections"
        
        return True, None
    
    def _check_rate_limit(self, ip_address):
        now = time.time()
        window_start = now - self.rate_limit_window
        
        # Clean up old requests
        while self.request_counts[ip_address] and self.request_counts[ip_address][0] < window_start:
            self.request_counts[ip_address].popleft()
        
        # Add new request
        self.request_counts[ip_address].append(now)
        
        # Check count
        return len(self.request_counts[ip_address]) <= self.rate_limit_requests
    
    def _check_connection_count(self, ip_address):
        # Simple connection counting
        self.connection_counts[ip_address] += 1
        # Reset count after 1 second
        if self.connection_counts[ip_address] > 50:
            return False
        return True
    
    def _check_waf(self, request_data):
        data_str = json.dumps(request_data) if isinstance(request_data, (dict, list)) else str(request_data)
        
        for rule in self.waf_rules:
            if re.search(rule, data_str):
                logger.warning(f"WAF blocked request matching rule: {rule}")
                return False
        
        return True
    
    def _ban_ip(self, ip_address, reason="Unknown"):
        with self.banned_ips_lock:
            self.banned_ips.add(ip_address)
        
        # Log the ban
        try:
            with self._get_db() as conn:
                cur = conn.cursor()
                cur.execute('''INSERT OR IGNORE INTO settings (key, value, description, updated_at)
                            VALUES (?, ?, ?, ?)''',
                           (f'quantum_banned_{ip_address}', 
                            json.dumps({'reason': reason, 'banned_at': datetime.now().isoformat()}),
                            f'Banned IP: {ip_address}',
                            datetime.now().isoformat()))
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to log banned IP {ip_address}: {e}")
        
        logger.warning(f"Banned IP {ip_address}: {reason}")
    
    def _unban_ip(self, ip_address):
        with self.banned_ips_lock:
            if ip_address in self.banned_ips:
                self.banned_ips.remove(ip_address)
        
        # Remove from settings
        try:
            with self._get_db() as conn:
                cur = conn.cursor()
                cur.execute("DELETE FROM settings WHERE key = ?", (f'quantum_banned_{ip_address}',))
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to unban IP {ip_address}: {e}")
        
        logger.info(f"Unbanned IP {ip_address}")
    
    def _is_ip_banned(self, ip_address):
        with self.banned_ips_lock:
            return ip_address in self.banned_ips
    
    def get_banned_ips(self):
        with self.banned_ips_lock:
            return list(self.banned_ips)
    
    def unban_ip(self, ip_address):
        self._unban_ip(ip_address)
    
    def _cleanup_task(self):
        while True:
            try:
                # Clean up connection counts every 1 second
                time.sleep(1)
                self.connection_counts.clear()
            except Exception as e:
                logger.error(f"Cleanup task error: {e}")
    
    def get_status(self):
        return {
            'enabled': self.enabled,
            'ddos_protection': self.ddos_protection_enabled,
            'waf': self.waf_enabled,
            'rate_limiting': self.rate_limiting_enabled,
            'rate_limit_requests': self.rate_limit_requests,
            'rate_limit_window': self.rate_limit_window,
            'banned_ips_count': len(self.banned_ips),
            'banned_ips': self.get_banned_ips()
        }


# Global instance
_quantum_core = None
_quantum_core_lock = threading.Lock()

def get_quantum_core():
    global _quantum_core
    with _quantum_core_lock:
        if _quantum_core is None:
            _quantum_core = QuantumCore()
        return _quantum_core
