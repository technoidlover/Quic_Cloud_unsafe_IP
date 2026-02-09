#!/usr/bin/env python3
"""
AbuseIPDB IP Checker Tool
Kiểm tra các IP trong danh sách bằng AbuseIPDB API - MIỄN PHÍ & NHANH
Không cần delay - có thể check 1000 IPs/day
"""

import requests
import json
import time
from typing import Dict, List
from datetime import datetime

class AbuseIPDBChecker:
    def __init__(self, api_key: str):
        """
        Khởi tạo checker với API key
        
        Args:
            api_key: API key từ AbuseIPDB (https://www.abuseipdb.com/register)
        """
        self.api_key = api_key
        self.base_url = "https://api.abuseipdb.com/api/v2/check"
        self.headers = {
            "Key": api_key,
            "Accept": "application/json"
        }
        self.results = []
        self.stats = {
            "total": 0,
            "safe": 0,
            "low_risk": 0,
            "medium_risk": 0,
            "high_risk": 0,
            "critical": 0,
            "error": 0
        }
    
    def check_ip(self, ip: str) -> Dict:
        """
        Kiểm tra một IP duy nhất
        
        Args:
            ip: Địa chỉ IP cần kiểm tra
            
        Returns:
            Dict chứa thông tin kiểm tra
        """
        try:
            params = {
                "ipAddress": ip,
                "maxAgeInDays": 90,
                "verbose": True
            }
            
            response = requests.get(self.base_url, headers=self.headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                abuse_data = data.get("data", {})
                
                abuse_score = abuse_data.get("abuseConfidenceScore", 0)
                total_reports = abuse_data.get("totalReports", 0)
                
                # Phân loại theo abuse score
                if abuse_score >= 75:
                    status = "CRITICAL"
                elif abuse_score >= 50:
                    status = "HIGH_RISK"
                elif abuse_score >= 25:
                    status = "MEDIUM_RISK"
                elif abuse_score > 0:
                    status = "LOW_RISK"
                else:
                    status = "SAFE"
                
                result = {
                    "ip": ip,
                    "status": status,
                    "abuse_score": abuse_score,
                    "total_reports": total_reports,
                    "is_whitelisted": abuse_data.get("isWhitelisted", False),
                    "country": abuse_data.get("countryCode", "N/A"),
                    "isp": abuse_data.get("isp", "N/A"),
                    "domain": abuse_data.get("domain", "N/A"),
                    "usage_type": abuse_data.get("usageType", "N/A"),
                    "recent_reports": abuse_data.get("reports", [])[:3],  # 3 reports gần đây nhất
                    "last_reported_at": abuse_data.get("lastReportedAt", "N/A"),
                    "error": None
                }
                
                return result
            
            elif response.status_code == 429:
                return {
                    "ip": ip,
                    "status": "RATE_LIMITED",
                    "error": "Vượt quá giới hạn API (1000/day). Quay lại ngày mai."
                }
            
            elif response.status_code == 401:
                return {
                    "ip": ip,
                    "status": "ERROR",
                    "error": "API key không hợp lệ"
                }
            
            else:
                return {
                    "ip": ip,
                    "status": "ERROR",
                    "error": f"HTTP {response.status_code}"
                }
        
        except requests.exceptions.Timeout:
            return {
                "ip": ip,
                "status": "ERROR",
                "error": "Yêu cầu hết thời gian chờ"
            }
        except requests.exceptions.ConnectionError:
            return {
                "ip": ip,
                "status": "ERROR",
                "error": "Lỗi kết nối mạng"
            }
        except Exception as e:
            return {
                "ip": ip,
                "status": "ERROR",
                "error": f"Lỗi: {str(e)}"
            }
    
    def check_ips_from_file(self, file_path: str) -> List[Dict]:
        """
        Đọc và kiểm tra tất cả IP từ file - KHÔNG CẦN DELAY!
        
        Args:
            file_path: Đường dẫn đến file chứa danh sách IP
            
        Returns:
            Danh sách kết quả kiểm tra
        """
        print(f"Reading file: {file_path}")
        
        try:
            with open(file_path, 'r') as f:
                ips = [line.strip() for line in f if line.strip()]
        except FileNotFoundError:
            print(f"File not found: {file_path}")
            return []
        
        print(f"Found {len(ips)} IPs")
        print("Starting checks (no delay)...\n")
        
        self.stats["total"] = len(ips)
        
        start_time = time.time()
        
        for idx, ip in enumerate(ips, 1):
            print(f"[{idx}/{len(ips)}] {ip:<20}", end=" ", flush=True)
            
            result = self.check_ip(ip)
            self.results.append(result)
            
            # Cập nhật thống kê
            status = result.get("status", "ERROR")
            if status == "SAFE":
                self.stats["safe"] += 1
                print(f"SAFE (score: {result.get('abuse_score', 0)})")
            elif status == "LOW_RISK":
                self.stats["low_risk"] += 1
                print(f"LOW_RISK (score: {result.get('abuse_score', 0)})")
            elif status == "MEDIUM_RISK":
                self.stats["medium_risk"] += 1
                print(f"MEDIUM_RISK (score: {result.get('abuse_score', 0)})")
            elif status == "HIGH_RISK":
                self.stats["high_risk"] += 1
                print(f"HIGH_RISK (score: {result.get('abuse_score', 0)})")
            elif status == "CRITICAL":
                self.stats["critical"] += 1
                print(f"CRITICAL (score: {result.get('abuse_score', 0)})")
            else:
                self.stats["error"] += 1
                print(f"ERROR: {status}: {result.get('error', 'Unknown error')}")
        
        elapsed = time.time() - start_time
        print(f"\nTime elapsed: {elapsed:.1f}s")
        
        return self.results
    
    def print_summary(self):
        """In ra tóm tắt kết quả"""
        print("\n" + "="*70)
        print("SUMMARY (AbuseIPDB)")
        print("="*70)
        print(f"Total IPs:          {self.stats['total']}")
        print(f"Safe:               {self.stats['safe']}")
        print(f"Low risk:           {self.stats['low_risk']}")
        print(f"Medium risk:        {self.stats['medium_risk']}")
        print(f"High risk:          {self.stats['high_risk']}")
        print(f"Critical:           {self.stats['critical']}")
        print(f"Errors:             {self.stats['error']}")
        print("="*70)
    
    def save_detailed_report(self, output_file: str):
        """Lưu báo cáo chi tiết vào file JSON"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "api": "AbuseIPDB",
            "summary": self.stats,
            "detailed_results": self.results
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        print(f"\nDetailed report saved to: {output_file}")
    
    def save_simple_report(self, output_file: str):
        """Lưu báo cáo đơn giản"""
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("AbuseIPDB IP CheckList - Report\n")
            f.write(f"Thời gian: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*80 + "\n\n")
            
            # Tóm tắt
            f.write("TÓM TẮT:\n")
            f.write(f"  Tổng số IP:          {self.stats['total']}\n")
            f.write(f"  Safe:               {self.stats['safe']}\n")
            f.write(f"  Low risk:           {self.stats['low_risk']}\n")
            f.write(f"  Medium risk:        {self.stats['medium_risk']}\n")
            f.write(f"  High risk:          {self.stats['high_risk']}\n")
            f.write(f"  Critical:           {self.stats['critical']}\n")
            f.write(f"  Errors:             {self.stats['error']}\n")
            f.write("\n" + "="*80 + "\n\n")
            
            # Chi tiết theo thể loại
            f.write("CHI TIẾT:\n\n")
            
            categories = {
                "CRITICAL": ("IP_CRITICAL (score >= 75)", ""),
                "HIGH_RISK": ("IP_HIGH_RISK (score 50-74)", ""),
                "MEDIUM_RISK": ("IP_MEDIUM_RISK (score 25-49)", ""),
                "LOW_RISK": ("IP_LOW_RISK (score 1-24)", ""),
                "SAFE": ("IP_SAFE (score 0)", ""),
                "ERROR": ("IP_ERROR", "")
            }
            
            for status, (header, _) in categories.items():
                matching = [r for r in self.results if r.get("status") == status]
                if matching:
                    f.write(f"\n{header}:\n")
                    f.write("-"*80 + "\n")
                    for result in matching:
                        f.write(f"  IP: {result['ip']}\n")
                        if result.get("error"):
                            f.write(f"     Lỗi: {result['error']}\n")
                        else:
                            f.write(f"     Abuse Score: {result.get('abuse_score', 0)}/100\n")
                            if result.get("total_reports", 0) > 0:
                                f.write(f"     Số lần báo cáo: {result['total_reports']}\n")
                            if result.get("country") and result['country'] != "N/A":
                                f.write(f"     Quốc gia: {result['country']}\n")
                            if result.get("isp") and result['isp'] != "N/A":
                                f.write(f"     ISP: {result['isp']}\n")
                            if result.get("domain") and result['domain'] != "N/A":
                                f.write(f"     Domain: {result['domain']}\n")
                            if result.get("is_whitelisted"):
                                f.write(f"     Whitelisted\n")
                        f.write("\n")
        
        print(f"Simple report saved to: {output_file}")


def main():
    """Hàm chính"""
    print("="*70)
    print("AbuseIPDB IP Checker - fast and free")
    print("="*70)
    print()
    
    # Kiểm tra API key
    api_key = input("Enter AbuseIPDB API Key (or press Enter to skip): ").strip()
    
    if not api_key:
        print("You did not enter an API key.")
        print("How to get an API key:")
        print("  1. Visit https://www.abuseipdb.com/register")
        print("  2. Create a free account")
        print("  3. Copy API key from Account > API")
        print("Notes: free tier provides up to 1000 requests/day")
        return
    
    # Khởi tạo checker
    checker = AbuseIPDBChecker(api_key)
    
    # Kiểm tra file
    ip_list_file = "iplist.txt"
    output_json = "abuseipdb_report.json"
    output_txt = "abuseipdb_report.txt"
    
    # Kiểm tra danh sách IP
    results = checker.check_ips_from_file(ip_list_file)
    
    # In tóm tắt
    if results:
        checker.print_summary()
        checker.save_detailed_report(output_json)
        checker.save_simple_report(output_txt)
    
    print("\nDone.")


if __name__ == "__main__":
    main()
