#!/usr/bin/env python3
"""
VirusTotal IP Checker Tool
Kiểm tra các IP trong danh sách để xác định tính an toàn bằng VirusTotal API
"""

import requests
import json
import time
from typing import Dict, List, Tuple
from datetime import datetime
import sys

class VirusTotalIPChecker:
    def __init__(self, api_key: str):
        """
        Khởi tạo checker với API key
        
        Args:
            api_key: API key từ VirusTotal (https://www.virustotal.com/gui/settings/api)
        """
        self.api_key = api_key
        self.base_url = "https://www.virustotal.com/api/v3/ip_addresses"
        self.headers = {
            "x-apikey": api_key
        }
        self.results = []
        self.stats = {
            "total": 0,
            "safe": 0,
            "suspicious": 0,
            "malicious": 0,
            "undetected": 0,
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
            url = f"{self.base_url}/{ip}"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                attributes = data.get("data", {}).get("attributes", {})
                last_analysis_stats = attributes.get("last_analysis_stats", {})
                
                # Phân loại tính an toàn
                malicious_count = last_analysis_stats.get("malicious", 0)
                suspicious_count = last_analysis_stats.get("suspicious", 0)
                undetected_count = last_analysis_stats.get("undetected", 0)
                harmless_count = last_analysis_stats.get("harmless", 0)
                
                if malicious_count > 0:
                    status = "MALICIOUS"
                elif suspicious_count > 0:
                    status = "SUSPICIOUS"
                elif undetected_count == last_analysis_stats.get("timeout", 0) + harmless_count + undetected_count:
                    status = "UNDETECTED"
                else:
                    status = "SAFE"
                
                result = {
                    "ip": ip,
                    "status": status,
                    "malicious": malicious_count,
                    "suspicious": suspicious_count,
                    "undetected": undetected_count,
                    "harmless": harmless_count,
                    "country": attributes.get("country", "N/A"),
                    "last_analysis_date": attributes.get("last_analysis_date", "N/A"),
                    "ast_dns_records": attributes.get("last_dns_records", []),
                    "error": None
                }
                
                return result
            
            elif response.status_code == 404:
                return {
                    "ip": ip,
                    "status": "NOT_FOUND",
                    "error": "IP không tìm thấy trên VirusTotal"
                }
            
            elif response.status_code == 429:
                return {
                    "ip": ip,
                    "status": "RATE_LIMITED",
                    "error": "Vượt quá giới hạn API (rate limit). Chờ và thử lại"
                }
            
            else:
                return {
                    "ip": ip,
                    "status": "ERROR",
                    "error": f"HTTP {response.status_code}: {response.text}"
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
    
    def check_ips_from_file(self, file_path: str, delay: float = 1.0) -> List[Dict]:
        """
        Đọc và kiểm tra tất cả IP từ file
        
        Args:
            file_path: Đường dẫn đến file chứa danh sách IP
            delay: Độ trễ giữa các yêu cầu (giây) để tránh rate limit
            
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
        print("Starting checks...\n")
        
        self.stats["total"] = len(ips)
        
        for idx, ip in enumerate(ips, 1):
            print(f"[{idx}/{len(ips)}] Kiểm tra {ip}...", end=" ", flush=True)
            
            result = self.check_ip(ip)
            self.results.append(result)
            
            # Cập nhật thống kê
            status = result.get("status", "ERROR")
            if status == "SAFE":
                self.stats["safe"] += 1
                print("SAFE")
            elif status == "SUSPICIOUS":
                self.stats["suspicious"] += 1
                print("SUSPICIOUS")
            elif status == "MALICIOUS":
                self.stats["malicious"] += 1
                print("MALICIOUS")
            elif status == "UNDETECTED":
                self.stats["undetected"] += 1
                print("UNDETECTED")
            else:
                self.stats["error"] += 1
                print(f"ERROR: {status}")
            
            # Chờ một xíu để tránh rate limit
            if idx < len(ips):
                time.sleep(delay)
        
        return self.results
    
    def print_summary(self):
        """In ra tóm tắt kết quả"""
        print("\n" + "="*60)
        print("SUMMARY")
        print("="*60)
        print(f"Total IPs:        {self.stats['total']}")
        print(f"Safe:             {self.stats['safe']}")
        print(f"Suspicious:       {self.stats['suspicious']}")
        print(f"Malicious:        {self.stats['malicious']}")
        print(f"Undetected:       {self.stats['undetected']}")
        print(f"Errors:           {self.stats['error']}")
        print("="*60)
    
    def save_detailed_report(self, output_file: str):
        """Lưu báo cáo chi tiết vào file JSON"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "summary": self.stats,
            "detailed_results": self.results
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        print(f"\nDetailed report saved to: {output_file}")
    
    def save_simple_report(self, output_file: str):
        """Lưu báo cáo đơn giản"""
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("IP CheckList - Report\n")
            f.write(f"Thời gian: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*80 + "\n\n")
            
            # Tóm tắt
            f.write("TÓM TẮT:\n")
            f.write(f"  Tổng số IP:        {self.stats['total']}\n")
            f.write(f"  Safe:             {self.stats['safe']}\n")
            f.write(f"  Suspicious:       {self.stats['suspicious']}\n")
            f.write(f"  Malicious:        {self.stats['malicious']}\n")
            f.write(f"  Undetected:       {self.stats['undetected']}\n")
            f.write(f"  Errors:           {self.stats['error']}\n")
            f.write("\n" + "="*80 + "\n\n")
            
            # Chi tiết theo thể loại
            f.write("CHI TIẾT:\n\n")
            
            categories = {
                "MALICIOUS": ("IP_MALICIOUS", ""),
                "SUSPICIOUS": ("IP_SUSPICIOUS", ""),
                "SAFE": ("IP_SAFE", ""),
                "UNDETECTED": ("IP_UNDETECTED", ""),
                "ERROR": ("IP_ERROR", "")
            }
            
            for status, (header, _) in categories.items():
                matching = [r for r in self.results if r.get("status") == status]
                if matching:
                    f.write(f"\n{header}:\n")
                    f.write("-"*80 + "\n")
                    for result in matching:
                        f.write(f"  IP: {result['ip']}\n")
                        if "error" in result and result["error"]:
                            f.write(f"     Lỗi: {result['error']}\n")
                        else:
                            if result.get("malicious"):
                                f.write(f"     Độc hại: {result['malicious']}\n")
                            if result.get("suspicious"):
                                f.write(f"     Đáng ngờ: {result['suspicious']}\n")
                            if result.get("country"):
                                f.write(f"     Quốc gia: {result['country']}\n")
                        f.write("\n")
        
        print(f"Simple report saved to: {output_file}")


def main():
    """Hàm chính"""
    print("="*60)
    print("VirusTotal IP Checker")
    print("="*60)
    print()
    
    # API key prompt
    api_key = input("Enter VirusTotal API Key (or press Enter to skip): ").strip()
    
    if not api_key:
        print("No API key provided. To use VirusTotal, obtain an API key at:")
        print("  https://www.virustotal.com/gui/settings/api")
        print("Note: free tier is rate-limited (usually 4 requests per minute).")
        return
    
    # Khởi tạo checker
    checker = VirusTotalIPChecker(api_key)
    
    # Kiểm tra file
    ip_list_file = "iplist.txt"
    output_json = "virustotal_report.json"
    output_txt = "virustotal_report.txt"
    
    # Kiểm tra danh sách IP
    results = checker.check_ips_from_file(ip_list_file, delay=15)  # 15 giây delay (4 requests/phút)
    
    # In tóm tắt
    checker.print_summary()
    
    # Lưu báo cáo
    if results:
        checker.save_detailed_report(output_json)
        checker.save_simple_report(output_txt)
    
    print("\nDone.")


if __name__ == "__main__":
    main()
