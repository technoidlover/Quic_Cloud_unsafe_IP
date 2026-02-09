#!/usr/bin/env python3
"""
AlienVault OTX IP Checker Tool
Kiểm tra các IP bằng AlienVault OTX API - HOÀN TOÀN MIỄN PHÍ, KHÔNG CẦN API KEY
Tốc độ: Check 154 IPs trong ~ 10-15 giây
"""

import requests
import json
import time
from typing import Dict, List
from datetime import datetime

class AlienVaultOTXChecker:
    def __init__(self):
        """Khởi tạo checker - không cần API key"""
        self.base_url = "https://otx.alienvault.com/api/v1/indicators/IPv4"
        self.headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
        }
        self.results = []
        self.stats = {
            "total": 0,
            "safe": 0,
            "suspicious": 0,
            "malicious": 0,
            "no_data": 0,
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
            url = f"{self.base_url}/{ip}/general"
            response = requests.get(url, headers=self.headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                
                # Lấy thông tin
                reputation = data.get("reputation", None)
                pulse_count = data.get("pulse_info", {}).get("count", 0)
                country = data.get("country_name", "N/A")
                types = data.get("type_descriptions", [])
                asn = data.get("asn", "N/A")
                
                # Phân loại
                if reputation is None or (reputation == 0 and pulse_count == 0):
                    status = "SAFE"
                elif pulse_count > 0 and reputation and reputation >= 5:
                    status = "MALICIOUS"
                elif pulse_count > 0:
                    status = "SUSPICIOUS"
                elif reputation and reputation > 0:
                    status = "SUSPICIOUS"
                else:
                    status = "NO_DATA"
                
                result = {
                    "ip": ip,
                    "status": status,
                    "reputation": reputation if reputation is not None else 0,
                    "pulse_count": pulse_count,
                    "country": country,
                    "asn": asn,
                    "types": types,
                    "error": None
                }
                
                return result
            
            elif response.status_code == 404:
                # IP không có dữ liệu - an toàn
                return {
                    "ip": ip,
                    "status": "SAFE",
                    "reputation": 0,
                    "pulse_count": 0,
                    "country": "N/A",
                    "asn": "N/A",
                    "types": [],
                    "error": None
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
        Đọc và kiểm tra tất cả IP từ file - NHANH NHẤT
        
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
                print("SAFE")
            elif status == "SUSPICIOUS":
                self.stats["suspicious"] += 1
                rep = result.get("reputation", 0)
                print(f"SUSPICIOUS (reputation: {rep})")
            elif status == "MALICIOUS":
                self.stats["malicious"] += 1
                rep = result.get("reputation", 0)
                print(f"MALICIOUS (reputation: {rep})")
            elif status == "NO_DATA":
                self.stats["no_data"] += 1
                print("NO_DATA")
            else:
                self.stats["error"] += 1
                print(f"ERROR: {status}")
        
        elapsed = time.time() - start_time
        print(f"\nTime elapsed: {elapsed:.1f}s ({elapsed/len(ips):.2f}s/IP)")
        
        return self.results
    
    def print_summary(self):
        """In ra tóm tắt kết quả"""
        print("\n" + "="*70)
        print("SUMMARY (AlienVault OTX)")
        print("="*70)
        print(f"Total IPs:        {self.stats['total']}")
        print(f"Safe:             {self.stats['safe']}")
        print(f"Suspicious:       {self.stats['suspicious']}")
        print(f"Malicious:        {self.stats['malicious']}")
        print(f"No data:          {self.stats['no_data']}")
        print(f"Errors:           {self.stats['error']}")
        print("="*70)
    
    def save_detailed_report(self, output_file: str):
        """Lưu báo cáo chi tiết vào file JSON"""
        report = {
            "timestamp": datetime.now().isoformat(),
            "api": "AlienVault OTX",
            "summary": self.stats,
            "detailed_results": self.results
        }
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        print(f"\nDetailed report saved to: {output_file}")
    
    def save_simple_report(self, output_file: str):
        """Lưu báo cáo đơn giản"""
        with open(output_file, 'w', encoding='utf-8') as f:
            f.write("AlienVault OTX IP CheckList - Report\n")
            f.write(f"Thời gian: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*80 + "\n\n")
            
            # Tóm tắt
            f.write("TÓM TẮT:\n")
            f.write(f"  Tổng số IP:        {self.stats['total']}\n")
            f.write(f"  Safe:             {self.stats['safe']}\n")
            f.write(f"  Suspicious:       {self.stats['suspicious']}\n")
            f.write(f"  Malicious:        {self.stats['malicious']}\n")
            f.write(f"  No data:          {self.stats['no_data']}\n")
            f.write(f"  Errors:           {self.stats['error']}\n")
            f.write("\n" + "="*80 + "\n\n")
            
            # Chi tiết theo thể loại
            f.write("CHI TIẾT:\n\n")
            
            categories = {
                "MALICIOUS": ("IP_MALICIOUS", ""),
                "SUSPICIOUS": ("IP_SUSPICIOUS", ""),
                "SAFE": ("IP_SAFE", ""),
                "NO_DATA": ("IP_NO_DATA", ""),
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
                            if result.get("reputation", 0) > 0:
                                f.write(f"     Reputation Score: {result['reputation']}\n")
                            if result.get("pulse_count", 0) > 0:
                                f.write(f"     Pulses: {result['pulse_count']}\n")
                            if result.get("country") and result['country'] != "N/A":
                                f.write(f"     Quốc gia: {result['country']}\n")
                            if result.get("asn") and result['asn'] != "N/A":
                                f.write(f"     ASN: {result['asn']}\n")
                            if result.get("types"):
                                f.write(f"     Loại: {', '.join(result['types'][:3])}\n")
                        f.write("\n")
        
        print(f"Simple report saved to: {output_file}")


def main():
    """Hàm chính"""
    print("="*70)
    print("AlienVault OTX IP Checker - no API key required")
    print("="*70)
    print()
    
    print("No API key required - using AlienVault OTX public API")
    print("Fast: typically a few seconds for a moderate list")
    print("Free to use")
    print()
    
    # Khởi tạo checker
    checker = AlienVaultOTXChecker()
    
    # Kiểm tra file
    ip_list_file = "iplist.txt"
    output_json = "alienvault_report.json"
    output_txt = "alienvault_report.txt"
    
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
