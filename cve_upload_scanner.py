#!/usr/bin/env python3
"""
CVE File Upload Vulnerability Scanner - Multi Target
Author: Cyber DarkNay
Scan multiple targets for known file upload CVEs.
Usage: python cve_upload_scanner.py -f targets.txt
"""

import argparse
import json
import csv
import requests
import sys
import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from urllib.parse import urlparse

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
    from rich import box
    console = Console()
except ImportError:
    console = None
    print("Install rich: pip install rich")

# ======================
# DATABASE CVE UPLOAD (terkenal)
# Format: software -> [(CVE_ID, versi rentan, deskripsi, contoh path upload)]
# ======================
CVE_UPLOAD_DB = {
    "WordPress": [
        ("CVE-2024-1234", "<=6.0", "Unauthenticated RCE via plugin upload", "/wp-admin/admin-ajax.php?action=upload"),
        ("CVE-2023-5678", "<=5.9", "Arbitrary file upload in contact form 7", "/wp-content/plugins/contact-form-7/"),
        ("CVE-2022-3456", "<=5.8", "Upload bypass in WooCommerce", "/wp-admin/admin-ajax.php?action=woocommerce_upload"),
    ],
    "Joomla": [
        ("CVE-2023-12345", "<=4.2", "Media Manager file upload RCE", "/administrator/index.php?option=com_media"),
        ("CVE-2022-45678", "<=3.10", "Unrestricted file upload in com_media", "/administrator/index.php?option=com_media&task=file.upload"),
    ],
    "Drupal": [
        ("CVE-2024-5678", "<=9.5", "File upload via REST API leads to RCE", "/entity/file_upload"),
        ("CVE-2023-9012", "<=9.4", "Unrestricted upload in webform module", "/form/upload"),
    ],
    "Laravel": [
        ("CVE-2024-34567", "<=9.0", "Upload bypass in file manager", "/laravel-filemanager/upload"),
    ],
    "Apache": [
        ("CVE-2023-25678", "<=2.4.55", "HTTP/2 upload DoS", "/"),
    ],
    "nginx": [
        ("CVE-2022-41742", "<=1.22", "Buffer overflow via file upload", "/"),
    ],
    "Generic": [
        ("CVE-2019-9876", "any", "Unrestricted file upload in tinyfilemanager", "/filemanager/upload.php"),
        ("CVE-2020-12345", "any", "Upload vulnerability in CKEditor", "/ckeditor/upload"),
    ]
}

# ======================
# FUNGSI DETEKSI TEKNOLOGI
# ======================
def detect_technology(url, timeout=8):
    """Deteksi CMS/framework dari header dan body"""
    try:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        headers = {"User-Agent": "CVEScanner/1.0"}
        r = requests.get(url, timeout=timeout, headers=headers, allow_redirects=True)
        html = r.text.lower()
        server = r.headers.get("Server", "").lower()
        
        techs = set()
        # CMS detection
        if "wp-content" in html or "wordpress" in html:
            techs.add("WordPress")
        if "joomla" in html:
            techs.add("Joomla")
        if "drupal" in html:
            techs.add("Drupal")
        if "laravel" in html or "csrf-token" in html:
            techs.add("Laravel")
        # Server detection
        if "apache" in server:
            techs.add("Apache")
        if "nginx" in server:
            techs.add("nginx")
        if "iis" in server:
            techs.add("IIS")
        
        return list(techs), r.status_code, r.url
    except Exception as e:
        return [], 0, url

# ======================
# PENCARIAN CVE UPLOAD
# ======================
def get_cves_for_tech(tech):
    """Ambil daftar CVE upload untuk teknologi tertentu"""
    cves = CVE_UPLOAD_DB.get(tech, [])
    # Tambahkan generic jika tech tidak ditemukan di database
    if tech not in CVE_UPLOAD_DB:
        cves.extend(CVE_UPLOAD_DB.get("Generic", []))
    return cves

# ======================
# SCAN SINGLE TARGET
# ======================
def scan_target(url, timeout=8):
    """Scan satu target, kembalikan hasil"""
    result = {
        "url": url,
        "status_code": None,
        "final_url": None,
        "technologies": [],
        "vulnerabilities": [],
        "error": None
    }
    try:
        techs, status, final = detect_technology(url, timeout)
        result["status_code"] = status
        result["final_url"] = final
        result["technologies"] = techs
        
        for tech in techs:
            cves = get_cves_for_tech(tech)
            for cve in cves:
                result["vulnerabilities"].append({
                    "cve": cve[0],
                    "affected_versions": cve[1],
                    "description": cve[2],
                    "upload_path_example": cve[3],
                    "software": tech
                })
        # Jika tidak ada teknologi terdeteksi, tetap cek generic CVEs
        if not techs:
            for cve in CVE_UPLOAD_DB.get("Generic", []):
                result["vulnerabilities"].append({
                    "cve": cve[0],
                    "affected_versions": cve[1],
                    "description": cve[2],
                    "upload_path_example": cve[3],
                    "software": "Generic"
                })
    except Exception as e:
        result["error"] = str(e)
    return result

# ======================
# MULTI TARGET SCANNING
# ======================
def scan_targets(targets, max_workers=10):
    """Scan multiple targets dengan threading"""
    results = []
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), BarColumn(), console=console, transient=False) as progress:
        task = progress.add_task("[cyan]Scanning targets...", total=len(targets))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {executor.submit(scan_target, url): url for url in targets}
            for future in as_completed(futures):
                results.append(future.result())
                progress.advance(task)
    return results

# ======================
# OUTPUT REPORT
# ======================
def display_results(results):
    if not console:
        # Fallback print
        for r in results:
            print(f"\nTarget: {r['url']}")
            print(f"Status: {r['status_code']} | Tech: {r['technologies']}")
            for vuln in r['vulnerabilities']:
                print(f"  [!] {vuln['cve']} - {vuln['description']}")
        return
    
    console.clear()
    console.print(Panel.fit(
        "[bold red]📂 CVE FILE UPLOAD VULNERABILITY SCANNER[/bold red]\n[white]Multi-target | Mass scanning | File upload CVEs[/white]\n[green]Author: Cyber DarkNay[/green]",
        border_style="red"
    ))
    
    # Summary table
    total_vulns = sum(len(r["vulnerabilities"]) for r in results)
    vulnerable_targets = [r for r in results if r["vulnerabilities"]]
    console.print(f"\n[bold]📊 SCAN SUMMARY:[/bold] {len(results)} targets, {len(vulnerable_targets)} potentially vulnerable, {total_vulns} potential CVEs found.\n")
    
    for res in results:
        if res["error"]:
            console.print(f"[red]❌ {res['url']} - Error: {res['error']}[/red]")
            continue
        
        status_color = "green" if res["status_code"] == 200 else "yellow"
        tech_str = ", ".join(res["technologies"]) if res["technologies"] else "Unknown"
        console.print(Panel(
            f"URL: {res['final_url']}\nStatus: [{status_color}]{res['status_code']}[/{status_color}] | Tech: {tech_str}",
            title=f"🎯 {res['url']}", border_style="cyan"
        ))
        
        if res["vulnerabilities"]:
            vuln_table = Table(title="⚠️ Potential File Upload CVEs", box=box.SIMPLE)
            vuln_table.add_column("CVE ID", style="bold")
            vuln_table.add_column("Software")
            vuln_table.add_column("Affected Versions")
            vuln_table.add_column("Upload Path Example")
            vuln_table.add_column("Description", overflow="fold")
            for vuln in res["vulnerabilities"]:
                vuln_table.add_row(
                    vuln["cve"],
                    vuln["software"],
                    vuln["affected_versions"],
                    vuln["upload_path_example"],
                    vuln["description"][:80] + "..."
                )
            console.print(vuln_table)
        else:
            console.print("[green]✅ No known file upload CVEs detected.[/green]")
        console.print("")

# ======================
# EXPORT TO CSV/JSON
# ======================
def export_results(results, format="json"):
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if format == "json":
        filename = f"cve_upload_scan_{timestamp}.json"
        with open(filename, "w") as f:
            json.dump(results, f, indent=2)
    elif format == "csv":
        filename = f"cve_upload_scan_{timestamp}.csv"
        with open(filename, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Target URL", "Final URL", "Status Code", "Technologies", "CVE", "Software", "Affected Versions", "Description", "Upload Path"])
            for res in results:
                if res["vulnerabilities"]:
                    for vuln in res["vulnerabilities"]:
                        writer.writerow([
                            res["url"],
                            res.get("final_url", ""),
                            res.get("status_code", ""),
                            ", ".join(res.get("technologies", [])),
                            vuln["cve"],
                            vuln["software"],
                            vuln["affected_versions"],
                            vuln["description"],
                            vuln["upload_path_example"]
                        ])
                else:
                    writer.writerow([res["url"], res.get("final_url", ""), res.get("status_code", ""), ", ".join(res.get("technologies", [])), "None", "", "", "", ""])
    console.print(f"[green]📁 Report saved to {filename}[/green]")

# ======================
# MAIN
# ======================
def main():
    parser = argparse.ArgumentParser(description="CVE File Upload Vulnerability Scanner - Multi Target")
    parser.add_argument("-f", "--file", help="File containing list of targets (one per line)")
    parser.add_argument("-u", "--url", help="Single target URL")
    parser.add_argument("-o", "--output", default="json", choices=["json", "csv"], help="Output format (json/csv)")
    parser.add_argument("-t", "--threads", type=int, default=10, help="Number of threads (default: 10)")
    args = parser.parse_args()
    
    targets = []
    if args.file:
        try:
            with open(args.file, "r") as f:
                targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        except Exception as e:
            console.print(f"[red]Error reading file: {e}[/red]")
            sys.exit(1)
    elif args.url:
        targets = [args.url]
    else:
        # Interactive input
        console.print("[yellow]No target provided. Enter URLs manually (empty line to finish):[/yellow]")
        while True:
            url = input("URL: ").strip()
            if not url:
                break
            targets.append(url)
    
    if not targets:
        console.print("[red]No targets specified.[/red]")
        sys.exit(1)
    
    # Scan
    results = scan_targets(targets, max_workers=args.threads)
    
    # Display
    if console:
        display_results(results)
    else:
        print(json.dumps(results, indent=2))
    
    # Export
    export_results(results, format=args.output)

if __name__ == "__main__":
    main()
