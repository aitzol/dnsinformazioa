#!/usr/bin/env python3

import argparse
import json
import os
import re
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import yaml
except Exception:
    yaml = None

import dns.resolver
import dns.reversename
import dns.exception

DEFAULT_CONFIG = {
    "resolver": None,    # e.g. "8.8.8.8"
    "timeout": 5,
    "concurrency": 10,
}


def load_config(path="config.yml"):
    if not yaml or not os.path.exists(path):
        return DEFAULT_CONFIG.copy()
    with open(path, "r") as f:
        cfg = yaml.safe_load(f) or {}
    out = DEFAULT_CONFIG.copy()
    out.update({k: v for k, v in cfg.items() if v is not None})
    return out


def make_resolver(cfg):
    r = dns.resolver.Resolver()
    r.timeout = cfg.get("timeout", r.timeout)
    r.lifetime = cfg.get("timeout", r.lifetime)
    if cfg.get("resolver"):
        r.nameservers = [cfg["resolver"]]
    return r


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]

def check_dnssec(resolver, domain, verbose):
    """ Egiaztatu DNSSEC babesa duen (DS erregistroak bilatuz) """
    try:
        # DS (Delegation Signer) records are typically at the parent zone, 
        # but we can also check for RRSIG or DNSKEY.
        # Checking for DNSKEY on the domain itself is a good indicator.
        dnskey_response = resolver.resolve(domain, 'DNSKEY')
        if len(dnskey_response) > 0:
            return {"enabled": True, "count": len(dnskey_response)}
        return {"enabled": False}
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
        return {"enabled": False}
    except Exception as e:
        if verbose:
            print(f"[!] DNSSEC check error for {domain}: {e}")
        return {"enabled": False, "error": str(e)}

def check_caa(resolver, domain, verbose):
    """ CAA (Certificate Authority Authorization) erregistroak bilatu """
    try:
        caa_response = resolver.resolve(domain, 'CAA')
        records = []
        for rdata in caa_response:
            records.append(rdata.to_text())
        return {"present": len(records) > 0, "records": records}
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
        return {"present": False}
    except Exception as e:
        if verbose:
            print(f"[!] CAA check error for {domain}: {e}")
        return {"present": False, "error": str(e)}

def check_dmarc(resolver, domain, verbose):
    """ Domeinuan DMARC erregistroa bilatu """
    try:
        dmarc_response = resolver.resolve(f'_dmarc.{domain}', 'TXT')
        for data in dmarc_response:
            txt_data = data.to_text().strip('"')
            if 'DMARC1' in txt_data:
                return {"record": txt_data, "present": True}
        return {"present": False}
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
        return {"present": False}
    except Exception as e:
        if verbose:
            print(f"[!] Error checking DMARC for {domain}: {e}")
        return {"present": False, "error": str(e)}

def analyze_spf(resolver, domain, email_providers=None, verbose=False):
    """ Aztertu SPF erregistroak xehetasunez """
    spf_data = {
        "record_present": False,
        "multiple_records": False,
        "records": [],
        "lookups_count": 0,
        "all_policy": None,
        "warnings": [],
        "provider_validation": {}
    }
    
    try:
        txt_answers = resolver.resolve(domain, "TXT")
        spf_records = [a.to_text().strip('"') for a in txt_answers if a.to_text().strip('"').lower().startswith("v=spf1")]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout):
        spf_records = []
    except Exception as e:
        if verbose:
            print(f"[!] Error fetching SPF for {domain}: {e}")
        spf_records = []

    if not spf_records:
        return spf_data

    spf_data["record_present"] = True
    spf_data["records"] = spf_records
    
    if len(spf_records) > 1:
        spf_data["multiple_records"] = True
        spf_data["warnings"].append("Multiple SPF records found. This is invalid.")

    # We analyze the first record for deeper metrics (usually the only one that matters if valid)
    main_spf = spf_records[0].lower()
    
    # Count lookups (include, a, mx, ptr, exists, redirect)
    # This is a simplified heuristic count
    lookup_mechanisms = ["include:", "a", "mx", "ptr", "exists:", "redirect="]
    count = 0
    parts = main_spf.split()
    for part in parts:
        for mech in lookup_mechanisms:
            # 'a' and 'mx' can have prefixes like +a or -mx or a/24
            if part == mech or part.startswith(mech) or (mech in ["a", "mx"] and re.match(r'^[-+?~]?' + mech + r'([:/]|$)', part)):
                count += 1
                break
    
    spf_data["lookups_count"] = count
    if count > 10:
        spf_data["warnings"].append(f"SPF involves {count} DNS lookups (limit is 10).")

    # Detect 'all' policy
    if "-all" in main_spf:
        spf_data["all_policy"] = "Fail (Hard)"
    elif "~all" in main_spf:
        spf_data["all_policy"] = "SoftFail"
    elif "?all" in main_spf:
        spf_data["all_policy"] = "Neutral"
    elif "+all" in main_spf:
        spf_data["all_policy"] = "Pass (Dangerous)"
    else:
        spf_data["all_policy"] = "Missing"

    # Provider validation (if email providers were detected)
    if email_providers:
        expected_spf = {
            "Google (Gmail/Workspace)": ["_spf.google.com", "include:_spf.google.com"],
            "Google": ["_spf.google.com", "include:_spf.google.com"],
            "Microsoft (Outlook/Office365)": ["spf.protection.outlook.com", "include:spf.protection.outlook.com"],
            "Microsoft (Office365)": ["spf.protection.outlook.com", "include:spf.protection.outlook.com"],
            "Microsoft": ["spf.protection.outlook.com", "include:spf.protection.outlook.com"],
            "Yahoo": ["spf.mail.yahoo.com", "include:spf.mail.yahoo.com"],
            "Yandex": ["spf.yandex.net", "include:spf.yandex.net"],
            "Zoho": ["zoho.com", "include:zoho.com"],
            "ProtonMail": ["protonmail.ch", "protonmail.com"],
            "Fastmail": ["_spf.messagingengine.com", "include:_spf.messagingengine.com"],
            "Mailgun": ["mailgun.org", "include:mailgun.org"],
            "SendGrid": ["include:sendgrid.net", "sendgrid.net"],
            "Amazon SES": ["amazonses.com", "include:amazonses.com"],
            "Mandrill": ["mandrillapp.com", "include:mandrillapp.com"],
        }
        
        for provider_name in email_providers.keys():
            checks = expected_spf.get(provider_name)
            if not checks:
                # Unknown provider - skip validation
                continue
            
            matched = []
            for spf_record in spf_records:
                spf_lower = spf_record.lower()
                for chk in checks:
                    if chk in spf_lower:
                        matched.append(chk)
            
            spf_data["provider_validation"][provider_name] = {
                "expected_references": checks,
                "found_references": sorted(set(matched)),
                "is_valid": len(matched) > 0
            }
            
            if verbose:
                if not matched:
                    print(f"[!] {domain}: SPF present but does not reference {provider_name}")
                else:
                    print(f"[+] {domain}: SPF OK for {provider_name}: {matched}")

    return spf_data

def query_domain(domain, resolver, verbose=False):
    """ Atera domeinuko dns informazioa """
    result = {"domain": domain, "records": {}, "reverse": {}, "security": {}}
    ips = []
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            values = []
            for r in answers:
                text = r.to_text().strip('"')
                # Normalize common types
                if rtype == "MX":
                    # r.to_text() usually: "<priority> <exchange>." — strip priority and trailing dot
                    parts = text.split()
                    if parts and parts[0].isdigit() and len(parts) > 1:
                        mx_host = parts[1].rstrip(".")
                    else:
                        mx_host = text.rstrip(".")
                    text = mx_host
                    # detect known email providers by hostname substring
                    providers_map = {
                        "gmail.com": "Google (Gmail/Workspace)",
                        "google.com": "Google",
                        "googlemail.com": "Google",
                        "outlook.com": "Microsoft (Outlook/Office365)",
                        "office365.com": "Microsoft (Office365)",
                        "hotmail.com": "Microsoft",
                        "yahoo.com": "Yahoo",
                        "yandex.ru": "Yandex",
                        "zoho.com": "Zoho",
                        "protonmail.com": "ProtonMail",
                        "fastmail.com": "Fastmail",
                        "mailgun.org": "Mailgun",
                        "sendgrid.net": "SendGrid",
                        "amazonses.com": "Amazon SES",
                        "mandrillapp.com": "Mandrill",
                    }
                    if "email_providers" not in result:
                        result["email_providers"] = {}
                    detected = None
                    for sub, name in providers_map.items():
                        if sub in mx_host:
                            detected = name
                            break
                    if not detected:
                        detected = mx_host
                    result["email_providers"].setdefault(detected, []).append(mx_host)
                if rtype == "TXT":
                    # TXT may be tuples or strings, keep text
                    values.append(text)
                elif rtype == "MX":
                    values.append(text)
                elif rtype in ("A", "AAAA"):
                    values.append(text)
                    ips.append(text)
                else:
                    values.append(text)
            result["records"][rtype] = values
            if verbose:
                print(f"[+] {domain} {rtype}: {values}")

        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout):
            if verbose:
                print(f"[-] {domain} {rtype}: no answer")
            # leave absent or empty
        except Exception as e:
            if verbose:
                print(f"[!] {domain} {rtype}: error {e}")
    # reverse lookup for any IPs found
    for ip in sorted(set(ips)):
        try:
            rev = dns.reversename.from_address(ip)
            answers = resolver.resolve(rev, "PTR")
            ptrs = [a.to_text().rstrip(".") for a in answers]
            result["reverse"][ip] = ptrs
            if verbose:
                print(f"[+] PTR {ip} -> {ptrs}")
        except Exception:
            if verbose:
                print(f"[-] PTR {ip}: none")
    
    # Security Analysis (Advanced)
    result["security"]["spf"] = analyze_spf(resolver, domain, result.get("email_providers"), verbose)
    result["security"]["dmarc"] = check_dmarc(resolver, domain, verbose)
    result["security"]["dnssec"] = check_dnssec(resolver, domain, verbose)
    result["security"]["caa"] = check_caa(resolver, domain, verbose)
    
    return result


def format_text(results):
    lines = []
    for r in results:
        lines.append(f"Domain: {r['domain']}")
        for t, vals in r["records"].items():
            if vals:
                lines.append(f"  {t}: {', '.join(vals)}")
        
        spf = r["security"]["spf"]
        if spf["record_present"]:
            lines.append(f"  SPF: {spf['all_policy']} ({spf['lookups_count']} lookups)")
            for w in spf["warnings"]:
                lines.append(f"    [!] Warning: {w}")
        
        dmarc = r["security"]["dmarc"]
        if dmarc["present"]:
            lines.append(f"  DMARC: {dmarc['record']}")
        else:
            lines.append("  DMARC: Not found")

        dnssec = r["security"]["dnssec"]
        lines.append(f"  DNSSEC: {'Yes' if dnssec['enabled'] else 'No'}")

        caa = r["security"]["caa"]
        if caa["present"]:
            lines.append(f"  CAA: {', '.join(caa['records'])}")
        else:
            lines.append("  CAA: Not configured")
            
        if r["reverse"]:
            lines.append("  Reverse IPs:")
            for ip, ptrs in r["reverse"].items():
                lines.append(f"    {ip} -> {', '.join(ptrs)}")
        lines.append("-" * 40)
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description="DNS informazio erauzlea")
    p.add_argument("domains", nargs="*", help="Domeinuak")
    p.add_argument("--input", "-i", help="Domeinu fitxategia (lerro bakoitzean bat)")
    p.add_argument("--output", "-o", default="results.json", help="Emaitza fitxategia (json edo txt)")
    p.add_argument("--format", "-f", choices=["json", "text"], default="json", help="Emaitzaren formatua")
    p.add_argument("--verbose", "-v", action="store_true", help="Irteera xehea")
    args = p.parse_args()

    cfg = load_config()
    resolver = make_resolver(cfg)

    domains = list(args.domains or [])
    if args.input:
        if os.path.exists(args.input):
            with open(args.input, "r") as fh:
                for ln in fh:
                    ln = ln.strip()
                    if ln and not ln.startswith("#"):
                        domains.append(ln)
        else:
            print(f"Error: Input file {args.input} not found.")
            return

    if not domains:
        p.error("Domeinurik ez da eman (erabili parametro posizionalak edo --input fitxategian zehazteko)")

    final_results = []
    concurrency = cfg.get("concurrency", 10)
    
    if args.verbose:
        print(f"[*] Starting analysis of {len(domains)} domains with concurrency {concurrency}...")

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        futures = {ex.submit(query_domain, d, resolver, args.verbose): d for d in domains}
        for fut in as_completed(futures):
            d = futures[fut]
            try:
                res = fut.result()
                final_results.append(res)
                if args.verbose:
                    print(f"[+] Finished: {d}")
            except Exception as e:
                print(f"[!] Error querying {d}: {e}")

    final_results.sort(key=lambda x: x["domain"])

    # Output formatting
    if args.format == "json":
        out_str = json.dumps(final_results, indent=2)
    else:
        out_str = format_text(final_results)

    # Write output
    with open(args.output, "w") as fh:
        fh.write(out_str)
    
    print(f"[*] Analysis complete. Results saved to {args.output}")


if __name__ == "__main__":
    main()