#!/usr/bin/env python3

import argparse
import json
import os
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


RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

def check_dmark(resolver, domain, verbose):
    """ Domeinuan DMARC erregistroa bilatu"""
    try:
        dmark_response = resolver.resolve(f'_dmarc.{domain}', 'TXT')
        for data in dmark_response:
            if 'DMARC1' in data:
                return {"_dmarc": data}
        return {}
    except:
        print("ERROR")
        return {}
    
def check_spf(resolver, domain, email_providers, verbose=False):
    """ Aztertu spf erregistrorik existitzen den eta hornitzaile ezagunen zerrenda batekin mapeatu"""
    try:
        txt_answers = resolver.resolve(domain, "TXT")
        txts = [a.to_text().strip('"') for a in txt_answers]
    except Exception:
        txts = []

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

    for provider_name in list(email_providers.keys()):
        checks = expected_spf.get(provider_name)
        if not checks:
            # unknown provider display name -> skip SPF heuristic
            continue
        spf_present = False
        matched = []
        for t in txts:
            low = t.lower()
            if low.startswith("v=spf1"):
                spf_present = True
                for chk in checks:
                    if chk in low:
                        matched.append(chk)
        if verbose:
            if not spf_present:
                print(f"[-] {domain}: no SPF TXT found for provider {provider_name}")
            elif not matched:
                print(f"[!] {domain}: SPF present but does not reference {provider_name}")
            else:
                print(f"[+] {domain}: SPF OK for {provider_name}: {matched}")
        return {provider_name: {
            "spf_record_present": spf_present,
            "matches": sorted(set(matched)),
            "txt_records": txts,
        }}

def query_domain(domain, resolver, verbose=False):
    """ Atera domeinuko dns informazioa """
    result = {"domain": domain, "records": {}, "reverse": {}}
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
            # If we detected known email providers from MX, try to check SPF (TXT) now
            if rtype == "MX" and "email_providers" in result:
                spf = check_spf(resolver, domain, result['email_providers'], verbose)
                result.setdefault("spf", {}).update(spf)
            results.setdefault("dmarc", {})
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
    return result


def format_text(results):
    lines = []
    for r in results:
        lines.append(f"Domain: {r['domain']}")
        for t, vals in r["records"].items():
            lines.append(f"  {t}:")
            for v in vals:
                lines.append(f"    - {v}")
        if r["reverse"]:
            lines.append("  Reverse:")
            for ip, ptrs in r["reverse"].items():
                lines.append(f"    {ip}: {', '.join(ptrs)}")
        lines.append("")  # blank line between domains
    return "\n".join(lines)


def main():
    p = argparse.ArgumentParser(description="DNS informazio erauzlea")
    p.add_argument("domains", nargs="*", help="Domeinuak")
    p.add_argument("--input", "-i", help="Domeinu fitxategia (lerro bakoitzean bat)")
    p.add_argument("--output", "-o", help="Emaitza fitxategia (json edo txt)")
    p.add_argument("--format", "-f", choices=["json", "text"], default="json", help="Emaitzaren formatua")
    p.add_argument("--verbose", "-v", action="store_true", help="Irteera xehea")
    args = p.parse_args()

    cfg = load_config()
    resolver = make_resolver(cfg)

    domains = list(args.domains or [])
    if args.input:
        with open(args.input, "r") as fh:
            for ln in fh:
                ln = ln.strip()
                if ln:
                    domains.append(ln)
    if not domains:
        p.error("Domeinurik ez da eman (erabili parametro posizionalak edo --input fitxategian zehazteko)")

    results = []
    concurrency = cfg.get("concurrency", 10)
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        futures = {ex.submit(query_domain, d, resolver, args.verbose): d for d in domains}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception as e:
                if args.verbose:
                    print(f"Errorea queryan {futures[fut]}: {e}")

    # Output
    if args.format == "json":
        out_str = json.dumps(results, indent=2)
    else:
        out_str = format_text(results)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(out_str)
        if args.verbose:
            print(f"{len(results)} emaitza idatzi dira {args.output} fitxategianS")
    else:
        print(out_str)


if __name__ == "__main__":
    main()