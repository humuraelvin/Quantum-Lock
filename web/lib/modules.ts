export type Category =
  | "Network"
  | "System"
  | "Threat Intel"
  | "Malware & Forensics"
  | "Web & Crypto"
  | "Offensive";

export interface ToolkitModule {
  n: number;
  id: string;
  name: string;
  blurb: string;
  category: Category;
  /** Console command that simulates it in the browser, if any. */
  command?: string;
  /** Prompt label when invoked by number. */
  prompt?: string;
  /** Underlying tools the Python CLI shells out to. */
  tools: string[];
}

export const MODULES: ToolkitModule[] = [
  { n: 1, id: "metrics", name: "System Metrics Monitor", blurb: "Real-time CPU, memory and network stats with statistical anomaly detection.", category: "System", command: "metrics", tools: ["psutil", "top", "ip route"] },
  { n: 2, id: "sectest", name: "Security Testing", blurb: "Simulated attacks using crafted packets against hosts on the local network.", category: "Offensive", tools: ["scapy", "hping3"] },
  { n: 3, id: "recon", name: "Remote Reconnaissance", blurb: "SSH-based intel collection with Fernet-encrypted credential storage.", category: "Network", tools: ["paramiko", "cryptography"] },
  { n: 4, id: "scan", name: "Network Scanning", blurb: "Host discovery and service detection with a CVSS-like vulnerability score per host.", category: "Network", command: "scan", prompt: "Target range (e.g. 192.168.1.0/24)", tools: ["masscan", "nmap"] },
  { n: 5, id: "authlog", name: "Auth Log Analyzer", blurb: "Parses auth.log for failed and accepted logins and enriches attacker IPs with threat intel.", category: "Malware & Forensics", command: "authlog", tools: ["regex", "VirusTotal API"] },
  { n: 6, id: "dns", name: "DNS Enumeration", blurb: "A, AAAA, MX, NS and TXT record enumeration with resolver cross-check for spoofing.", category: "Network", command: "dns", prompt: "Domain", tools: ["dnspython"] },
  { n: 7, id: "firewall", name: "Firewall Rule Auditor", blurb: "Analyses iptables rules and suggests tighter policies.", category: "System", command: "firewall", tools: ["iptables"] },
  { n: 8, id: "wifi", name: "Wi-Fi Security Scanner", blurb: "Assesses nearby wireless networks, encryption and rogue access points.", category: "Network", tools: ["aircrack-ng", "airodump-ng"] },
  { n: 9, id: "ids", name: "Intrusion Detection", blurb: "Live packet monitoring with signature and rate based alerts.", category: "Network", tools: ["scapy"] },
  { n: 10, id: "ddos", name: "DDoS Mitigation", blurb: "Simulates volumetric attacks and tests mitigation strategies.", category: "Offensive", tools: ["hping3", "iptables"] },
  { n: 11, id: "proto", name: "Protocol Analyzer", blurb: "Deep packet inspection and protocol distribution charts.", category: "Network", tools: ["scapy", "matplotlib"] },
  { n: 12, id: "malware", name: "Malware Analysis Lab", blurb: "Static analysis: hashes, magic bytes, PE imports, strings and YARA matches.", category: "Malware & Forensics", command: "hash", prompt: "Hash or string to identify", tools: ["yara", "pefile", "python-magic"] },
  { n: 13, id: "websec", name: "Web Security Scanner", blurb: "XSS, SQLi and directory-traversal probes using a headless browser.", category: "Web & Crypto", tools: ["selenium", "requests"] },
  { n: 14, id: "memfor", name: "Memory Forensics", blurb: "RAM dump analysis: processes, DLLs and injected code.", category: "Malware & Forensics", tools: ["volatility3"] },
  { n: 15, id: "binary", name: "Binary Analysis", blurb: "Reverse engineering: imports, sections, entropy and disassembly.", category: "Malware & Forensics", tools: ["radare2", "r2pipe"] },
  { n: 16, id: "osint", name: "OSINT Collection", blurb: "Web, WHOIS and Shodan intelligence on a domain, IP or username.", category: "Threat Intel", command: "geoip", prompt: "IP address", tools: ["aiohttp", "whois", "shodan"] },
  { n: 17, id: "ssl", name: "SSL/TLS Auditor", blurb: "Certificate chain, protocol and cipher suite assessment with a letter grade.", category: "Web & Crypto", command: "ssl", prompt: "Host", tools: ["pyOpenSSL", "ssl"] },
  { n: 18, id: "phish", name: "Phishing Detection", blurb: "Heuristic analysis of URLs and emails: lookalike domains, obfuscation, urgency.", category: "Threat Intel", command: "phish", prompt: "URL to analyse", tools: ["regex", "tldextract"] },
  { n: 19, id: "darkweb", name: "Dark Web Scanner", blurb: "Searches onion services for leaked data through Tor.", category: "Threat Intel", tools: ["tor", "requests[socks]"] },
  { n: 20, id: "exploit", name: "Exploit Framework", blurb: "Matches discovered services with known exploits.", category: "Offensive", tools: ["searchsploit"] },
  { n: 21, id: "synthetic", name: "Synthetic Attack Generator", blurb: "Multi-vector attack simulation for blue-team drills.", category: "Offensive", tools: ["scapy", "faker"] },
  { n: 22, id: "pcap", name: "Packet Forensics", blurb: "Deep PCAP analysis: conversations, DNS, credentials in clear text.", category: "Malware & Forensics", tools: ["pyshark", "tcpdump"] },
  { n: 23, id: "geoip", name: "GeoIP Threat Mapping", blurb: "Geolocates threat sources and plots them on a map.", category: "Threat Intel", command: "geoip", prompt: "IP address", tools: ["maxminddb", "matplotlib"] },
  { n: 24, id: "soc", name: "SOC Automation Dashboard", blurb: "Live terminal dashboard aggregating alerts from the threat database.", category: "System", command: "report", tools: ["rich", "sqlite3"] },
  { n: 25, id: "honeypot", name: "Honeypot Deployer", blurb: "Spins up listener traps and records attacker connections.", category: "Offensive", tools: ["socket", "sqlite3"] },
  { n: 26, id: "devices", name: "Network Device Scanner", blurb: "ARP sweep listing IPs, MACs, vendors and hostnames.", category: "Network", command: "devices", prompt: "CIDR (e.g. 192.168.1.0/24)", tools: ["scapy", "netifaces"] },
  { n: 27, id: "zeroday", name: "Zero-Day Predictor", blurb: "ML-inspired scoring of services by version age and NVD history.", category: "Threat Intel", command: "zeroday", prompt: "Target host", tools: ["nmap", "NVD API"] },
];

export const CATEGORIES: Category[] = ["Network", "System", "Threat Intel", "Malware & Forensics", "Web & Crypto", "Offensive"];

export const byNumber = (n: number) => MODULES.find((m) => m.n === n);
