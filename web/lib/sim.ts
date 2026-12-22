import { Rng, sleep } from "./rng";
import type { Finding, Line, Severity, Sim, SimContext } from "./types";

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

let fid = 0;
export function finding(module: string, target: string, severity: Severity, title: string, detail: string): Line {
  const f: Finding = { id: `${Date.now().toString(36)}-${++fid}`, module, target, severity, title, detail, at: new Date().toISOString() };
  return { kind: "finding", finding: f };
}
const t = (text: string, tone?: Extract<Line, { kind: "text" }>["tone"]): Line => ({ kind: "text", text, tone });
const head = (text: string): Line => ({ kind: "head", text });
const blank: Line = { kind: "blank" };

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const CIDR = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;
const HOSTNAME = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;

const ipToInt = (ip: string) => ip.split(".").reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
const intToIp = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");

function isPrivate(ip: string) {
  const [a, b] = ip.split(".").map(Number);
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a === 127;
}

const SERVICES: [number, string, string[]][] = [
  [21, "ftp", ["vsftpd 3.0.5", "ProFTPD 1.3.8", "Pure-FTPd"]],
  [22, "ssh", ["OpenSSH 9.6p1 Ubuntu", "OpenSSH 8.9p1 Ubuntu", "OpenSSH 7.4 (protocol 2.0)", "Dropbear sshd 2022.83"]],
  [23, "telnet", ["Linux telnetd", "BusyBox telnetd"]],
  [25, "smtp", ["Postfix smtpd", "Exim 4.96"]],
  [53, "domain", ["ISC BIND 9.18.24", "dnsmasq 2.90", "Unbound 1.19"]],
  [80, "http", ["nginx 1.24.0", "Apache httpd 2.4.58", "Apache httpd 2.2.15", "lighttpd 1.4.73"]],
  [110, "pop3", ["Dovecot pop3d"]],
  [111, "rpcbind", ["2-4 (RPC #100000)"]],
  [135, "msrpc", ["Microsoft Windows RPC"]],
  [139, "netbios-ssn", ["Samba smbd 4.x"]],
  [143, "imap", ["Dovecot imapd"]],
  [443, "https", ["nginx 1.24.0", "Apache httpd 2.4.58", "cloudflare", "Caddy"]],
  [445, "microsoft-ds", ["Samba smbd 4.19", "Windows Server 2019 microsoft-ds"]],
  [465, "smtps", ["Postfix smtpd"]],
  [587, "submission", ["Postfix smtpd"]],
  [993, "imaps", ["Dovecot imapd"]],
  [1433, "ms-sql-s", ["Microsoft SQL Server 2019"]],
  [1521, "oracle-tns", ["Oracle TNS listener 19c"]],
  [2049, "nfs", ["3-4 (RPC #100003)"]],
  [3000, "http", ["Node.js Express", "Grafana"]],
  [3306, "mysql", ["MySQL 8.0.36", "MariaDB 10.11.6", "MySQL 5.5.62"]],
  [3389, "ms-wbt-server", ["Microsoft Terminal Services"]],
  [5432, "postgresql", ["PostgreSQL 16.2", "PostgreSQL 12.4"]],
  [5900, "vnc", ["VNC (protocol 3.8)", "RealVNC 6.x"]],
  [6379, "redis", ["Redis 7.2.4", "Redis 5.0.7"]],
  [8080, "http-proxy", ["Jetty 9.4", "Apache Tomcat 9.0.85", "Apache Tomcat 7.0.42"]],
  [8443, "https-alt", ["Jetty 9.4", "Kubernetes API"]],
  [9200, "elasticsearch", ["Elasticsearch 7.17", "Elasticsearch 8.12"]],
  [27017, "mongodb", ["MongoDB 7.0.5", "MongoDB 3.6.8"]],
];

const RISKY_PORTS: Record<number, [Severity, string]> = {
  21: ["medium", "FTP transmits credentials in clear text"],
  23: ["high", "Telnet exposes an unauthenticated clear-text shell"],
  111: ["low", "rpcbind leaks RPC service map"],
  135: ["medium", "MSRPC exposed; frequent lateral-movement vector"],
  139: ["medium", "NetBIOS session service exposed"],
  445: ["high", "SMB exposed; historically wormable (EternalBlue, SMBGhost)"],
  1433: ["high", "MS SQL reachable; brute-force target"],
  2049: ["medium", "NFS export reachable without network ACL"],
  3306: ["medium", "MySQL reachable from the network"],
  3389: ["high", "RDP exposed; brute-force and BlueKeep target"],
  5432: ["medium", "PostgreSQL reachable from the network"],
  5900: ["high", "VNC exposed; often weak or no authentication"],
  6379: ["critical", "Redis usually has no authentication by default"],
  9200: ["critical", "Elasticsearch REST API exposed; data exfiltration risk"],
  27017: ["critical", "MongoDB exposed; frequently unauthenticated"],
};

function hostProfile(host: string) {
  const r = new Rng(host);
  const openCount = r.int(2, 7);
  const pool = r.shuffle(SERVICES);
  const open = pool.slice(0, openCount).sort((a, b) => a[0] - b[0]).map(([port, name, banners]) => ({ port, name, banner: r.pick(banners) }));
  const latency = r.int(1, 90) + r.next();
  const ttl = r.pick([64, 128, 255]);
  const os = ttl === 64 ? r.pick(["Linux 5.15 - 6.6", "Ubuntu 22.04 (Linux 5.x)", "Debian 12 (Linux 6.1)"]) : ttl === 128 ? r.pick(["Windows Server 2019", "Windows 10/11", "Windows Server 2022"]) : r.pick(["Cisco IOS 15.x", "FreeBSD 13"]);
  const mac = `${r.pick(["00:1A:2B", "3C:5A:B4", "B8:27:EB", "DC:A6:32", "F4:5C:89", "00:50:56", "A4:83:E7"])}:${[0, 0, 0].map(() => r.int(0, 255).toString(16).padStart(2, "0").toUpperCase()).join(":")}`;
  return { open, latency, ttl, os, mac, r };
}

const SEV_WEIGHT: Record<Severity, number> = { info: 0, low: 0.5, medium: 1, high: 2, critical: 3 };
const vulnScore = (open: { port: number; name: string }[]) => Math.min(10, open.length * 0.5 + (open.some((o) => o.name.startsWith("http")) ? 2 : 0) + open.reduce((a, o) => a + (RISKY_PORTS[o.port] ? SEV_WEIGHT[RISKY_PORTS[o.port][0]] : 0), 0));

/* ------------------------------------------------------------------ */
/* 4. network scan                                                     */
/* ------------------------------------------------------------------ */

async function* scanHost(host: string, verbose: boolean): AsyncGenerator<Line> {
  const p = hostProfile(host);
  yield t(`Nmap scan report for ${host}`, "accent");
  yield t(`Host is up (${(p.latency / 1000).toFixed(4)}s latency).`, "dim");
  yield t(`Not shown: ${1000 - p.open.length} closed tcp ports (reset)`, "dim");
  yield { kind: "table", cols: ["PORT", "STATE", "SERVICE", "VERSION"], rows: [] };
  const rows: string[][] = [];
  for (const o of p.open) {
    await sleep(verbose ? 160 : 60);
    rows.push([`${o.port}/tcp`, "open", o.name, o.banner]);
    yield { kind: "table", cols: ["PORT", "STATE", "SERVICE", "VERSION"], rows: [...rows] };
  }
  yield t(`OS details: ${p.os}  (TTL ${p.ttl})`, "dim");
  const score = vulnScore(p.open);
  yield { kind: "bar", label: `Vulnerability score ${score.toFixed(1)} / 10`, value: score, max: 10, tone: score >= 7 ? "err" : score >= 4 ? "warn" : "ok" };
  for (const o of p.open) {
    const risk = RISKY_PORTS[o.port];
    if (risk) yield finding("Network Scanning", host, risk[0], `${o.name} open on ${o.port}/tcp`, `${risk[1]} (${o.banner})`);
  }
  if (score >= 7) yield finding("Network Scanning", host, "high", `High exposure score ${score.toFixed(1)}/10`, `${p.open.length} open services detected on ${host}`);
}

export const scan: Sim = async function* (args) {
  const target = args[0];
  if (!target) {
    yield t("usage: scan <ip | hostname | cidr>   e.g. scan 192.168.1.0/28", "warn");
    return;
  }
  const cidr = target.match(CIDR);
  if (cidr) {
    const bits = Number(cidr[2]);
    if (!IPV4.test(cidr[1]) || bits < 0 || bits > 32) {
      yield t("Invalid range format.", "err");
      return;
    }
    const size = 2 ** (32 - bits);
    const base = (ipToInt(cidr[1]) & (bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0)) >>> 0;
    yield head(`Network Scanning — ${target}`);
    yield t(`[masscan] discovering hosts in ${intToIp(base)}/${bits} (${size} addresses), ports 1-1000, rate 1000 pps`, "info");
    const r = new Rng(target);
    const hostCount = Math.min(size - 2 < 1 ? 1 : size - 2, r.int(3, 6));
    const offsets = new Set<number>();
    while (offsets.size < hostCount) offsets.add(r.int(1, Math.max(1, Math.min(size - 2, 254))));
    const hosts = [...offsets].sort((a, b) => a - b).map((o) => intToIp(base + o));
    for (const h of hosts) {
      await sleep(220);
      yield t(`Discovered open port ${hostProfile(h).open[0].port}/tcp on ${h}`, "ok");
    }
    yield t(`Discovered ${hosts.length} hosts. Starting nmap -sS -sV -A -T4 ...`, "info");
    const scores: string[][] = [];
    for (const h of hosts) {
      yield blank;
      yield* scanHost(h, false);
      scores.push([h, vulnScore(hostProfile(h).open).toFixed(1), hostProfile(h).open.length.toString()]);
    }
    yield blank;
    yield head("Vulnerability Scores");
    yield { kind: "table", cols: ["Host", "Score (0-10)", "Open ports"], rows: scores };
    yield t(`Scanning completed. Results saved to session report.`, "ok");
    return;
  }
  if (!IPV4.test(target) && !HOSTNAME.test(target)) {
    yield t("Invalid target. Use an IPv4 address, hostname or CIDR range.", "err");
    return;
  }
  yield head(`Network Scanning — ${target}`);
  yield t(`Starting Nmap 7.94 ( https://nmap.org ) — simulated`, "dim");
  await sleep(250);
  yield* scanHost(target, true);
  yield t(`Nmap done: 1 IP address (1 host up) scanned in ${(1.2 + new Rng(target).next() * 4).toFixed(2)} seconds`, "dim");
};

/* ------------------------------------------------------------------ */
/* 27. zero-day predictor                                              */
/* ------------------------------------------------------------------ */

export const zeroday: Sim = async function* (args) {
  const target = args[0];
  if (!target) { yield t("usage: zeroday <host>", "warn"); return; }
  if (!IPV4.test(target) && !HOSTNAME.test(target)) { yield t("Invalid target.", "err"); return; }
  yield head(`Zero-Day Predictor — ${target}`);
  yield t("Scanning target for services (nmap -sV -T4, 1-65535) ...", "info");
  const p = hostProfile(target);
  await sleep(400);
  yield t(`${p.open.length} open services detected. Checking NVD history ...`, "info");
  const rows: string[][] = [];
  for (const o of p.open) {
    await sleep(180);
    const m = o.banner.match(/(\d+)\.(\d+)/);
    const major = m ? Number(m[1]) : 0;
    const legacy = /2\.2\.|5\.5\.|7\.0\.4|3\.6\.8|12\.4|7\.4 |5\.0\.7/.test(o.banner);
    const cves = p.r.int(legacy ? 12 : 0, legacy ? 60 : 9);
    const score = Math.min(99, Math.round(cves * 1.4 + (legacy ? 35 : 0) + (RISKY_PORTS[o.port] ? 12 : 0) + (major === 0 ? 10 : 0)));
    rows.push([`${o.port}/tcp`, o.name, o.banner, String(cves), `${score}%`]);
    yield { kind: "table", cols: ["Port", "Service", "Version", "Known CVEs", "Zero-day likelihood"], rows: [...rows] };
    if (score >= 60) yield finding("Zero-Day Predictor", target, score >= 80 ? "critical" : "high", `${o.name} ${o.banner} likely vulnerable (${score}%)`, `${cves} historical CVEs; end-of-life version detected on ${o.port}/tcp`);
  }
  yield t("Prediction model: version age x CVE density x exposure (heuristic, not a real ML model).", "dim");
};

/* ------------------------------------------------------------------ */
/* 26. device scanner                                                  */
/* ------------------------------------------------------------------ */

const VENDORS: Record<string, string> = { "00:1A:2B": "Cisco Systems", "3C:5A:B4": "Google", "B8:27:EB": "Raspberry Pi Foundation", "DC:A6:32": "Raspberry Pi Trading", "F4:5C:89": "Apple", "00:50:56": "VMware", "A4:83:E7": "Apple" };

export const devices: Sim = async function* (args) {
  const target = args[0] ?? "192.168.1.0/24";
  const m = target.match(CIDR);
  if (!m || !IPV4.test(m[1])) { yield t("usage: devices <cidr>   e.g. devices 192.168.1.0/24", "warn"); return; }
  const bits = Number(m[2]);
  const base = (ipToInt(m[1]) & (~0 << (32 - bits))) >>> 0;
  yield head(`Network Device Scanner — ARP sweep ${intToIp(base)}/${bits}`);
  yield t("Sending ARP who-has to every address in range ...", "info");
  const r = new Rng(target);
  const n = r.int(4, 9);
  const seen = new Set<number>([1]);
  while (seen.size < n) seen.add(r.int(2, 250));
  const rows: string[][] = [];
  for (const o of [...seen].sort((a, b) => a - b)) {
    await sleep(150);
    const ip = intToIp(base + o);
    const p = hostProfile(ip);
    const vendor = VENDORS[p.mac.slice(0, 8)] ?? "Unknown";
    const hostname = o === 1 ? "gateway.lan" : r.pick(["desktop-", "iphone-", "printer-", "nas-", "pi-", "laptop-", "tv-"]) + r.int(10, 99) + ".lan";
    rows.push([ip, p.mac, vendor, hostname, `${p.latency.toFixed(1)} ms`]);
    yield { kind: "table", cols: ["IP", "MAC", "Vendor", "Hostname", "RTT"], rows: [...rows] };
  }
  yield t(`${rows.length} devices responded to ARP.`, "ok");
};

/* ------------------------------------------------------------------ */
/* 6. dns enumeration                                                   */
/* ------------------------------------------------------------------ */

export const dns: Sim = async function* (args) {
  const domain = (args[0] ?? "").toLowerCase();
  if (!domain || !HOSTNAME.test(domain) || !domain.includes(".")) { yield t("usage: dns <domain>   e.g. dns example.com", "warn"); return; }
  const r = new Rng(domain);
  yield head(`DNS Enumeration — ${domain}`);
  const a = `${r.pick([104, 172, 151, 35, 54, 185])}.${r.int(16, 230)}.${r.int(0, 255)}.${r.int(1, 254)}`;
  const records: [string, string, string][] = [
    ["A", domain, a],
    ["AAAA", domain, `2606:4700:${r.int(1000, 9999).toString(16)}::${r.int(100, 9999).toString(16)}`],
    ["CNAME", `www.${domain}`, `${domain}.`],
    ["MX", domain, `${r.pick(["10 aspmx.l.google.com.", "10 mail.protection.outlook.com.", "10 mx1.", "20 mx2."])}`.replace(/mx(\d)\.$/, `mx$1.${domain}.`)],
    ["NS", domain, r.pick(["ns1.cloudflare.com.", "ns-1.awsdns-01.org.", "ns1.digitalocean.com.", "dns1.registrar-servers.com."])],
    ["NS", domain, r.pick(["ns2.cloudflare.com.", "ns-2.awsdns-02.net.", "ns2.digitalocean.com.", "dns2.registrar-servers.com."])],
    ["TXT", domain, `"v=spf1 include:_spf.google.com ${r.chance(0.3) ? "+all" : "~all"}"`],
  ];
  const hasDmarc = r.chance(0.6);
  if (hasDmarc) records.push(["TXT", `_dmarc.${domain}`, `"v=DMARC1; p=${r.pick(["none", "quarantine", "reject"])}; rua=mailto:dmarc@${domain}"`]);
  const rows: string[][] = [];
  for (const rec of records) {
    await sleep(120);
    rows.push(rec);
    yield { kind: "table", cols: ["Type", "Name", "Value"], rows: [...rows] };
  }
  yield blank;
  yield t("Spoofing check: comparing answers from 1.1.1.1, 8.8.8.8 and 9.9.9.9 ...", "info");
  await sleep(400);
  const spoof = r.chance(0.15);
  if (spoof) {
    const other = `${r.int(1, 223)}.${r.int(0, 255)}.${r.int(0, 255)}.${r.int(1, 254)}`;
    yield t(`MISMATCH: 9.9.9.9 answered ${other} for A ${domain} (others: ${a})`, "err");
    yield finding("DNS Enumeration", domain, "high", "Resolver answer mismatch", `Possible DNS spoofing or cache poisoning: ${other} vs ${a}`);
  } else {
    yield t("All resolvers agree. No spoofing indicators.", "ok");
  }
  if (!hasDmarc) yield finding("DNS Enumeration", domain, "medium", "No DMARC record", `_dmarc.${domain} is missing; domain can be spoofed in email`);
  if (records.some((x) => x[2].includes("+all"))) yield finding("DNS Enumeration", domain, "high", "Permissive SPF (+all)", "Any host may send mail as this domain");
};

/* ------------------------------------------------------------------ */
/* 17. ssl / tls auditor                                                */
/* ------------------------------------------------------------------ */

export const ssl: Sim = async function* (args) {
  const host = (args[0] ?? "").toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
  if (!host || !HOSTNAME.test(host)) { yield t("usage: ssl <host>   e.g. ssl example.com", "warn"); return; }
  const r = new Rng(host);
  yield head(`SSL/TLS Auditor — ${host}:443`);
  yield t("Connecting and retrieving certificate chain ...", "info");
  await sleep(350);
  const issuer = r.pick(["Let's Encrypt (R11)", "DigiCert Global G2 TLS RSA SHA256 2020 CA1", "Sectigo RSA Domain Validation Secure Server CA", "Google Trust Services WE1", "Amazon RSA 2048 M02"]);
  const daysLeft = r.int(-5, 360);
  const notAfter = new Date(Date.now() + daysLeft * 864e5).toISOString().slice(0, 10);
  const keyBits = r.pick([2048, 2048, 4096, 256]);
  const keyType = keyBits === 256 ? "ECDSA P-256" : `RSA ${keyBits}`;
  const sigAlg = r.chance(0.08) ? "sha1WithRSAEncryption" : keyBits === 256 ? "ecdsa-with-SHA256" : "sha256WithRSAEncryption";
  yield { kind: "kv", rows: [["Subject", `CN=${host}`], ["Issuer", issuer], ["Key", keyType], ["Signature", sigAlg], ["Valid until", `${notAfter} (${daysLeft} days)`], ["SANs", `${host}, www.${host}`]] };
  yield blank;
  yield t("Negotiating protocol versions ...", "info");
  const protos: [string, boolean][] = [["SSLv3", r.chance(0.04)], ["TLS 1.0", r.chance(0.25)], ["TLS 1.1", r.chance(0.3)], ["TLS 1.2", true], ["TLS 1.3", r.chance(0.8)]];
  for (const [p, on] of protos) {
    await sleep(110);
    yield t(`  ${p.padEnd(8)} ${on ? "enabled" : "disabled"}`, on && (p === "SSLv3" || p.endsWith("1.0") || p.endsWith("1.1")) ? "warn" : on ? "ok" : "dim");
  }
  yield blank;
  yield t("Cipher suites (server preference) ...", "info");
  const ciphers = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"];
  const weak = r.chance(0.3) ? r.pick(["AES128-SHA", "DES-CBC3-SHA", "RC4-SHA", "ECDHE-RSA-AES256-SHA"]) : null;
  for (const c of [...ciphers, ...(weak ? [weak] : [])]) {
    await sleep(80);
    yield t(`  ${c}`, c === weak ? "warn" : "dim");
  }
  const hsts = r.chance(0.65);
  yield blank;
  yield t(`HSTS: ${hsts ? "max-age=31536000; includeSubDomains" : "not set"}`, hsts ? "ok" : "warn");
  let score = 100;
  const issues: [Severity, string, string][] = [];
  if (daysLeft < 0) { score -= 60; issues.push(["critical", "Certificate expired", `Expired on ${notAfter}`]); }
  else if (daysLeft < 21) { score -= 15; issues.push(["medium", "Certificate expires soon", `${daysLeft} days left`]); }
  if (protos[0][1]) { score -= 40; issues.push(["critical", "SSLv3 enabled", "POODLE attack possible"]); }
  if (protos[1][1] || protos[2][1]) { score -= 15; issues.push(["medium", "Legacy TLS 1.0/1.1 enabled", "Deprecated by RFC 8996"]); }
  if (!protos[4][1]) { score -= 5; }
  if (weak) { score -= 15; issues.push(["medium", `Weak cipher ${weak}`, "CBC / 3DES / RC4 suites are vulnerable to known attacks"]); }
  if (sigAlg.startsWith("sha1")) { score -= 25; issues.push(["high", "SHA-1 signed certificate", "Collision attacks are practical"]); }
  if (!hsts) { score -= 8; issues.push(["low", "HSTS missing", "Downgrade to HTTP possible"]); }
  const grade = score >= 95 ? "A+" : score >= 85 ? "A" : score >= 70 ? "B" : score >= 55 ? "C" : score >= 40 ? "D" : "F";
  yield { kind: "bar", label: `Grade ${grade}  (${Math.max(0, score)}/100)`, value: Math.max(0, score), max: 100, tone: score >= 85 ? "ok" : score >= 55 ? "warn" : "err" };
  for (const [sev, title, detail] of issues) yield finding("SSL/TLS Auditor", host, sev, title, detail);
  if (!issues.length) yield t("No issues found.", "ok");
};

/* ------------------------------------------------------------------ */
/* 18. phishing detection                                               */
/* ------------------------------------------------------------------ */

const BRANDS = ["paypal", "google", "microsoft", "apple", "amazon", "netflix", "facebook", "instagram", "bankofamerica", "chase", "wellsfargo", "dhl", "fedex", "ups", "dropbox", "office365", "outlook", "linkedin", "whatsapp", "mtn", "equity", "bk"];
const SUSPICIOUS_TLDS = ["zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "buzz", "icu", "cam", "rest", "monster"];
const SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly"];

function leet(s: string) {
  return s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/\$/g, "s").replace(/vv/g, "w").replace(/rn/g, "m");
}

export const phish: Sim = async function* (args) {
  const raw = args.join(" ").trim();
  if (!raw) { yield t("usage: phish <url>   e.g. phish http://paypa1-secure-login.xyz/verify", "warn"); return; }
  let url: URL;
  try { url = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : `http://${raw}`); } catch { yield t("Could not parse URL.", "err"); return; }
  yield head(`Phishing Detection — ${url.href}`);
  const host = url.hostname.toLowerCase();
  const labels = host.split(".");
  const tld = labels[labels.length - 1];
  const checks: [string, boolean, number, string][] = [];
  const add = (name: string, hit: boolean, weight: number, why: string) => checks.push([name, hit, weight, why]);
  add("IP address as host", IPV4.test(host), 30, "Legitimate services use domain names");
  add("Uses HTTPS", url.protocol === "https:", 0, "");
  add("Plain HTTP", url.protocol === "http:" && !IPV4.test(host) && !/^localhost$/.test(host), 10, "Credentials would travel unencrypted");
  add("'@' in URL", raw.includes("@"), 25, "Everything before @ is ignored by the browser; classic obfuscation");
  add("Punycode (xn--)", host.includes("xn--"), 25, "Internationalised homograph attack");
  add("Excessive subdomains", labels.length >= 5, 15, `${labels.length} labels in hostname`);
  add("Suspicious TLD", SUSPICIOUS_TLDS.includes(tld), 15, `.${tld} is heavily abused for phishing`);
  add("URL shortener", SHORTENERS.includes(host), 15, "Destination is hidden");
  add("Non-standard port", url.port !== "" && !["80", "443"].includes(url.port), 10, `Port ${url.port}`);
  add("Very long URL", url.href.length > 90, 8, `${url.href.length} characters`);
  add("Many hyphens in domain", (host.match(/-/g) ?? []).length >= 2, 10, "Keyword-stuffed domains");
  add("Hex / encoded path", /%[0-9a-f]{2}/i.test(url.pathname + url.search) && (url.href.match(/%/g) ?? []).length > 4, 10, "Heavily URL-encoded path");
  const urgency = /(verify|secure|login|signin|update|confirm|account|suspend|locked|urgent|password|billing|invoice|reset)/i;
  add("Urgency / credential keywords", urgency.test(host + url.pathname + url.search), 15, "Words that pressure the user to act");
  const brandHit = BRANDS.find((b) => {
    const normalized = leet(host);
    const registrable = labels.slice(-2).join(".");
    return normalized.includes(b) && !registrable.startsWith(`${b}.`);
  });
  add("Brand impersonation", !!brandHit, 35, brandHit ? `Looks like '${brandHit}' but the registrable domain is '${labels.slice(-2).join(".")}'` : "");
  add("Leet-speak substitution", leet(host) !== host && !!brandHit, 15, "Digits replacing letters (paypa1, g00gle)");
  add("Data URI / javascript scheme", /^(data|javascript):/i.test(raw), 40, "Executable or inline content masquerading as a link");
  let score = 0;
  for (const [name, hit, weight, why] of checks) {
    await sleep(70);
    if (hit) score += weight;
    yield t(`  ${hit ? "[x]" : "[ ]"} ${name.padEnd(32)} ${hit && why ? why : ""}`, hit && weight > 0 ? (weight >= 25 ? "err" : "warn") : hit ? "ok" : "dim");
  }
  score = Math.min(100, score);
  const verdict = score >= 60 ? "PHISHING" : score >= 30 ? "SUSPICIOUS" : "LIKELY SAFE";
  yield blank;
  yield { kind: "bar", label: `Risk ${score}/100 — ${verdict}`, value: score, max: 100, tone: score >= 60 ? "err" : score >= 30 ? "warn" : "ok" };
  if (score >= 30) yield finding("Phishing Detection", url.href, score >= 60 ? "high" : "medium", `${verdict}: ${host}`, checks.filter((c) => c[1] && c[2] > 0).map((c) => c[0]).join(", "));
};

/* ------------------------------------------------------------------ */
/* 12. hash identification / digest                                     */
/* ------------------------------------------------------------------ */

export const hash: Sim = async function* (args) {
  const v = args.join(" ").trim();
  if (!v) { yield t("usage: hash <value>   identifies a hash; try: hash 5f4dcc3b5aa765d61d8327deb882cf99", "warn"); return; }
  yield head("Hash Identifier");
  const cands: [string, string][] = [];
  const hex = /^[0-9a-f]+$/i.test(v);
  const len = v.length;
  if (v.startsWith("$2a$") || v.startsWith("$2b$") || v.startsWith("$2y$")) cands.push(["bcrypt", `cost ${v.slice(4, 6)}; Blowfish-based, slow by design`]);
  else if (v.startsWith("$argon2")) cands.push(["Argon2", "memory-hard KDF, current best practice"]);
  else if (v.startsWith("$6$")) cands.push(["sha512crypt", "Linux /etc/shadow (glibc)"]);
  else if (v.startsWith("$5$")) cands.push(["sha256crypt", "Linux /etc/shadow (glibc)"]);
  else if (v.startsWith("$1$")) cands.push(["md5crypt", "legacy Unix shadow; weak"]);
  else if (/^\$apr1\$/.test(v)) cands.push(["Apache apr1 MD5", "htpasswd"]);
  else if (/^\{SHA\}/.test(v)) cands.push(["LDAP SHA-1 (base64)", "openldap / htpasswd"]);
  else if (/^[0-9a-f]{32}:[0-9a-f]{32}$/i.test(v)) cands.push(["LM:NTLM pair", "Windows SAM dump"]);
  else if (/^[a-z0-9]+\$[0-9a-f]{32}$/i.test(v)) cands.push(["MD5 with salt", "salt$hash"]);
  else if (/^\*[0-9A-F]{40}$/.test(v)) cands.push(["MySQL 4.1+", "SHA1(SHA1(password))"]);
  else if (hex) {
    if (len === 32) cands.push(["MD5", "128-bit; broken, trivially crackable"], ["NTLM", "Windows password hash (MD4 of UTF-16LE)"], ["MD4", "128-bit"], ["LM", "legacy Windows (if upper-case)"]);
    else if (len === 40) cands.push(["SHA-1", "160-bit; collisions are practical"], ["RIPEMD-160", "160-bit"], ["MySQL5 (without *)", ""]);
    else if (len === 56) cands.push(["SHA-224", ""], ["SHA3-224", ""]);
    else if (len === 64) cands.push(["SHA-256", "256-bit; fast, use a KDF for passwords"], ["SHA3-256", ""], ["BLAKE2s", ""]);
    else if (len === 96) cands.push(["SHA-384", ""], ["SHA3-384", ""]);
    else if (len === 128) cands.push(["SHA-512", "512-bit"], ["SHA3-512", ""], ["Whirlpool", ""], ["BLAKE2b", ""]);
    else if (len === 16) cands.push(["MySQL323", "legacy"], ["CRC-64", ""]);
    else if (len === 8) cands.push(["CRC-32", "checksum, not a hash"], ["Adler-32", ""]);
    else if (len === 13) cands.push(["DES crypt", "traditional Unix"]);
  } else if (/^[A-Za-z0-9+/]+={0,2}$/.test(v) && len % 4 === 0) {
    cands.push(["Base64", "encoding, not a hash"]);
    try { const dec = atob(v); if (/^[\x20-\x7e]+$/.test(dec)) yield t(`  decoded: ${dec}`, "info"); } catch { /* ignore */ }
  } else if (/^[A-Za-z0-9./]{13}$/.test(v)) cands.push(["DES crypt", "traditional Unix"]);
  if (!cands.length) {
    yield t(`No known hash format matches (${len} chars, ${hex ? "hex" : "mixed"}). Computing digests of the input instead:`, "warn");
    yield* digest([v], { buffer: "", findings: [] });
    return;
  }
  yield { kind: "kv", rows: [["Input", v.length > 72 ? v.slice(0, 72) + "…" : v], ["Length", `${len} chars`], ["Charset", hex ? "hex" : "mixed"]] };
  const rows: string[][] = [];
  for (let i = 0; i < cands.length; i++) {
    await sleep(90);
    rows.push([i === 0 ? "most likely" : "possible", cands[i][0], cands[i][1]]);
    yield { kind: "table", cols: ["Confidence", "Algorithm", "Notes"], rows: [...rows] };
  }
  const weak = ["MD5", "SHA-1", "NTLM", "LM", "md5crypt", "DES crypt", "MD4"].includes(cands[0][0]);
  if (weak) yield finding("Malware Analysis Lab", v.slice(0, 16) + "…", "medium", `Weak hash algorithm (${cands[0][0]})`, "Unsalted, fast hashes are crackable with GPU rigs; prefer bcrypt/Argon2");
  const known: Record<string, string> = { "5f4dcc3b5aa765d61d8327deb882cf99": "password", "e10adc3949ba59abbe56e057f20f883e": "123456", "d41d8cd98f00b204e9800998ecf8427e": "(empty string)", "21232f297a57a5a743894a0e4a801fc3": "admin", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8": "password", "7c4a8d09ca3762af61e59520943dc26494f8941b": "123456", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8": "password", "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92": "123456" };
  const crack = known[v.toLowerCase()];
  if (crack) {
    await sleep(300);
    yield t(`Rainbow table hit: ${cands[0][0]}("${crack}")`, "err");
    yield finding("Malware Analysis Lab", v.slice(0, 16) + "…", "high", "Hash cracked via rainbow table", `Plaintext: ${crack}`);
  }
};

async function sub(alg: string, data: string) {
  const buf = await crypto.subtle.digest(alg, new TextEncoder().encode(data));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const digest: Sim = async function* (args) {
  const v = args.join(" ");
  if (!v) { yield t("usage: digest <text>   computes SHA-1 / SHA-256 / SHA-512 locally", "warn"); return; }
  yield head("Digest (Web Crypto, computed in your browser)");
  const rows: [string, string][] = [];
  for (const alg of ["SHA-1", "SHA-256", "SHA-512"]) {
    rows.push([alg, await sub(alg, v)]);
    yield { kind: "kv", rows: [...rows] };
    await sleep(60);
  }
};

/* ------------------------------------------------------------------ */
/* password strength (Web extra)                                        */
/* ------------------------------------------------------------------ */

const COMMON = ["password", "123456", "12345678", "qwerty", "abc123", "letmein", "welcome", "admin", "iloveyou", "monkey", "dragon", "football", "baseball", "master", "sunshine", "princess", "login", "passw0rd", "shadow", "superman", "trustno1", "kigali", "rwanda", "secret"];

export const password: Sim = async function* (args) {
  const pw = args.join(" ");
  if (!pw) { yield t("usage: password <candidate>   (never type a real password you use)", "warn"); return; }
  yield head("Password Strength Analyzer");
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/\d/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  let entropy = pw.length * Math.log2(pool || 1);
  const notes: string[] = [];
  const lower = pw.toLowerCase();
  const common = COMMON.find((c) => lower === c || leet(lower) === c);
  if (common) { entropy = Math.min(entropy, 10); notes.push(`matches common password '${common}'`); }
  else if (COMMON.some((c) => lower.includes(c) && c.length >= 5)) { entropy *= 0.5; notes.push("contains a dictionary word"); }
  if (/(.)\1{2,}/.test(pw)) { entropy *= 0.8; notes.push("repeated characters"); }
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|asdf|zxcv)/i.test(pw)) { entropy *= 0.7; notes.push("keyboard / numeric sequence"); }
  if (/(19|20)\d\d/.test(pw)) { entropy *= 0.85; notes.push("contains a year"); }
  if (pw.length < 8) notes.push("shorter than 8 characters");
  entropy = Math.max(0, Math.round(entropy));
  const guesses = 2 ** entropy;
  const fmt = (sec: number) => sec < 1 ? "instantly" : sec < 60 ? `${sec.toFixed(0)} seconds` : sec < 3600 ? `${(sec / 60).toFixed(0)} minutes` : sec < 86400 ? `${(sec / 3600).toFixed(0)} hours` : sec < 31536000 ? `${(sec / 86400).toFixed(0)} days` : sec < 31536000e3 ? `${(sec / 31536000).toFixed(0)} years` : sec < 31536000e9 ? `${(sec / 31536000e6).toFixed(1)} million years` : "longer than the universe";
  yield { kind: "kv", rows: [["Length", `${pw.length}`], ["Character pool", `${pool}`], ["Entropy", `${entropy} bits`], ["Online attack (1k/s)", fmt(guesses / 2 / 1e3)], ["Offline GPU (10 G/s)", fmt(guesses / 2 / 1e10)], ["Weaknesses", notes.join("; ") || "none detected"]] };
  const score = Math.min(100, Math.round((entropy / 80) * 100));
  const label = score >= 75 ? "STRONG" : score >= 50 ? "GOOD" : score >= 30 ? "WEAK" : "VERY WEAK";
  yield { kind: "bar", label: `${label} (${score}/100)`, value: score, max: 100, tone: score >= 60 ? "ok" : score >= 30 ? "warn" : "err" };
  if (score < 50) yield finding("Password Audit", "*".repeat(Math.min(pw.length, 12)), score < 30 ? "high" : "medium", `${label} password (${entropy} bits)`, notes.join("; ") || "insufficient entropy");
  yield t("Analysed locally; nothing leaves your browser.", "dim");
};

/* ------------------------------------------------------------------ */
/* subnet calculator (Web extra)                                        */
/* ------------------------------------------------------------------ */

export const subnet: Sim = async function* (args) {
  const m = (args[0] ?? "").match(CIDR);
  if (!m || !IPV4.test(m[1]) || Number(m[2]) > 32) { yield t("usage: subnet <cidr>   e.g. subnet 10.0.4.0/22", "warn"); return; }
  const bits = Number(m[2]);
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  const net = (ipToInt(m[1]) & mask) >>> 0;
  const bcast = (net | (~mask >>> 0)) >>> 0;
  const total = 2 ** (32 - bits);
  const usable = bits >= 31 ? total : total - 2;
  const first = bits >= 31 ? net : net + 1;
  const last = bits >= 31 ? bcast : bcast - 1;
  const a = net >>> 24;
  const cls = a < 128 ? "A" : a < 192 ? "B" : a < 224 ? "C" : a < 240 ? "D (multicast)" : "E (reserved)";
  yield head(`Subnet Calculator — ${m[1]}/${bits}`);
  yield { kind: "kv", rows: [["Network", `${intToIp(net)}/${bits}`], ["Netmask", intToIp(mask)], ["Wildcard", intToIp(~mask >>> 0)], ["Broadcast", intToIp(bcast)], ["Host range", `${intToIp(first)} – ${intToIp(last)}`], ["Usable hosts", usable.toLocaleString()], ["Total addresses", total.toLocaleString()], ["Class", cls], ["Scope", isPrivate(intToIp(net)) ? "private (RFC 1918 / loopback)" : "public"], ["Binary mask", intToIp(mask).split(".").map((o) => Number(o).toString(2).padStart(8, "0")).join(".")]] };
};

/* ------------------------------------------------------------------ */
/* 23. geoip                                                            */
/* ------------------------------------------------------------------ */

const GEO = [
  ["Kigali", "Rwanda", "RW", "AS36890 MTN Rwandacell", -1.95, 30.06],
  ["Nairobi", "Kenya", "KE", "AS37100 Safaricom", -1.29, 36.82],
  ["Lagos", "Nigeria", "NG", "AS37148 Globacom", 6.52, 3.38],
  ["Frankfurt", "Germany", "DE", "AS24940 Hetzner Online", 50.11, 8.68],
  ["Amsterdam", "Netherlands", "NL", "AS16509 Amazon.com", 52.37, 4.9],
  ["Moscow", "Russia", "RU", "AS12389 Rostelecom", 55.75, 37.62],
  ["Shenzhen", "China", "CN", "AS4134 Chinanet", 22.54, 114.06],
  ["Ashburn", "United States", "US", "AS14618 Amazon.com", 39.04, -77.49],
  ["São Paulo", "Brazil", "BR", "AS28573 Claro", -23.55, -46.63],
  ["Singapore", "Singapore", "SG", "AS13335 Cloudflare", 1.35, 103.82],
  ["Hanoi", "Vietnam", "VN", "AS45899 VNPT", 21.03, 105.85],
  ["Mumbai", "India", "IN", "AS55836 Reliance Jio", 19.08, 72.88],
] as const;

export const geoip: Sim = async function* (args) {
  const ip = args[0];
  if (!ip || !IPV4.test(ip)) { yield t("usage: geoip <ipv4>   e.g. geoip 185.220.101.4", "warn"); return; }
  yield head(`GeoIP Threat Mapping — ${ip}`);
  if (isPrivate(ip)) { yield t("Private / loopback address: not routable, no geolocation available.", "warn"); return; }
  const r = new Rng(ip);
  await sleep(300);
  const g = r.pick(GEO);
  const abuse = r.int(0, 100);
  const tags = r.shuffle(["tor-exit", "ssh-bruteforce", "web-scanner", "botnet-c2", "spam", "proxy", "clean"]).slice(0, abuse > 50 ? r.int(1, 3) : abuse > 20 ? 1 : 0);
  yield { kind: "kv", rows: [["Location", `${g[0]}, ${g[1]} (${g[2]})`], ["Coordinates", `${g[4]}, ${g[5]}`], ["ASN", g[3]], ["Reverse DNS", r.chance(0.6) ? `${ip.split(".").reverse().join("-")}.${r.pick(["static.", "dyn.", "cust."])}${g[3].split(" ")[1].toLowerCase()}.net` : "(none)"], ["Abuse confidence", `${abuse}%`], ["Reports (90d)", `${abuse > 50 ? r.int(40, 900) : abuse > 20 ? r.int(1, 40) : 0}`], ["Tags", tags.length ? tags.join(", ") : "clean"]] };
  const lat = Math.round(((90 - g[4]) / 180) * 9);
  const lon = Math.round(((g[5] + 180) / 360) * 39);
  const map = Array.from({ length: 10 }, (_, y) => Array.from({ length: 40 }, (_, x) => (x === lon && y === lat ? "◉" : (x + y) % 7 === 0 ? "·" : " ")).join(""));
  for (const row of map) yield t(`  ${row}`, "dim");
  yield { kind: "bar", label: `Threat level ${abuse}/100`, value: abuse, max: 100, tone: abuse > 50 ? "err" : abuse > 20 ? "warn" : "ok" };
  if (abuse > 50) yield finding("GeoIP Threat Mapping", ip, abuse > 80 ? "critical" : "high", `Known malicious source (${tags.join(", ")})`, `${g[0]}, ${g[1]} — ${g[3]} — abuse confidence ${abuse}%`);
};

/* ------------------------------------------------------------------ */
/* 5. auth log analyzer                                                 */
/* ------------------------------------------------------------------ */

export const SAMPLE_AUTH_LOG = `Dec 21 03:14:07 web01 sshd[2140]: Failed password for invalid user admin from 185.220.101.4 port 51322 ssh2
Dec 21 03:14:09 web01 sshd[2140]: Failed password for invalid user admin from 185.220.101.4 port 51322 ssh2
Dec 21 03:14:12 web01 sshd[2142]: Failed password for root from 185.220.101.4 port 51330 ssh2
Dec 21 03:14:15 web01 sshd[2144]: Failed password for root from 185.220.101.4 port 51338 ssh2
Dec 21 03:14:18 web01 sshd[2146]: Failed password for invalid user oracle from 185.220.101.4 port 51342 ssh2
Dec 21 03:14:21 web01 sshd[2148]: Failed password for invalid user postgres from 185.220.101.4 port 51350 ssh2
Dec 21 03:14:24 web01 sshd[2150]: Failed password for root from 185.220.101.4 port 51358 ssh2
Dec 21 07:02:41 web01 sshd[2301]: Accepted publickey for deploy from 10.0.0.12 port 40122 ssh2: ED25519 SHA256:k2m1
Dec 21 09:41:03 web01 sshd[2410]: Failed password for elvin from 196.12.145.9 port 60011 ssh2
Dec 21 09:41:20 web01 sshd[2410]: Accepted password for elvin from 196.12.145.9 port 60011 ssh2
Dec 21 11:17:55 web01 sudo:    elvin : TTY=pts/0 ; PWD=/home/elvin ; USER=root ; COMMAND=/usr/bin/apt update
Dec 21 13:05:10 web01 sshd[2588]: Failed password for root from 45.155.205.233 port 33012 ssh2
Dec 21 13:05:13 web01 sshd[2590]: Failed password for root from 45.155.205.233 port 33020 ssh2
Dec 21 13:05:16 web01 sshd[2592]: Failed password for root from 45.155.205.233 port 33028 ssh2
Dec 21 13:05:19 web01 sshd[2594]: Failed password for invalid user ubuntu from 45.155.205.233 port 33036 ssh2
Dec 21 13:05:22 web01 sshd[2596]: Failed password for invalid user test from 45.155.205.233 port 33044 ssh2
Dec 21 13:05:25 web01 sshd[2598]: Failed password for invalid user guest from 45.155.205.233 port 33052 ssh2
Dec 21 13:05:31 web01 sshd[2600]: Accepted password for root from 45.155.205.233 port 33060 ssh2
Dec 21 13:05:40 web01 sshd[2600]: pam_unix(sshd:session): session opened for user root by (uid=0)
Dec 21 16:22:08 web01 sshd[2711]: Failed password for invalid user pi from 103.21.244.17 port 44410 ssh2
Dec 21 18:00:01 web01 CRON[2802]: pam_unix(cron:session): session opened for user root by (uid=0)`;

export const authlog: Sim = async function* (args, ctx) {
  const useBuffer = ctx.buffer.trim().length > 0 && args[0] !== "sample";
  const text = useBuffer ? ctx.buffer : SAMPLE_AUTH_LOG;
  yield head(`Auth Log Analyzer — ${useBuffer ? "input buffer" : "sample auth.log"}`);
  if (!useBuffer) yield t("Tip: paste your own auth.log into the Input buffer panel and run `authlog` again.", "dim");
  const failed: Record<string, { user: string; ts: string }[]> = {};
  const accepted: { ts: string; user: string; ip: string; method: string }[] = [];
  let lines = 0;
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    lines++;
    let m = line.match(/(\w+\s+\d+\s+[\d:]+).*Failed password for (?:invalid user )?(\S+) from (\S+)/);
    if (m) { (failed[m[3]] ??= []).push({ user: m[2], ts: m[1] }); continue; }
    m = line.match(/(\w+\s+\d+\s+[\d:]+).*Accepted (\w+) for (\S+) from (\S+)/);
    if (m) accepted.push({ ts: m[1], user: m[3], ip: m[4], method: m[2] });
  }
  await sleep(250);
  const failedTotal = Object.values(failed).reduce((a, b) => a + b.length, 0);
  yield { kind: "kv", rows: [["Lines parsed", String(lines)], ["Failed logins", String(failedTotal)], ["Accepted logins", String(accepted.length)], ["Distinct attacker IPs", String(Object.keys(failed).length)]] };
  if (!lines) { yield t("Nothing to analyse.", "warn"); return; }
  yield blank;
  yield t("Failed attempts by source:", "info");
  const rows = Object.entries(failed).sort((a, b) => b[1].length - a[1].length).map(([ip, v]) => [ip, String(v.length), [...new Set(v.map((x) => x.user))].join(", "), `${v[0].ts} → ${v[v.length - 1].ts}`]);
  yield { kind: "table", cols: ["Source IP", "Failures", "Usernames tried", "Window"], rows };
  yield blank;
  yield t("Threat intelligence lookup (simulated VirusTotal / AbuseIPDB) ...", "info");
  for (const [ip, v] of Object.entries(failed)) {
    await sleep(160);
    const r = new Rng(ip);
    const malicious = v.length >= 5 ? r.int(6, 40) : r.int(0, 5);
    yield t(`  ${ip.padEnd(16)} ${malicious}/92 engines flag malicious${isPrivate(ip) ? " (private range: internal source)" : ""}`, malicious > 5 ? "err" : malicious > 0 ? "warn" : "ok");
    if (v.length >= 5) yield finding("Auth Log Analyzer", ip, "high", `Brute-force: ${v.length} failed logins`, `Usernames: ${[...new Set(v.map((x) => x.user))].join(", ")}`);
    const compromise = accepted.find((a) => a.ip === ip && a.method === "password" && v.length >= 3);
    if (compromise) yield finding("Auth Log Analyzer", ip, "critical", `Successful login after brute-force (${compromise.user})`, `Accepted password for ${compromise.user} at ${compromise.ts} following ${v.length} failures — treat host as compromised`);
  }
  const rootPw = accepted.filter((a) => a.user === "root" && a.method === "password");
  if (rootPw.length) yield finding("Auth Log Analyzer", rootPw[0].ip, "high", "Root password login permitted", "Set PermitRootLogin prohibit-password and use keys");
  yield blank;
  yield t("Recommendations: enable fail2ban, disable PasswordAuthentication, restrict sshd to a VPN or bastion.", "dim");
};

/* ------------------------------------------------------------------ */
/* 7. firewall auditor                                                  */
/* ------------------------------------------------------------------ */

export const SAMPLE_FIREWALL = `*filter
:INPUT ACCEPT [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p tcp --dport 443 -j ACCEPT
-A INPUT -p tcp --dport 3306 -j ACCEPT
-A INPUT -p tcp --dport 6379 -j ACCEPT
-A INPUT -p tcp --dport 23 -j ACCEPT
-A INPUT -p tcp -s 10.0.0.0/8 --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
-A INPUT -p udp --dport 53 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
COMMIT`;

export const firewall: Sim = async function* (args, ctx) {
  const useBuffer = ctx.buffer.trim().length > 0 && args[0] !== "sample";
  const text = useBuffer ? ctx.buffer : SAMPLE_FIREWALL;
  yield head(`Firewall Rule Auditor — ${useBuffer ? "input buffer" : "sample iptables-save"}`);
  if (!useBuffer) yield t("Tip: paste `iptables-save` output into the Input buffer and run `firewall` again.", "dim");
  const policies: Record<string, string> = {};
  const rules: { line: string; chain: string; proto: string; port: string; src: string; target: string; idx: number }[] = [];
  let i = 0;
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    i++;
    const pol = line.match(/^:(\w+)\s+(ACCEPT|DROP|REJECT)/);
    if (pol) { policies[pol[1]] = pol[2]; continue; }
    const m = line.match(/^-A\s+(\w+)(.*)-j\s+(\w+)/);
    if (!m) continue;
    const opts = m[2];
    rules.push({ line, idx: i, chain: m[1], proto: opts.match(/-p\s+(\w+)/)?.[1] ?? "all", port: opts.match(/--dport\s+(\S+)/)?.[1] ?? "any", src: opts.match(/-s\s+(\S+)/)?.[1] ?? "0.0.0.0/0", target: m[3] });
  }
  await sleep(200);
  yield { kind: "kv", rows: [["Rules parsed", String(rules.length)], ["Chains with policies", Object.entries(policies).map(([k, v]) => `${k}:${v}`).join("  ") || "none"]] };
  if (!rules.length && !Object.keys(policies).length) { yield t("No iptables rules recognised. Expected `-A CHAIN ... -j TARGET` lines.", "warn"); return; }
  yield blank;
  let issues = 0;
  const seen = new Map<string, number>();
  for (const r of rules) {
    await sleep(90);
    const key = `${r.chain}|${r.proto}|${r.port}|${r.src}|${r.target}`;
    const problems: [Severity, string][] = [];
    if (seen.has(key)) problems.push(["low", `duplicate of line ${seen.get(key)} (shadowed, never matches)`]);
    seen.set(key, r.idx);
    const port = Number(r.port);
    if (r.chain === "INPUT" && r.target === "ACCEPT" && r.src === "0.0.0.0/0") {
      if (RISKY_PORTS[port]) problems.push([RISKY_PORTS[port][0], `${RISKY_PORTS[port][1]} — open to the world`]);
      if (r.port === "any" && r.proto === "all" && !/-i lo|--state/.test(r.line)) problems.push(["critical", "accepts everything from everywhere"]);
    }
    if (r.chain === "INPUT" && port === 22 && r.src === "0.0.0.0/0" && rules.some((o) => o !== r && o.port === "22" && o.src !== "0.0.0.0/0")) problems.push(["medium", "SSH open to any source although a restricted SSH rule exists"]);
    issues += problems.length;
    yield t(`  ${String(r.idx).padStart(3)}  ${r.line}`, problems.length ? (problems.some((p) => p[0] === "critical" || p[0] === "high") ? "err" : "warn") : "dim");
    for (const [sev, msg] of problems) {
      yield t(`        ↳ ${sev.toUpperCase()}: ${msg}`, sev === "low" ? "warn" : "err");
      yield finding("Firewall Rule Auditor", `line ${r.idx}`, sev, msg, r.line);
    }
  }
  for (const chain of ["INPUT", "FORWARD"]) {
    if (policies[chain] === "ACCEPT") {
      issues++;
      yield t(`  policy ${chain} ACCEPT — default-allow; anything not explicitly dropped gets in`, "err");
      yield finding("Firewall Rule Auditor", `:${chain}`, "high", `Default policy ${chain} ACCEPT`, `Set ':${chain} DROP' and allow only what is needed`);
    }
  }
  yield blank;
  yield t(issues ? `${issues} issue(s) found. Suggested baseline: default DROP, allow lo + ESTABLISHED, allow 22 from management subnet only, allow 80/443.` : "No issues found. Policy looks tight.", issues ? "warn" : "ok");
};

/* ------------------------------------------------------------------ */
/* registry                                                              */
/* ------------------------------------------------------------------ */

export interface CommandSpec {
  name: string;
  usage: string;
  blurb: string;
  run: Sim;
  module?: number;
}

export const COMMANDS: CommandSpec[] = [
  { name: "scan", usage: "scan <ip|host|cidr>", blurb: "Port + service scan with vulnerability score", run: scan, module: 4 },
  { name: "devices", usage: "devices <cidr>", blurb: "ARP sweep: IPs, MACs, vendors", run: devices, module: 26 },
  { name: "dns", usage: "dns <domain>", blurb: "Record enumeration + spoofing check", run: dns, module: 6 },
  { name: "ssl", usage: "ssl <host>", blurb: "Certificate, protocol and cipher audit", run: ssl, module: 17 },
  { name: "phish", usage: "phish <url>", blurb: "Heuristic phishing URL analysis", run: phish, module: 18 },
  { name: "hash", usage: "hash <value>", blurb: "Identify hash type, rainbow-table check", run: hash, module: 12 },
  { name: "digest", usage: "digest <text>", blurb: "SHA-1/256/512 of text (Web Crypto)", run: digest },
  { name: "password", usage: "password <candidate>", blurb: "Entropy and crack-time estimate", run: password },
  { name: "subnet", usage: "subnet <cidr>", blurb: "IPv4 subnet calculator", run: subnet },
  { name: "geoip", usage: "geoip <ipv4>", blurb: "Geolocation + threat reputation", run: geoip, module: 23 },
  { name: "authlog", usage: "authlog [sample]", blurb: "Brute-force detection in auth.log", run: authlog, module: 5 },
  { name: "firewall", usage: "firewall [sample]", blurb: "iptables rule audit", run: firewall, module: 7 },
  { name: "zeroday", usage: "zeroday <host>", blurb: "Service version risk prediction", run: zeroday, module: 27 },
];

export const findCommand = (name: string) => COMMANDS.find((c) => c.name === name);
export type { SimContext };
