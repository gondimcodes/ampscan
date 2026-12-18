(() => {
  const CLI_MODES = {
    single: {
      cmd: "sudo ampscan scan single 198.51.100.10 --timeout 2",
      note: "Zero-DB mode: tests all 27 default DDoS amplification & botnet ports against a single IPv4/IPv6 target with no database or credentials."
    },
    cidr: {
      cmd: 'sudo ampscan scan run --prefix "198.51.100.0/24" --concurrency 512 --check-php',
      note: "Zero-DB CIDR sweep: scans an entire IPv4/IPv6 subnet across 27 default ports plus passive HTTP/HTTPS PHP RCE checks (80/443)."
    },
    vhost: {
      cmd: "sudo ampscan scan single 104.21.76.221 --check-php --http-host www.example.com",
      note: "CDN & Reverse Proxy routing: injects custom HTTP Host header and TLS SNI while validating upstream PHP versions passively via HEAD /."
    },
    tui: {
      cmd: 'export AMPSCAN_DB_KEY="<32+ char secret>" && sudo -E ampscan tui --db-path /opt/ampscan/ampscan.db -c 1024 -t 2 --pdf',
      note: "Persistent encrypted workflow: unlocks SQLCipher AES-256 DB, enforces Argon2id authentication, launches the Ratatui TUI, and generates an executive PDF."
    }
  };

  const TUI_VIEWS = {
    dashboard: {
      title: "1. Dashboard ([Tab] View 1)",
      desc: "Live scan gauge, Vulnerable / Open-Protected / No-PHP / Closed counts, scan duration, parameters, and real-time probe activity stream.",
      img: "assets/tui_dashboard.png",
      alt: "AmpScan TUI Dashboard screen"
    },
    results: {
      title: "2. Results Viewer ([Tab] View 2)",
      desc: "Split-screen inspector showing Vulnerable, Open/Protected, and Open (No PHP) findings alongside per-port statistics with smooth scrolling.",
      img: "assets/tui_results.png",
      alt: "AmpScan TUI Results Viewer screen"
    },
    cidr: {
      title: "3. CIDR Scan ([Tab] View 3)",
      desc: "Registered IPv4 and IPv6 network subnets stored in the encrypted SQLCipher database with active status and descriptions.",
      img: "assets/tui_cidr_scan.png",
      alt: "AmpScan TUI CIDR Scan screen"
    },
    target: {
      title: "4. Target Scan ([Tab] View 4)",
      desc: "Ad-hoc single IP or CIDR prefix scanner with live green/red input validation directly inside the terminal UI.",
      img: "assets/tui_target_scan.png",
      alt: "AmpScan TUI Target Scan screen"
    },
    ports: {
      title: "5. Port Database ([Tab] View 5)",
      desc: "27 default DDoS amplification & botnet signatures plus dynamically synchronized 80/443 HTTP/HTTPS passive PHP RCE probes.",
      img: "assets/tui_port_database.png",
      alt: "AmpScan TUI Port Database screen"
    },
    settings: {
      title: "6. Settings ([Tab] View 6)",
      desc: "Live tuning for Max Concurrency (1..10000), Probe Timeout (1..60s), UDP Retries (0..10), and PHP RCE Audit toggle.",
      img: "assets/tui_settings.png",
      alt: "AmpScan TUI Settings screen"
    },
    cli: {
      title: "7. CLI Table & Report Output",
      desc: "Terminal-width-aware dynamic tables (comfy-table) and automated executive PDF report generation.",
      img: "assets/ampscan_report_cli.png",
      alt: "AmpScan CLI scan run and PDF generation output"
    }
  };

  const VECTORS = [
    { port: 17, proto: "udp", name: "QOTD", baf: "~140x", desc: "Quote of the Day legacy responder abused for UDP amplification.", cmd: "printf '\\r' | nc -u -w 3 <IP> 17 | xxd" },
    { port: 19, proto: "udp", name: "CHARGEN", baf: "~358x", desc: "Character Generator stream responder used in high-volume reflection.", cmd: "printf '\\r' | nc -u -w 3 <IP> 19 | xxd" },
    { port: 53, proto: "udp", name: "DNS", baf: "~54x", desc: "Open recursive DNS resolvers amplifying ANY/TXT responses (RA=0 classified Open/Protected).", cmd: "dig +noall +comments +answer -t A google.com @<IP>" },
    { port: 69, proto: "udp", name: "TFTP", baf: "~60x", desc: "Exposed Trivial File Transfer servers responding from ephemeral source ports.", cmd: "curl -v -m 3 tftp://<IP>/a.pdf -o /dev/null" },
    { port: 111, proto: "udp", name: "RPC", baf: "~28x", desc: "RPC Portmapper service enumeration and UDP reflection.", cmd: "printf '\\x00\\x00\\x00\\x01...' | nc -u -w 3 <IP> 111 | xxd" },
    { port: 123, proto: "udp", name: "NTP", baf: "~556x", desc: "Mode 6/7 monlist/readvar queries; explicit E=1 refusal is classified Open/Protected.", cmd: "printf '\\x16\\x02\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00' | nc -u -w 3 <IP> 123 | xxd" },
    { port: 137, proto: "udp", name: "NETBIOS", baf: "~4x", desc: "NetBIOS Name Service exposure leaking host details and amplifying queries.", cmd: "printf '\\x00\\x01\\x00\\x00\\x00\\x01...' | nc -u -w 3 <IP> 137 | xxd" },
    { port: 161, proto: "udp", name: "SNMP", baf: "~6.3x", desc: "SNMPv2c public community GetBulkRequest responder.", cmd: "printf '\\x30\\x29\\x02\\x01\\x01...' | nc -u -w 3 <IP> 161 | xxd" },
    { port: 177, proto: "udp", name: "XDMCP", baf: "~7x", desc: "X Display Manager Control Protocol responding to Query packets.", cmd: "printf '\\x00\\x01\\x00\\x02\\x00\\x01\\x00' | nc -u -w 3 <IP> 177 | xxd" },
    { port: 389, proto: "udp", name: "LDAP", baf: "~70x", desc: "Connectionless LDAP (CLDAP) directory responder used for high-BAF attacks.", cmd: "printf '\\x30\\x25\\x02\\x01\\x01...' | nc -u -w 3 <IP> 389 | xxd" },
    { port: 427, proto: "udp", name: "SLP", baf: "~2200x", desc: "Service Location Protocol directory agents amplifying service requests.", cmd: "printf '\\x02\\x01\\x00\\x00\\x36\\x20...' | nc -u -w 3 <IP> 427 | xxd" },
    { port: 520, proto: "udp", name: "RIPv1", baf: "~30x", desc: "Legacy Routing Information Protocol v1 routing table reflection.", cmd: "printf '\\x01\\x01\\x00\\x00...' | nc -u -w 3 <IP> 520 | xxd" },
    { port: 523, proto: "udp", name: "DB2", baf: "Info / Amp", desc: "IBM DB2 Discovery Service responding to DB2GETADDR queries.", cmd: "printf 'DB2GETADDR\\x00SQL08020\\x00' | nc -u -w 3 <IP> 523 | xxd" },
    { port: 1434, proto: "udp", name: "MSSQL", baf: "~432x", desc: "Microsoft SQL Server Resolution Service (SQL Browser) CLNT_BCAST_EX responder.", cmd: "printf '\\x02' | nc -u -w 3 <IP> 1434 | xxd" },
    { port: 1900, proto: "udp", name: "SSDP", baf: "~30x", desc: "UPnP Simple Service Discovery Protocol (HTTP/1.x 200 OK validated, echoes rejected).", cmd: "printf 'M-SEARCH * HTTP/1.1\\r\\n...' | nc -u -w 3 <IP> 1900" },
    { port: 3283, proto: "udp", name: "ARMS", baf: "~35.5x", desc: "Apple Remote Management Service (ARD) reflection vector.", cmd: "printf '\\x00\\x14\\x00\\x01\\x03' | nc -u -w 3 <IP> 3283 | xxd" },
    { port: 3389, proto: "udp", name: "MS-RDPEUDP", baf: "~85.9x", desc: "Microsoft RDP over UDP extension reflection/amplification vector.", cmd: "printf '\\x00\\x00\\x00\\x00\\x01\\x00\\x01\\x00\\x12\\x34\\x56\\x78\\xb0\\x04\\xb0\\x04' | nc -u -w 3 <IP> 3389 | xxd" },
    { port: 3478, proto: "udp", name: "STUN", baf: "~4x - 6x", desc: "STUN/UDP Binding Request responder (Binding Error classified Open/Protected).", cmd: "printf '\\x00\\x01\\x00\\x00\\x21\\x12\\xa4\\x42...' | nc -u -w 3 <IP> 3478 | xxd" },
    { port: 3702, proto: "udp", name: "WS-DISCOVERY", baf: "~153x", desc: "SOAP/XML Web Services Dynamic Discovery amplification.", cmd: "printf '<:/>\\n' | nc -u -w 3 <IP> 3702 | xxd" },
    { port: 5060, proto: "udp", name: "SIP", baf: "2x - 30x", desc: "SIP/UDP OPTIONS & INVITE retransmission amplification (BAF >= 1.5x threshold).", cmd: "printf 'OPTIONS sip:ping@target SIP/2.0\\r\\n...' | nc -u -w 3 <IP> 5060" },
    { port: 5353, proto: "udp", name: "mDNS", baf: "~4.7x", desc: "Multicast DNS service responder exposed on unicast interfaces.", cmd: "dig +noall +comments +answer +norecurse +noedns -p 5353 @<IP> -t PTR _services._dns-sd._udp.local" },
    { port: 5683, proto: "udp", name: "CoAP", baf: "~34x", desc: "Constrained Application Protocol IoT resource discovery reflector.", cmd: "printf '\\x40\\x01\\x7d\\x70...' | nc -u -w 3 <IP> 5683 | xxd" },
    { port: 10001, proto: "udp", name: "UBNT", baf: "~30x", desc: "Ubiquiti Discovery Protocol exposed device responder.", cmd: "printf '\\x01\\x00\\x00\\x00' | nc -u -w 3 <IP> 10001 | xxd" },
    { port: 11211, proto: "udp", name: "MEMCACHED", baf: "~51000x", desc: "Unprotected UDP Memcached stats/slab responder.", cmd: "printf '\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x00stats\\n' | nc -u -w 3 <IP> 11211" },
    { port: 37810, proto: "udp", name: "DVR-DHCPDiscover", baf: "~25x", desc: "Exposed camera/DVR discovery responder.", cmd: "printf '\\xff' | nc -u -w 3 <IP> 37810 | xxd" },
    { port: 4145, proto: "tcp", name: "MT4145", baf: "SOCKS4/5", desc: "MikroTik open SOCKS4/5 proxy daemon on TCP/4145.", cmd: "nc -w 3 <IP> 4145" },
    { port: 5678, proto: "tcp", name: "MT5678", baf: "Meris SOCKS", desc: "Active SOCKS4/5 daemon on TCP/5678 indicating likely Meris botnet infection.", cmd: "nc -w 3 <IP> 5678" },
    { port: 80, proto: "web", name: "HTTP (--check-php)", baf: "Passive PHP", desc: "Non-intrusive HEAD / banner check for PHP2Shell (CVE-2026-109618/19) & phpAfterShell (CVE-2026-126714).", cmd: "curl -I -m 3 -H 'Host: <HOST>' http://<IP>/" },
    { port: 443, proto: "web", name: "HTTPS (--check-php)", baf: "Passive PHP", desc: "Non-intrusive TLS SNI + HEAD / banner check against patched thresholds (8.2.36 / 8.3.37 / 8.4.28 / 8.5.13).", cmd: "curl -Ik -m 3 --resolve <HOST>:443:<IP> https://<HOST>/" }
  ];

  // CLI mode switcher
  const cmdEl = document.getElementById("cli-command");
  const noteEl = document.getElementById("cli-note");
  const copyBtn = document.getElementById("copy-cli-btn");
  let currentMode = "single";

  document.querySelectorAll(".mode-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentMode = btn.dataset.mode;
      document.querySelectorAll(".mode-tab").forEach((b) => b.classList.toggle("active", b === btn));
      cmdEl.textContent = CLI_MODES[currentMode].cmd;
      noteEl.textContent = CLI_MODES[currentMode].note;
      copyBtn.textContent = "Copy";
    });
  });

  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(CLI_MODES[currentMode].cmd);
        copyBtn.textContent = "Copied!";
        setTimeout(() => { copyBtn.textContent = "Copy"; }, 1800);
      } catch {
        copyBtn.textContent = "Select text";
      }
    });
  }

  // TUI screenshot tour
  const tuiTitle = document.getElementById("tui-title");
  const tuiDesc = document.getElementById("tui-desc");
  const tuiImg = document.getElementById("tui-image");

  document.querySelectorAll(".tui-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const view = TUI_VIEWS[btn.dataset.view];
      if (!view) return;
      document.querySelectorAll(".tui-tab").forEach((b) => b.classList.toggle("active", b === btn));
      tuiTitle.textContent = view.title;
      tuiDesc.textContent = view.desc;
      tuiImg.src = view.img;
      tuiImg.alt = view.alt;
    });
  });

  // Vectors table filter & search
  const tbody = document.getElementById("vectors-tbody");
  const searchInput = document.getElementById("vector-search");
  const countEl = document.getElementById("vectors-count");
  let activeProto = "all";

  function renderVectors() {
    const q = (searchInput ? searchInput.value : "").trim().toLowerCase();
    const filtered = VECTORS.filter((v) => {
      if (activeProto !== "all" && v.proto !== activeProto) return false;
      if (!q) return true;
      return (
        String(v.port).includes(q) ||
        v.name.toLowerCase().includes(q) ||
        v.desc.toLowerCase().includes(q) ||
        v.proto.includes(q)
      );
    });

    tbody.replaceChildren();
    for (const v of filtered) {
      const tr = document.createElement("tr");

      const tdPort = document.createElement("td");
      tdPort.className = "mono";
      tdPort.textContent = String(v.port);

      const tdProto = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `proto-badge proto-${v.proto}`;
      badge.textContent = v.proto === "web" ? "tcp/web" : v.proto;
      tdProto.appendChild(badge);

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = v.name;
      tdName.appendChild(strong);

      const tdBaf = document.createElement("td");
      tdBaf.className = "baf-text";
      tdBaf.textContent = v.baf;

      const tdDesc = document.createElement("td");
      tdDesc.textContent = v.desc;

      const tdCmd = document.createElement("td");
      const code = document.createElement("code");
      code.textContent = v.cmd;
      tdCmd.appendChild(code);

      tr.append(tdPort, tdProto, tdName, tdBaf, tdDesc, tdCmd);
      tbody.appendChild(tr);
    }

    if (countEl) {
      countEl.textContent = `${filtered.length} of ${VECTORS.length} probes shown`;
    }
  }

  document.querySelectorAll(".pill[data-proto]").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeProto = btn.dataset.proto;
      document.querySelectorAll(".pill[data-proto]").forEach((b) => b.classList.toggle("active", b === btn));
      renderVectors();
    });
  });

  if (searchInput) {
    searchInput.addEventListener("input", renderVectors);
  }

  renderVectors();
})();
