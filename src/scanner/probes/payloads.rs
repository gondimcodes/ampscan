//! Packet payload builders for network probes
//!
//! Generates protocol-specific binary request datagrams for amplification services.

use rand::Rng;

/// Fallback SLPv2 SrvRqst payload matching `DEFAULT_PORTS` when no DB payload is provided.
const DEFAULT_SLP_PAYLOAD: &[u8] = &[
    0x02, 0x01, 0x00, 0x00, 0x36, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x65, 0x6e,
    0x00, 0x00, 0x00, 0x15, 0x73, 0x65, 0x72, 0x76, 0x69, 0x63, 0x65, 0x3a, 0x73, 0x65, 0x72, 0x76,
    0x69, 0x63, 0x65, 0x2d, 0x61, 0x67, 0x65, 0x6e, 0x74, 0x00, 0x07, 0x64, 0x65, 0x66, 0x61, 0x75,
    0x6c, 0x74, 0x00, 0x00, 0x00, 0x00,
];

/// Fallback CoAP GET `/.well-known/core` payload matching `DEFAULT_PORTS`.
const DEFAULT_COAP_PAYLOAD: &[u8] = &[
    0x40, 0x01, 0x7d, 0x70, 0xbb, 0x2e, 0x77, 0x65, 0x6c, 0x6c, 0x2d, 0x6b, 0x6e, 0x6f, 0x77, 0x6e,
    0x04, 0x63, 0x6f, 0x72, 0x65,
];

/// Build the probe payload for a given probe_type.
/// For "udp_payload" type, returns the raw bytes from the database.
/// For specific types (dns, snmp, etc.), constructs the protocol packet in code.
pub fn build_payload(probe_type: &str, db_payload: Option<&[u8]>) -> Vec<u8> {
    match probe_type {
        "dns" => build_dns_payload(),
        "mdns" => build_mdns_payload(),
        "snmp" => build_snmp_payload(),
        "ntp" => build_ntp_payload(),
        "ssdp" => build_ssdp_payload(),
        "tftp" => build_tftp_payload(),
        "netbios" => build_netbios_payload(),
        "rpc" => build_rpc_payload(),
        "ldap" => build_ldap_payload(),
        "memcached" => build_memcached_payload(),
        "ripv1" => build_ripv1_payload(),
        "sip" => build_sip_payload(),
        "rdpeudp" => build_rdpeudp_payload(),
        "stun" => build_stun_payload(),
        "mssql" => build_mssql_payload(),
        "xdmcp" => build_xdmcp_payload(),
        "db2" => build_db2_payload(),
        "slp" => db_payload
            .filter(|p| !p.is_empty())
            .unwrap_or(DEFAULT_SLP_PAYLOAD)
            .to_vec(),
        "coap" => db_payload
            .filter(|p| !p.is_empty())
            .unwrap_or(DEFAULT_COAP_PAYLOAD)
            .to_vec(),
        "udp_payload" => db_payload.unwrap_or(&[]).to_vec(),
        _ => db_payload.unwrap_or(&[]).to_vec(),
    }
}

// ── SIP (5060/udp) ──────────────────────────────────────────────────────
// Compact RFC 3261 §7.3.3 SIP OPTIONS ping probe (199 bytes)
pub fn build_sip_payload() -> Vec<u8> {
    b"OPTIONS sip:ping@target SIP/2.0\r\n\
      v: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-1\r\n\
      f: <sip:a@a>;tag=1\r\n\
      t: <sip:ping@target>\r\n\
      i: 1@a\r\n\
      CSeq: 1 OPTIONS\r\n\
      Max-Forwards: 70\r\n\
      Accept: application/sdp\r\n\
      l: 0\r\n\
      \r\n"
        .to_vec()
}

// ── MS-RDPEUDP (3389/udp) ───────────────────────────────────────────────
// MS-RDPEUDP SYN Datagram (RDPUDP_FLAG_SYN 0x0001 + snSourcePackets + uUpStreamMtu)
// Specification: [MS-RDPEUDP] 2.2.2.1 RDPUDP_FEC_HEADER & 2.2.2.2 RDPUDP_SYNDATA_PAYLOAD
pub fn build_rdpeudp_payload() -> Vec<u8> {
    vec![
        // RDPUDP_FEC_HEADER (8 bytes)
        0x00, 0x00, 0x00, 0x00, // snSourceAck: 0
        0x01, 0x00, // uReceiveWindowSize: 256
        0x01, 0x00, // uFlags: RDPUDP_FLAG_SYN (0x0001) in LE / network order
        // RDPUDP_SYNDATA_PAYLOAD (8 bytes)
        0x12, 0x34, 0x56, 0x78, // snInitialSequenceNumber: 0x12345678
        0xB0, 0x04, // uUpStreamMtu: 1200 (0x04B0)
        0xB0, 0x04, // uDownStreamMtu: 1200 (0x04B0)
    ]
}

// ── RIPv1 (520/udp) ─────────────────────────────────────────────────────
// RIPv1 Request for Full Routing Table (Command=1, Version=1, Metric=16)
pub fn build_ripv1_payload() -> Vec<u8> {
    vec![
        0x01, 0x01, 0x00, 0x00, // Command: Request (1), Version: RIPv1 (1), Must Be Zero (0)
        0x00, 0x00, // Address Family Identifier: Unspecified (0)
        0x00, 0x00, // Route Tag / Must Be Zero
        0x00, 0x00, 0x00, 0x00, // IP Address: 0.0.0.0
        0x00, 0x00, 0x00, 0x00, // Subnet Mask: 0.0.0.0
        0x00, 0x00, 0x00, 0x00, // Next Hop: 0.0.0.0
        0x00, 0x00, 0x00, 0x10, // Metric: 16 (Infinity - Request Full Table)
    ]
}

// ── DNS (53/udp) ────────────────────────────────────────────────────────
// Standard DNS A query for google.com with recursion desired.
// Replicates: host -W 5 google.com $IP
pub fn build_dns_payload_with_txid() -> (Vec<u8>, u16) {
    let mut rng = rand::thread_rng();
    let txid: u16 = rng.gen();

    let mut pkt = Vec::with_capacity(33);
    // Header
    pkt.extend_from_slice(&txid.to_be_bytes()); // Transaction ID
    pkt.extend_from_slice(&[0x01, 0x00]); // Flags: standard query, RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // Questions: 1
    pkt.extend_from_slice(&[0x00, 0x00]); // Answers: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Authority: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Additional: 0
                                          // Question: google.com A IN
    pkt.push(6); // length of "google"
    pkt.extend_from_slice(b"google");
    pkt.push(3); // length of "com"
    pkt.extend_from_slice(b"com");
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE: A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS: IN
    (pkt, txid)
}

pub fn build_dns_payload() -> Vec<u8> {
    build_dns_payload_with_txid().0
}

// ── mDNS (5353/udp) ─────────────────────────────────────────────────────
// PTR query for _services._dns-sd._udp.local
// Replicates: dig +timeout=1 @$IP -p 5353 ptr _services._dns-sd._udp.local
pub fn build_mdns_payload() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(50);
    // Header
    pkt.extend_from_slice(&[0x00, 0x00]); // Transaction ID
    pkt.extend_from_slice(&[0x00, 0x00]); // Flags: standard query
    pkt.extend_from_slice(&[0x00, 0x01]); // Questions: 1
    pkt.extend_from_slice(&[0x00, 0x00]); // Answers: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Authority: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Additional: 0
                                          // Question: _services._dns-sd._udp.local PTR IN
    pkt.push(9);
    pkt.extend_from_slice(b"_services");
    pkt.push(7);
    pkt.extend_from_slice(b"_dns-sd");
    pkt.push(4);
    pkt.extend_from_slice(b"_udp");
    pkt.push(5);
    pkt.extend_from_slice(b"local");
    pkt.push(0); // root label
    pkt.extend_from_slice(&[0x00, 0x0C]); // QTYPE: PTR
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS: IN
    pkt
}

// ── SNMP (161/udp) ──────────────────────────────────────────────────────
// SNMPv2c GET with community "public", OID 1.3.6.1.2.1.1.1.0 (sysDescr)
// Replicates: snmpget -v 2c -c public $IP iso.3.6.1.2.1.1.1.0
pub fn build_snmp_payload() -> Vec<u8> {
    vec![
        // SEQUENCE (overall message)
        0x30, 0x29, // INTEGER: version = 1 (SNMPv2c)
        0x02, 0x01, 0x01, // OCTET STRING: community = "public"
        0x04, 0x06, 0x70, 0x75, 0x62, 0x6C, 0x69, 0x63,
        // GetRequest-PDU (context-specific, constructed, tag 0)
        0xA0, 0x1C, // INTEGER: request-id = 1
        0x02, 0x04, 0x00, 0x00, 0x00, 0x01, // INTEGER: error-status = 0
        0x02, 0x01, 0x00, // INTEGER: error-index = 0
        0x02, 0x01, 0x00, // SEQUENCE OF varbinds
        0x30, 0x0E, // SEQUENCE (one varbind)
        0x30, 0x0C, // OID: 1.3.6.1.2.1.1.1.0 (sysDescr.0)
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, // NULL value
        0x05, 0x00,
    ]
}

// ── NTP (123/udp) ───────────────────────────────────────────────────────
// NTP Control Message (mode 6) with opcode 2 (readvar)
// Replicates: ntpq -c rv $IP
pub fn build_ntp_payload() -> Vec<u8> {
    vec![
        // LI=0, VN=2, Mode=6 (control) → 00 010 110 = 0x16
        0x16, // R=0, E=0, M=0, OpCode=2 (readvar) → 0 0 0 00010 = 0x02
        0x02, // Sequence number (16-bit)
        0x00, 0x01, // Status (16-bit)
        0x00, 0x00, // Association ID (16-bit)
        0x00, 0x00, // Offset (16-bit)
        0x00, 0x00, // Count (16-bit)
        0x00, 0x00,
    ]
}

// ── SSDP (1900/udp) ─────────────────────────────────────────────────────
// M-SEARCH request for UPnP root device
// Replicates the M-SEARCH from the bash script
pub fn build_ssdp_payload() -> Vec<u8> {
    b"M-SEARCH * HTTP/1.1\r\n\
      Host:239.255.255.250:1900\r\n\
      ST:upnp:rootdevice\r\n\
      Man:\"ssdp:discover\"\r\n\
      MX:3\r\n\
      \r\n"
        .to_vec()
}

// ── TFTP (69/udp) ───────────────────────────────────────────────────────
// TFTP Read Request (RRQ) for "a.pdf" in octet mode
// Replicates: curl -m 3 tftp://$IP/a.pdf
pub fn build_tftp_payload() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(16);
    pkt.extend_from_slice(&[0x00, 0x01]); // Opcode: RRQ
    pkt.extend_from_slice(b"a.pdf");
    pkt.push(0); // null terminator
    pkt.extend_from_slice(b"octet");
    pkt.push(0); // null terminator
    pkt
}

// ── NETBIOS (137/udp) ───────────────────────────────────────────────────
// NetBIOS Node Status Request (NBSTAT) for wildcard name "*"
// Replicates: nmblookup -A $IP
pub fn build_netbios_payload() -> Vec<u8> {
    let mut pkt = Vec::with_capacity(50);
    // Header
    pkt.extend_from_slice(&[0x00, 0x01]); // Transaction ID
    pkt.extend_from_slice(&[0x00, 0x00]); // Flags
    pkt.extend_from_slice(&[0x00, 0x01]); // Questions: 1
    pkt.extend_from_slice(&[0x00, 0x00]); // Answers: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Authority: 0
    pkt.extend_from_slice(&[0x00, 0x00]); // Additional: 0
                                          // Name: "*" encoded as CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                                          // '*' = 0x2A → first nibble (0x2) + 'A' = 'C', second nibble (0xA) + 'A' = 'K'
                                          // Remaining 15 null bytes → 30 'A's
    pkt.push(0x20); // Name length: 32
    pkt.push(b'C');
    pkt.push(b'K');
    pkt.resize(pkt.len() + 30, b'A');
    pkt.push(0x00); // Name terminator
    pkt.extend_from_slice(&[0x00, 0x21]); // Type: NBSTAT
    pkt.extend_from_slice(&[0x00, 0x01]); // Class: IN
    pkt
}

// ── RPC Portmapper (111/udp) ────────────────────────────────────────────
// RPC Call to Portmapper program (100000), version 2, procedure 4 (DUMP)
// Replicates: rpcinfo -T udp -p $IP
pub fn build_rpc_payload() -> Vec<u8> {
    vec![
        // XID (transaction ID)
        0x00, 0x00, 0x00, 0x01, // Message Type: Call (0)
        0x00, 0x00, 0x00, 0x00, // RPC Version: 2
        0x00, 0x00, 0x00, 0x02, // Program: 100000 (portmapper) = 0x000186A0
        0x00, 0x01, 0x86, 0xA0, // Program Version: 2
        0x00, 0x00, 0x00, 0x02, // Procedure: 4 (DUMP)
        0x00, 0x00, 0x00, 0x04, // Credentials: AUTH_NULL
        0x00, 0x00, 0x00, 0x00, // Credentials length: 0
        0x00, 0x00, 0x00, 0x00, // Verifier: AUTH_NULL
        0x00, 0x00, 0x00, 0x00, // Verifier length: 0
        0x00, 0x00, 0x00, 0x00,
    ]
}

// ── LDAP / CLDAP (389/udp) ──────────────────────────────────────────────
// CLDAP searchRequest: base scope, filter (objectClass present), no attributes
// Replicates: ldapsearch -x -h $IP -s base
pub fn build_ldap_payload() -> Vec<u8> {
    vec![
        // SEQUENCE
        0x30, 0x25, // INTEGER: messageID = 1
        0x02, 0x01, 0x01, // SearchRequest (APPLICATION 3)
        0x63, 0x20, // OCTET STRING: baseObject = "" (empty)
        0x04, 0x00, // ENUMERATED: scope = 0 (base)
        0x0A, 0x01, 0x00, // ENUMERATED: derefAliases = 0 (never)
        0x0A, 0x01, 0x00, // INTEGER: sizeLimit = 0
        0x02, 0x01, 0x00, // INTEGER: timeLimit = 0
        0x02, 0x01, 0x00, // BOOLEAN: typesOnly = FALSE
        0x01, 0x01, 0x00, // Filter: present "objectClass" (context [7])
        0x87, 0x0B, 0x6F, 0x62, 0x6A, 0x65, 0x63, 0x74, 0x43, 0x6C, 0x61, 0x73, 0x73,
        // SEQUENCE: attributes = [] (empty)
        0x30, 0x00,
    ]
}

// ── Memcached (11211/udp) ───────────────────────────────────────────────
// Memcached UDP "stats" command
// Replicates: printf '\x0\x0\x0\x0\x0\x1\x0\x0stats\n' | nc -w 3 -u $IP 11211
pub fn build_memcached_payload() -> Vec<u8> {
    vec![
        // UDP header for memcached
        0x00, 0x00, // Request ID
        0x00, 0x00, // Sequence number
        0x00, 0x01, // Total datagrams
        0x00, 0x00, // Reserved
        // "stats\n"
        0x73, 0x74, 0x61, 0x74, 0x73, 0x0A,
    ]
}

// ── STUN (3478/udp) ─────────────────────────────────────────────────────
// RFC 5389 Binding Request (20 bytes, Magic Cookie 0x2112A442, zeroed TXID)
// Matches Shadowserver Accessible STUN Service Report probe.
pub fn build_stun_payload() -> Vec<u8> {
    vec![
        0x00, 0x01, // Message Type: Binding Request (0x0001)
        0x00, 0x00, // Message Length: 0
        0x21, 0x12, 0xA4, 0x42, // Magic Cookie: 0x2112A442
        0x00, 0x00, 0x00, 0x00, // Transaction ID (96 bits)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
}

// ── MS-SQL Server Resolution Service (1434/udp) ─────────────────────────
// SSRP CLNT_BCAST_EX (1 byte) — enumerates all active SQL Server instances.
// Matches Shadowserver Open MS-SQL Server Resolution Service Report probe.
pub fn build_mssql_payload() -> Vec<u8> {
    vec![0x02]
}

// ── XDMCP (177/udp) ─────────────────────────────────────────────────────
// XDMCP v1 Query packet with 0 authentication names (7 bytes).
// Matches Shadowserver Accessible XDMCP Service Report probe.
pub fn build_xdmcp_payload() -> Vec<u8> {
    vec![
        0x00, 0x01, // Version: 1
        0x00, 0x02, // Opcode: Query (2)
        0x00, 0x01, // Length: 1 byte
        0x00, // Authentication Names: 0
    ]
}

// ── IBM DB2 Discovery Service (523/udp) ─────────────────────────────────
// DB2GETADDR request (20 bytes) — triggers DB2RETADDR with instance/host info.
pub fn build_db2_payload() -> Vec<u8> {
    b"DB2GETADDR\x00SQL08020\x00".to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dns_payload_structure() {
        let pkt = build_dns_payload();
        assert!(pkt.len() >= 28);
        // Flags: standard query, RD=1
        assert_eq!(pkt[2], 0x01);
        assert_eq!(pkt[3], 0x00);
        // Questions: 1
        assert_eq!(pkt[4], 0x00);
        assert_eq!(pkt[5], 0x01);
        // "google" label
        assert_eq!(pkt[12], 6);
        assert_eq!(&pkt[13..19], b"google");
    }

    #[test]
    fn test_snmp_payload_structure() {
        let pkt = build_snmp_payload();
        assert_eq!(pkt.len(), 43);
        // First byte: SEQUENCE tag
        assert_eq!(pkt[0], 0x30);
        // Community string "public"
        assert_eq!(&pkt[7..13], b"public");
    }

    #[test]
    fn test_ntp_payload_structure() {
        let pkt = build_ntp_payload();
        assert_eq!(pkt.len(), 12);
        // LI=0, VN=2, Mode=6
        assert_eq!(pkt[0], 0x16);
        // Opcode=2 (readvar)
        assert_eq!(pkt[1], 0x02);
    }

    #[test]
    fn test_netbios_payload_structure() {
        let pkt = build_netbios_payload();
        // Name should start with 0x20 (length 32) followed by "CK" + 30 "A"s
        assert_eq!(pkt[12], 0x20);
        assert_eq!(pkt[13], b'C');
        assert_eq!(pkt[14], b'K');
        // Type: NBSTAT = 0x0021
        let type_offset = pkt.len() - 4;
        assert_eq!(pkt[type_offset], 0x00);
        assert_eq!(pkt[type_offset + 1], 0x21);
    }

    #[test]
    fn test_rpc_payload_structure() {
        let pkt = build_rpc_payload();
        assert_eq!(pkt.len(), 40);
        // Program: 100000 (portmapper) at bytes 12-15
        assert_eq!(&pkt[12..16], &[0x00, 0x01, 0x86, 0xA0]);
    }

    #[test]
    fn test_ssdp_payload_contains_msearch() {
        let pkt = build_ssdp_payload();
        let text = String::from_utf8_lossy(&pkt);
        assert!(text.contains("M-SEARCH"));
        assert!(text.contains("upnp:rootdevice"));
    }

    #[test]
    fn test_tftp_payload_structure() {
        let pkt = build_tftp_payload();
        // Opcode: RRQ = 0x0001
        assert_eq!(pkt[0], 0x00);
        assert_eq!(pkt[1], 0x01);
        // Filename "a.pdf"
        assert_eq!(&pkt[2..7], b"a.pdf");
    }

    #[test]
    fn test_ldap_payload_structure() {
        let pkt = build_ldap_payload();
        assert_eq!(pkt.len(), 39);
        // SEQUENCE tag
        assert_eq!(pkt[0], 0x30);
        // SearchRequest application tag
        assert_eq!(pkt[5], 0x63);
    }

    #[test]
    fn test_memcached_payload_contains_stats() {
        let pkt = build_memcached_payload();
        assert_eq!(pkt.len(), 14);
        // "stats\n" at end
        assert_eq!(&pkt[8..], b"stats\n");
    }

    #[test]
    fn test_ripv1_payload_structure() {
        let pkt = build_ripv1_payload();
        assert_eq!(pkt.len(), 24);
        // Command: 1 (Request), Version: 1 (RIPv1)
        assert_eq!(pkt[0], 0x01);
        assert_eq!(pkt[1], 0x01);
        // Metric: 16 (Infinity)
        assert_eq!(&pkt[20..24], &[0x00, 0x00, 0x00, 0x10]);
    }

    #[test]
    fn test_sip_payload_structure() {
        let pkt = build_sip_payload();
        assert_eq!(pkt.len(), 199);
        let text = String::from_utf8_lossy(&pkt);
        assert!(text.contains("OPTIONS sip:ping@target SIP/2.0"));
        assert!(text.contains("v: SIP/2.0/UDP 127.0.0.1:5060"));
        assert!(text.contains("CSeq: 1 OPTIONS"));
        assert!(text.contains("Accept: application/sdp"));
    }

    #[test]
    fn test_rdpeudp_payload_structure() {
        let pkt = build_rdpeudp_payload();
        assert_eq!(pkt.len(), 16);
        // Flags: RDPUDP_FLAG_SYN (0x0001) at byte 6
        assert_eq!(pkt[6], 0x01);
        assert_eq!(pkt[7], 0x00);
        // Initial sequence number at bytes 8..12
        assert_eq!(&pkt[8..12], &[0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn test_shadowserver_new_payloads_structure() {
        let stun = build_stun_payload();
        assert_eq!(stun.len(), 20);
        assert_eq!(
            &stun[0..8],
            &[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]
        );

        let mssql = build_mssql_payload();
        assert_eq!(mssql, vec![0x02]);

        let xdmcp = build_xdmcp_payload();
        assert_eq!(xdmcp, vec![0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00]);

        let db2 = build_db2_payload();
        assert_eq!(db2.len(), 20);
        assert!(db2.starts_with(b"DB2GETADDR\x00SQL08020\x00"));
    }

    #[test]
    fn test_build_payload_dispatch() {
        // Known probe types should build non-empty payloads
        for pt in &[
            "dns",
            "mdns",
            "snmp",
            "ntp",
            "ssdp",
            "tftp",
            "netbios",
            "rpc",
            "ldap",
            "memcached",
            "ripv1",
            "sip",
            "rdpeudp",
            "stun",
            "mssql",
            "xdmcp",
            "db2",
            "slp",
            "coap",
        ] {
            let payload = build_payload(pt, None);
            assert!(
                !payload.is_empty(),
                "Probe '{}' should produce non-empty payload",
                pt
            );
        }
        // udp_payload with no DB data should return empty
        let empty = build_payload("udp_payload", None);
        assert!(empty.is_empty());
        // udp_payload with DB data should return it
        let data = vec![0xFF, 0x01];
        let result = build_payload("udp_payload", Some(&data));
        assert_eq!(result, data);
    }
}
