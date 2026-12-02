//! Manual validation procedures and command generator for identified amplification ports

/// Generate a terminal command to manually verify an amplification port finding.
pub fn get_manual_command(service: &str, port: u16, protocol: &str) -> String {
    match service.to_uppercase().as_str() {
        "QOTD" => "printf '\\r' | nc -u -w 3 <IP> 17 | xxd".to_string(),
        "CHARGEN" => "printf '\\r' | nc -u -w 3 <IP> 19 | xxd".to_string(),
        "DNS" => "dig +noall +comments +answer -t A google.com @<IP>".to_string(),
        "TFTP" => "curl -v -m 3 tftp://<IP>/a.pdf -o /dev/null".to_string(),
        "RPC" => "rpcinfo -T udp -p <IP>".to_string(),
        "NTP" => "printf '\\x16\\x02\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00' | nc -u -w 3 <IP> 123 | xxd".to_string(),
        "NETBIOS" => "printf '\\x00\\x01\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\\x00\\x00\\x21\\x00\\x01' | nc -u -w 3 <IP> 137 | xxd".to_string(),
        "RIPV1" | "RIP" => "printf '\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x10' | nc -u -w 3 <IP> 520 | xxd".to_string(),
        "SNMP" => "snmpget -v 2c -c public <IP> iso.3.6.1.2.1.1.1.0".to_string(),
        "XDMCP" => "printf '\\x00\\x01\\x00\\x02\\x00\\x01\\x00' | nc -u -w 3 <IP> 177 | xxd".to_string(),
        "LDAP" | "CLDAP" => "printf '\\x30\\x25\\x02\\x01\\x01\\x63\\x20\\x04\\x00\\x0a\\x01\\x00\\x0a\\x01\\x00\\x02\\x01\\x00\\x02\\x01\\x00\\x01\\x01\\x00\\x87\\x0bobjectClass\\x30\\x00' | nc -u -w 3 <IP> 389 | xxd".to_string(),
        "SLP" => "printf '\\x02\\x01\\x00\\x00\\x36\\x20\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x02\\x65\\x6e\\x00\\x00\\x00\\x15\\x73\\x65\\x72\\x76\\x69\\x63\\x65\\x3a\\x73\\x65\\x72\\x76\\x69\\x63\\x65\\x2d\\x61\\x67\\x65\\x6e\\x74\\x00\\x07\\x64\\x65\\x66\\x61\\x75\\x6c\\x74\\x00\\x00\\x00\\x00' | nc -u -w 3 <IP> 427 | xxd".to_string(),
        "DB2" => "printf 'DB2GETADDR\\x00SQL08020\\x00' | nc -u -w 3 <IP> 523 | xxd".to_string(),
        "MSSQL" | "MS-SQL" => "printf '\\x02' | nc -u -w 3 <IP> 1434 | xxd".to_string(),
        "SSDP" => "printf 'M-SEARCH * HTTP/1.1\\r\\nHost:239.255.255.250:1900\\r\\nST:upnp:rootdevice\\r\\nMan:\"ssdp:discover\"\\r\\nMX:3\\r\\n\\r\\n' | nc -u -w 3 <IP> 1900".to_string(),
        "ARMS" => "printf '\\x00\\x14\\x00\\x01\\x03' | nc -u -w 3 <IP> 3283 | xxd".to_string(),
        "MS-RDPEUDP" | "RDPEUDP" | "RDP-UDP" => "printf '\\x00\\x00\\x00\\x00\\x01\\x00\\x01\\x00\\x12\\x34\\x56\\x78\\xb0\\x04\\xb0\\x04' | nc -u -w 3 <IP> 3389 | xxd".to_string(),
        "STUN" => "printf '\\x00\\x01\\x00\\x00\\x21\\x12\\xa4\\x42\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00' | nc -u -w 3 <IP> 3478 | xxd".to_string(),
        "WS-DISCOVERY" | "WSDISCOVERY" | "WS-DISCOVER" => "printf '<:/>\\n' | nc -u -w 3 <IP> 3702 | xxd".to_string(),
        "SIP" | "VOIP" => "printf 'OPTIONS sip:ping@target SIP/2.0\\r\\nv: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-1\\r\\nf: <sip:a@a>;tag=1\\r\\nt: <sip:ping@target>\\r\\ni: 1@a\\r\\nCSeq: 1 OPTIONS\\r\\nMax-Forwards: 70\\r\\nAccept: application/sdp\\r\\nl: 0\\r\\n\\r\\n' | nc -u -w 3 <IP> 5060".to_string(),
        "MDNS" => {
            "dig +noall +comments +answer +norecurse +noedns -p 5353 @<IP> -t PTR _services._dns-sd._udp.local"
                .to_string()
        }
        "COAP" => "printf '\\x40\\x01\\x7d\\x70\\xbb\\x2e\\x77\\x65\\x6c\\x6c\\x2d\\x6b\\x6e\\x6f\\x77\\x6e\\x04\\x63\\x6f\\x72\\x65' | nc -u -w 3 <IP> 5683 | xxd".to_string(),
        "UBNT" => "printf '\\x01\\x00\\x00\\x00' | nc -u -w 3 <IP> 10001 | xxd".to_string(),
        "MEMCACHED" => "printf '\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x00stats\\n' | nc -u -w 3 <IP> 11211".to_string(),
        "DVR-DHCPDISCOVER" | "DVR-DHCP" | "DVR" => {
            format!("printf '\\xff' | nc -u -w 3 <IP> {} | xxd", port)
        }
        "MT4145" | "MT5678" => {
            let target_port = if service.eq_ignore_ascii_case("MT4145") {
                4145
            } else {
                5678
            };
            format!(
                "IP=<IP>; {{ printf '\\x05\\x01\\x00' | nc -w 3 \"$IP\" {p}; printf '\\x04\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00' | nc -w 3 \"$IP\" {p}; }} | xxd",
                p = target_port
            )
        }
        "HTTP" => "curl -I -m 3 http://<IP>".to_string(),
        "HTTPS" => "curl -kI -m 3 https://<IP>".to_string(),
        _ => {
            if protocol.to_lowercase() == "tcp" {
                format!("nc -z -v -w 3 <IP> {}", port)
            } else {
                format!("echo 'test' | nc -u -w 3 <IP> {} | xxd", port)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_default_ports_and_web_have_posix_manual_procedures() {
        let ports = crate::db::default_ports::get_default_ports();
        assert_eq!(ports.len(), 27);

        for p in &ports {
            let cmd = get_manual_command(&p.name, p.port, &p.protocol);
            assert!(
                !cmd.trim().is_empty(),
                "Empty manual command for {}",
                p.name
            );
            assert!(
                cmd.contains("<IP>"),
                "Manual command for {} missing <IP> placeholder: {}",
                p.name,
                cmd
            );
            assert!(
                !cmd.contains("echo -ne"),
                "Non-POSIX 'echo -ne' found in command for {}: {}",
                p.name,
                cmd
            );
        }

        let mdns = get_manual_command("mDNS", 5353, "udp");
        assert!(
            mdns.contains("+noall +comments +answer")
                && mdns.contains("+norecurse")
                && mdns.contains("+noedns")
        );

        let dns = get_manual_command("DNS", 53, "udp");
        assert!(
            dns.contains("+noall +comments +answer")
                && dns.contains("-t A")
                && !dns.contains("-t ANY")
        );

        let tftp = get_manual_command("TFTP", 69, "udp");
        assert!(tftp.contains("tftp://<IP>/a.pdf") && tftp.contains("-o /dev/null"));

        let slp = get_manual_command("SLP", 427, "udp");
        assert!(slp.ends_with("| xxd"));

        for (svc, port_str) in [("MT4145", "4145"), ("MT5678", "5678")] {
            let cmd = get_manual_command(svc, 0, "tcp");
            assert!(
                cmd.contains("\\x05\\x01\\x00")
                    && cmd.contains("\\x04\\x01")
                    && cmd.contains(port_str)
            );
        }

        let dvr = get_manual_command("DVR-DHCPDiscover", 37810, "udp");
        assert!(dvr.contains("printf '\\xff'"));

        let sip = get_manual_command("SIP", 5060, "udp");
        assert!(sip.contains("v: SIP/2.0/UDP 127.0.0.1:5060"));
        assert!(sip.contains("Accept: application/sdp"));

        assert!(get_manual_command("HTTP", 80, "tcp").contains("curl"));
        assert!(get_manual_command("HTTPS", 443, "tcp").contains("curl -kI"));
    }
}
