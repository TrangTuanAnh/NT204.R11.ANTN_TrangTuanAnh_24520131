"""Kiểm thử phần parser bổ sung cho Bài tập 2: lấy payload, byte đệm Ethernet, nội dung thư SMTP."""

from __future__ import annotations

from scapy.all import ARP, DNS, DNSQR, DNSRRMX, DNSRRSOA, DNSRRSRV, Ether, IP, Raw, TCP, UDP

from src.parser import extract_payload, parse_packet

# Ghi rõ địa chỉ MAC để Scapy không phải gửi ARP ra mạng thật khi dựng gói.
ETHERNET = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def smtp_packet(payload: bytes, port: int = 25):
    """Gói TCP gửi tới port SMTP với dữ liệu cho trước."""
    return ETHERNET / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=40000, dport=port, flags="PA") / Raw(payload)


def test_ethernet_padding_is_not_payload():
    # Khung Ethernet ngắn được đệm thêm byte 0 cho đủ 60 byte; các byte này không phải dữ liệu TCP.
    syn = Ether(bytes(ETHERNET / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(flags="S")) + b"\x00" * 6)
    data = Ether(bytes(ETHERNET / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(flags="PA") / Raw(b"hi")) + b"\x00" * 4)
    assert parse_packet(syn, 1, 1.0, "pcap")["transport"]["payload_length"] == 0
    assert parse_packet(data, 2, 1.0, "pcap")["transport"]["payload_length"] == 2
    assert extract_payload(syn) == b"" and extract_payload(data) == b"hi"


def test_extract_payload_for_udp_and_other_packets():
    assert extract_payload(IP() / UDP() / Raw(b"abc")) == b"abc"
    assert extract_payload(ETHERNET / ARP()) == b""
    assert extract_payload("not a packet") == b""


def test_smtp_mail_data_is_recognized():
    payload = (b"From: a@example.test\r\nSubject: hi\r\nContent-Type: multipart/mixed;\r\n\tboundary=x\r\n\r\n"
               b"body\r\n.\r\n")
    event = parse_packet(smtp_packet(payload), 1, 1.0, "pcap")
    application = event["application"]
    assert (application["protocol"], application["message_type"]) == ("SMTP", "data")
    assert application["headers"]["Content-Type"] == "multipart/mixed; boundary=x"
    assert application["body"] == "body\r\n"
    assert event["status"] == "ok"


def test_mail_data_sent_together_with_data_command():
    event = parse_packet(smtp_packet(b"DATA\r\nSubject: hi\r\n\r\nbody\r\n.\r\n"), 1, 1.0, "pcap")
    assert event["application"]["headers"] == {"Subject": "hi"}


def test_mail_data_without_end_marker_is_partial():
    event = parse_packet(smtp_packet(b"Subject: hi\r\n\r\nbody continues"), 1, 1.0, "pcap")
    assert event["application"]["message_type"] == "data"
    assert event["status"] == "partial"
    assert event["errors"] == ["Noi dung thu SMTP chua ket thuc trong goi nay"]


def test_header_like_text_on_other_ports_is_not_mail():
    event = parse_packet(smtp_packet(b"Subject: hi\r\n\r\nbody\r\n.\r\n", port=9000), 1, 1.0, "pcap")
    assert event["application"] == {"protocol": None}


def test_length_error_does_not_stop_parser():
    class BrokenLength:
        """Đối tượng giả: đo độ dài thì báo lỗi."""

        def __len__(self):
            """Luôn báo lỗi khi bị đo độ dài."""
            raise RuntimeError("broken")

    event = parse_packet(BrokenLength(), 1, 1.0, "pcap")
    assert event["captured_length"] is None and event["status"] == "malformed"


def test_dns_mx_soa_and_srv_answers_are_parsed():
    mx_packet = (ETHERNET / IP(src="1.1.1.1", dst="192.0.2.1") / UDP(sport=53, dport=5353)
                 / DNS(id=1, qr=1, qd=DNSQR(qname="example.test", qtype="MX"),
                       an=DNSRRMX(rrname="example.test", type="MX", preference=10, exchange="mail.example.test")))
    soa_packet = (ETHERNET / IP(src="1.1.1.1", dst="192.0.2.1") / UDP(sport=53, dport=5353)
                  / DNS(id=2, qr=1, qd=DNSQR(qname="example.test", qtype="SOA"),
                        an=DNSRRSOA(rrname="example.test", type="SOA", mname="ns1.example.test",
                                    rname="host.example.test")))
    srv_packet = (ETHERNET / IP(src="1.1.1.1", dst="192.0.2.1") / UDP(sport=53, dport=5353)
                  / DNS(id=3, qr=1, qd=DNSQR(qname="example.test", qtype="SRV"),
                        an=DNSRRSRV(rrname="example.test", type="SRV", priority=5, weight=10, port=443,
                                    target="app.example.test")))

    mx_event = parse_packet(mx_packet, 1, 1.0, "pcap")
    soa_event = parse_packet(soa_packet, 2, 1.0, "pcap")
    srv_event = parse_packet(srv_packet, 3, 1.0, "pcap")

    assert mx_event["status"] == "ok"
    assert mx_event["application"]["answers"] == [{"name": "example.test", "type": 15, "data": "10 mail.example.test"}]
    assert soa_event["status"] == "ok"
    assert soa_event["application"]["answers"] == [
        {"name": "example.test", "type": 6, "data": "ns1.example.test host.example.test"}
    ]
    assert srv_event["status"] == "ok"
    assert srv_event["application"]["answers"] == [
        {"name": "example.test", "type": 33, "data": "5 10 443 app.example.test"}
    ]


def test_dns_invalid_mx_length_is_marked_malformed():
    # Header khai báo 1 answer kiểu MX (type=15) nhưng rdlength=1, quá ngắn cho preference + tên miền.
    wire = (b"\x00\x01\x81\x80\x00\x00\x00\x01\x00\x00\x00\x00"
            b"\x01a\x00\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x01\x00")
    packet = ETHERNET / IP(src="1.1.1.1", dst="192.0.2.1") / UDP(sport=53, dport=5353) / Raw(wire)
    event = parse_packet(packet, 1, 1.0, "pcap")
    assert event["status"] == "malformed"


def test_http_lf_header_split_and_multiple_spaces():
    payload = b"GET  /admin HTTP/1.1\nHost: a.test\nContent-Length: 12\n\npart1\r\n\r\n123"
    packet = ETHERNET / IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=40000, dport=80, flags="PA") / Raw(payload)
    event = parse_packet(packet, 1, 1.0, "pcap")
    application = event["application"]
    assert event["status"] == "ok"
    assert (application["method"], application["uri"], application["version"]) == ("GET", "/admin", "HTTP/1.1")
    assert application["headers"] == {"Host": "a.test", "Content-Length": "12"}
    assert application["body"] == "part1\r\n\r\n123"


def test_smtp_empty_body_and_standalone_commands():
    empty_mail = parse_packet(smtp_packet(b"From: a@b\r\nSubject: Hi\r\n\r\n.\r\n"), 1, 1.0, "pcap")
    assert empty_mail["status"] == "ok"
    assert empty_mail["application"]["body"] == ""

    data_cmd = parse_packet(smtp_packet(b"DATA\r\n"), 2, 1.0, "pcap")
    quit_cmd = parse_packet(smtp_packet(b"QUIT\r\n"), 3, 1.0, "pcap")
    assert data_cmd["application"] == {"protocol": "SMTP", "message_type": "command", "command": "DATA", "argument": None}
    assert quit_cmd["application"] == {"protocol": "SMTP", "message_type": "command", "command": "QUIT", "argument": None}
