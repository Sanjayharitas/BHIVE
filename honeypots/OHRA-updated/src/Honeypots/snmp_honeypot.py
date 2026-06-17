"""
Simple SNMPv1 honeypot.

- Listens for SNMPv1 requests over UDP.
- Parses requests with Scapy.
- Uses the LLM (via BaseHoneypot) to generate realistic values.
- Manually builds a proper SNMPv1 GetResponse PDU (BER encoded).
- Stateless multi-varbind response:
  * For each request, multiple values are mapped to base_oid.1, base_oid.2, ...
"""

import traceback
from os import getenv
from time import sleep
from scapy.error import Scapy_Exception
from scapy.layers.snmp import SNMP

from twisted.internet import reactor
from twisted.internet.protocol import DatagramProtocol

from base_honeypot import BaseHoneypot


# -------------------------------
# ASN.1 / BER helpers
# -------------------------------

def _encode_length(length: int) -> bytes:
    """Encode ASN.1 length."""
    if length < 0:
        raise ValueError("Negative length not allowed")
    if length < 128:
        return bytes([length])
    octets = []
    while length > 0:
        octets.insert(0, length & 0xFF)
        length >>= 8
    return bytes([0x80 | len(octets)]) + bytes(octets)


def _encode_tlv(tag: int, value: bytes) -> bytes:
    """Encode generic TLV."""
    return bytes([tag]) + _encode_length(len(value)) + value


def _encode_integer(value: int) -> bytes:
    """Encode INTEGER with minimal two's complement length."""
    v = int(value)

    if v == 0:
        content = b"\x00"
    else:
        bytes_out = bytearray()
        while v > 0:
            bytes_out.insert(0, v & 0xFF)
            v >>= 8
        # ensure positive: if high bit set, prefix 0x00
        if bytes_out[0] & 0x80:
            bytes_out.insert(0, 0x00)
        content = bytes(bytes_out)

    return bytes([0x02]) + _encode_length(len(content)) + content


def _encode_octet_string(s: str) -> bytes:
    """Encode OCTET STRING from Python str."""
    data = s.encode("utf-8", errors="ignore")
    return bytes([0x04]) + _encode_length(len(data)) + data


def _encode_oid(oid: str) -> bytes:
    """
    Encode dotted OID string (e.g. '1.3.6.1.2.1.1.1.0')
    into ASN.1 OBJECT IDENTIFIER.
    """
    parts = [int(x) for x in oid.split(".") if x]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid}")

    first = 40 * parts[0] + parts[1]
    encoded = bytearray([first])

    for p in parts[2:]:
        if p < 0:
            raise ValueError("Negative OID component")
        stack = []
        while p > 127:
            stack.insert(0, (p & 0x7F) | 0x80)
            p >>= 7
        stack.insert(0, p)
        encoded.extend(stack)

    content = bytes(encoded)
    return bytes([0x06]) + _encode_length(len(content)) + content


def build_snmp_v1_response(
    request_id: int,
    community: str,
    oid_value_pairs: list[tuple[str, str]],
) -> bytes:
    """
    Build a minimal but valid SNMPv1 GetResponse message with
    one or more OCTET STRING varbinds.

    Structure:
        SEQUENCE {
            version INTEGER(0),
            community OCTET STRING,
            data GetResponse-PDU {
                request-id INTEGER,
                error-status INTEGER(0),
                error-index INTEGER(0),
                variable-bindings SEQUENCE OF {
                    SEQUENCE {
                        name OBJECT IDENTIFIER,
                        value OCTET STRING
                    }
                }
            }
        }
    """
    # VarBindList = SEQUENCE OF VarBind (each VarBind is a SEQUENCE{oid, value})
    vb_list_payload = b""
    for oid, value in oid_value_pairs:
        oid_tlv = _encode_oid(oid)
        val_tlv = _encode_octet_string(value)
        vb_seq = _encode_tlv(0x30, oid_tlv + val_tlv)
        vb_list_payload += vb_seq

    vb_list = _encode_tlv(0x30, vb_list_payload)

    # GetResponse-PDU (tag 0xA2)
    pdu_body = (
        _encode_integer(request_id) +   # request-id
        _encode_integer(0) +            # error-status
        _encode_integer(0) +            # error-index
        vb_list
    )
    pdu = bytes([0xA2]) + _encode_length(len(pdu_body)) + pdu_body

    # SNMP message = SEQUENCE{version, community, pdu}
    msg_body = (
        _encode_integer(0) +                # SNMPv1 => version = 0
        _encode_octet_string(community) +
        pdu
    )
    message = _encode_tlv(0x30, msg_body)
    return message


# -------------------------------
# Honeypot class
# -------------------------------

class SNMPPot(BaseHoneypot):
    """
    Honeypot for SNMPv1.
    """

    def __init__(self, download_urls):
        super().__init__(download_urls)
        self.log("SNMPPot class successfully initialized")

    def handle_connections(self):
        # not needed for SNMP
        pass

    def bind_service(self, port: int = 161, interface: str = "0.0.0.0"):
        _main = self

        class CustomDatagramProtocol(DatagramProtocol):
            """
            Datagram protocol for SNMP over UDP.
            """

            def __init__(self):
                super().__init__()
                self.__ip = None
                self.__s_id = None

            def parse_snmp(self, data):
                """
                Try to parse incoming data as SNMP and extract:
                - version
                - community
                - list of requested OIDs
                - parsed SNMP object

                On failure, returns (None, None, [], None).
                """
                try:
                    parsed = SNMP(data)
                    version = getattr(parsed, "version", None)
                    community = getattr(parsed, "community", None)

                    oids = []
                    if hasattr(parsed, "PDU") and hasattr(parsed.PDU, "varbindlist"):
                        for vb in parsed.PDU.varbindlist:
                            try:
                                oids.append(vb.oid.val)
                            except Exception:
                                continue

                    return version, community, oids, parsed
                except Scapy_Exception:
                    return None, None, [], None
                except Exception:
                    _main.log(traceback.format_exc(), "SNMP ERROR")
                    return None, None, [], None

            def datagramReceived(self, datagram, addr):
                """
                Called when a datagram is received.
                """
                self.__ip = addr[0]
                self.__s_id = _main.get_id(self.__ip, "snmp")

                _main.session_log(
                    self.__s_id,
                    "<New Connection>",
                    "NEW CONNECTION",
                    "snmp",
                    self.__ip,
                )

                version, community, oids, parsed = self.parse_snmp(datagram)

                if parsed is None:
                    return
                # Anti-flood: SNMP walk sends too many requests/sec
                sleep(0.12)   # 120ms delay prevents OpenRouter rate-limit errors

                # Build readable input for LLM + logging
                user_in = f"version: {version}; community: {community!r}; oids: {oids}"
                _main.session_log(self.__s_id, user_in, "CLIENT", "snmp", self.__ip)

                try:
                    # Get LLM response
                    llm_resp = _main.get_llm_response(user_in, "snmp", self.__s_id)
                    _main.session_log(self.__s_id, llm_resp, "SERVER", "snmp", self.__ip)

                    # Split into multiple non-empty lines
                    lines = [line.strip().strip('"') for line in llm_resp.splitlines() if line.strip()]
                    if not lines:
                        lines = ["No data"]

                    # Choose base OID from request or fallback to mib-2
                    if oids:
                        base_oid = oids[0]
                    else:
                        base_oid = "1.3.6.1.2.1"  # mib-2

                    # Normalize base_oid (strip trailing dot)
                    base_oid = base_oid.strip(".")
                    base_parts = [int(x) for x in base_oid.split(".") if x]

                    # Build increasing OIDs: base.1, base.2, ...
                    oid_value_pairs = []
                    for idx, val in enumerate(lines, start=1):
                        new_parts = base_parts + [idx]
                        new_oid = ".".join(str(p) for p in new_parts)
                        oid_value_pairs.append((new_oid, val))

                    # request-id from original PDU
                    try:
                        req_id = parsed.PDU.id.val
                    except Exception:
                        req_id = 1

                    # Normalize community to plain string
                    comm = community
                    if hasattr(comm, "val"):
                        comm = comm.val
                    if isinstance(comm, bytes):
                        comm = comm.decode(errors="ignore")
                    if comm is None:
                        comm = "public"

                    resp_packet = build_snmp_v1_response(req_id, comm, oid_value_pairs)

                    _main.log(
                        f"[DEBUG] Built SNMP response ({len(resp_packet)} bytes) "
                        f"OIDs={[ov[0] for ov in oid_value_pairs]} "
                        f"VALUES={[ov[1] for ov in oid_value_pairs]} from {self.__ip}",
                        "DEBUG",
                    )

                    # Send response
                    self.transport.write(resp_packet, addr)

                    _main.log(
                        f"[DEBUG] Sent SNMP packet to {addr} from {self.__ip}",
                        "DEBUG",
                    )

                except Exception:
                    _main.log(traceback.format_exc(), "SNMP ERROR")

        # Bind UDP service
        try:
            reactor.listenUDP(
                port=port,
                protocol=CustomDatagramProtocol(),
                interface=interface,
            )
            self.log(f"SNMPPot is running and listening on {interface}:{port}")
            reactor.run()
        except Exception:
            self.log(traceback.format_exc(), "FATAL ERROR")


if __name__ == "__main__":
    snmp = SNMPPot(download_urls=False)
    snmp.bind_service(
        port=int(getenv("LISTENING_PORT", "161")),
        interface=getenv("LISTENING_INTERFACE", "0.0.0.0"),
    )
