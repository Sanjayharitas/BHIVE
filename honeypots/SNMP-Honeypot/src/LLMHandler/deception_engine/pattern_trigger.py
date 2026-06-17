import re
from typing import List
from .utils import empty_result

# Enterprise Artifact Prefix
ARTIFACT_PREFIX = "1.3.6.1.4.1.9999"
# Cisco Config Copy OID (ccCopyProtocol)
CISCO_CONFIG_COPY = "1.3.6.1.4.1.9.9.96"

class PatternTrigger:
    def __init__(self) -> None:
        pass

    def analyze(self, session_state, input_line, timing):
        res = empty_result()
        protocol = (session_state.get("protocol") or "").lower()
        if protocol != "snmp": return res

        matches = []
        
        # 1. SET Attempts (Write) - 0xA3 (163)
        if timing.get("pdu_type") == 163:
            matches.append("snmp_set_attempt")

        # 2. Walk Flood / Scan
        # GETNEXT(161) or GETBULK(165)
        if timing.get("pdu_type") in [161, 165]:
            matches.append("snmp_walk_scan")

        # 3. Artifact Access
        oids = timing.get("oid_list", [])
        for oid in oids:
            if ARTIFACT_PREFIX in oid:
                matches.append("artifact_access")
            if CISCO_CONFIG_COPY in oid:
                matches.append("vendor_mib_abuse")

        # 4. Community Brute Force
        # Logic: >3 distinct communities in one session history
        meta = session_state.get("snmp_meta", {})
        comm_hist = meta.get("community_history", [])
        curr_comm = timing.get("community", "")
        
        if curr_comm and curr_comm not in comm_hist:
            comm_hist.append(curr_comm)
            # Persist back to session state
            if "snmp_meta" in session_state:
                session_state["snmp_meta"]["community_history"] = comm_hist[-10:]
            
        if len(set(comm_hist)) > 3:
            matches.append("community_bruteforce")

        if matches:
            res["annotation"] = {
                "meta": {
                    "pattern_matches": matches,
                    "reason": f"SNMP Patterns: {matches}",
                    "alert_level": "HIGH" if "snmp_set_attempt" in matches else "MEDIUM"
                }
            }
        return res