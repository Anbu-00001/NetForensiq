#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Anbuchelvan Ganesan — NetForensiq (https://github.com/Anbu-00001/NetForensiq)
"""
Write rules/netforensiq_rules.xml.

    python3 integrations/wazuh/build_rules.py

The severity that NetForensiq put on a finding decides the Wazuh level, and the
detection name adds the sentence and the ATT&CK techniques. Wazuh reports one
rule per event, the deepest that matches, so a rule that adds techniques has to
sit under the rule for its severity: one per detection and severity.

They used to be siblings with fixed levels, and Wazuh tries siblings by level,
highest first. A beacon that NetForensiq had capped at LOW arrived at level 10,
and a HIGH port scan matched the severity rule and lost its techniques.
"""
from pathlib import Path

LEVELS = {'low': 3, 'medium': 7, 'high': 10, 'critical': 12}

# rule id -> (sentence, ATT&CK techniques)
DETECTIONS = [
    ('C2_BEACON_PERIODIC', 'periodic command-and-control callback', ['T1071']),
    ('C2_BEACON_KEEPALIVE', 'command-and-control keepalive', ['T1071']),
    ('DNS_TUNNEL_SUBDOMAIN_VOLUME', 'data over DNS, by query volume', ['T1071.004', 'T1572']),
    ('DNS_TUNNEL_LONG_LABEL', 'data over DNS, by label length', ['T1071.004', 'T1572']),
    ('EXFIL_VOLUME_ASYMMETRY', 'outbound volume asymmetry', ['T1048']),
    ('ICMP_TUNNEL_OVERSIZED', 'oversized ICMP, consistent with tunnelling', ['T1572', 'T1095']),
    ('COVERT_CHANNEL_UNKNOWN_PORT', 'sustained channel on a non-standard port', ['T1571']),
    ('RECON_PORT_SCAN', 'port scanning', ['T1046', 'T1595.001']),
    # The three below carry no technique, and that is the point; see the header.
    ('HOST_CORROBORATED', 'one host implicated by several independent rules', []),
    ('ANOMALY_STATISTICAL', 'unsupervised anomaly, capped at medium by design', []),
    ('IOC_FEED_MATCH', 'endpoint listed by an imported indicator feed', []),
]

HEADER = """<!--
  NetForensiq → Wazuh rules.

  Install to  /var/ossec/etc/rules/netforensiq_rules.xml
  then         /var/ossec/bin/wazuh-control restart

  Rule id range 100200-100299 is inside Wazuh's documented user range
  (100000+), so these cannot collide with a shipped ruleset.

  How the level is chosen
  =======================
  Wazuh's level drives alerting, e-mail and the dashboard's severity colours,
  so mapping it wrongly is how a real finding gets filed as noise. The mapping
  is on **our** severity word (cs1), not on the CEF severity integer, because
  our severities are the ones an officer triages against:

      critical → 12   an analyst is expected to look now
      high     → 10   an analyst is expected to look today
      medium   →  7   worth review, not worth a page
      low      →  3   recorded, not surfaced

  Nothing here is auto-actioned and nothing here is set above 12. Wazuh treats
  13-15 as "attack in progress"-class events, and a finding from a forensic
  tool reading a capture is a claim about the past, not an active-response
  trigger.

  The MITRE identifiers
  =====================
  Each rule carries the ATT&CK technique its detection maps to, taken from
  `backend/capture/attack_mapping.py` — the same table the platform's own UI
  and its ECS output use, so Wazuh's ATT&CK view and ours cannot disagree.
  Three of our detections carry no <mitre> block, deliberately: host
  corroboration and the statistical anomaly are analytics about our own
  findings rather than adversary behaviour, and a blocklist hit is a claim
  about an address, not about a technique.
-->
"""


def rule(number, level, parent, field, value, text, techniques=()):
    lines = [f'  <rule id="{number}" level="{level}">',
             f'    <if_sid>{parent}</if_sid>',
             f'    <field name="{field}">^{value}$</field>',
             f'    <description>NetForensiq: {text}</description>']
    if techniques:
        lines += ['    <mitre>', *(f'      <id>{t}</id>' for t in techniques), '    </mitre>']
    return '\n'.join([*lines, '  </rule>', ''])


def build():
    out = [HEADER, '<group name="netforensiq,forensics,">', '',
           '  <!-- Level 0: decoded and grouped, but not an alert on its own. Every rule',
           '       below narrows this one. -->',
           '  <rule id="100200" level="0">',
           '    <decoded_as>netforensiq</decoded_as>',
           '    <description>NetForensiq: network forensics finding received</description>',
           '  </rule>', '',
           '  <!-- The severity sets the level. These also catch a detection this file does',
           '       not know, so none is lost. -->', '']
    parents = {}
    for number, (severity, level) in enumerate(LEVELS.items(), 100201):
        parents[severity] = number
        out.append(rule(number, level, 100200, 'nf_severity', severity, '$(nf_rule) — $(nf_title)'))
    out += ['  <!-- One per detection under each severity: same level, plus what it means. -->', '']
    number = 100210
    for name, sentence, techniques in DETECTIONS:
        for severity, level in LEVELS.items():
            out.append(rule(number, level, parents[severity], 'nf_rule', name,
                            f'{sentence} — $(nf_title)', techniques))
            number += 1
    return '\n'.join([*out, '</group>', ''])


if __name__ == '__main__':
    path = Path(__file__).parent / 'rules' / 'netforensiq_rules.xml'
    path.write_text(build())
    print(f'wrote {path}')
