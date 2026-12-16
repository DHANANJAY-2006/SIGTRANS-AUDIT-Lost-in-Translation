"""Controlled E4-E7 probe rules (kept strictly separate from real SigmaHQ prevalence)."""

from __future__ import annotations

from dataclasses import dataclass
import uuid


@dataclass(frozen=True)
class ProbeRule:
    probe_id: str
    experiment: str  # E4 | E5 | E6 | E7
    axis: str
    title: str
    yaml_text: str


def _mk(probe_id: str, experiment: str, axis: str, title: str, det: str) -> ProbeRule:
    rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://sigtrans.local/probes/{probe_id}"))
    yml = f"""title: {title}
id: {rule_uuid}
status: test
logsource:
  category: process_creation
  product: windows
detection:
{det}
"""
    return ProbeRule(probe_id=probe_id, experiment=experiment, axis=axis, title=title, yaml_text=yml)


PROBES: list[ProbeRule] = [
    # ------------------------------------------------------------------
    # E4: Null, Missing, Empty, Array, Negation
    # ------------------------------------------------------------------
    _mk("probe_e4_null_eq", "E4", "null_vs_missing_vs_empty", "Field equals null",
        "  sel:\n    User: null\n  condition: sel"),
    _mk("probe_e4_empty_eq", "E4", "empty_string", "Field equals empty string",
        "  sel:\n    User: ''\n  condition: sel"),
    _mk("probe_e4_not_filter_missing", "E4", "negation_missing_field", "Negated filter on missing/null ParentImage",
        "  sel:\n    EventID: 1\n  flt:\n    ParentImage: 'C:\\\\Windows\\\\explorer.exe'\n  condition: sel and not flt"),
    _mk("probe_e4_not_null_filter", "E4", "negation_null_filter", "Negated null filter on User",
        "  sel:\n    EventID: 1\n  flt:\n    User: null\n  condition: sel and not flt"),
    _mk("probe_e4_not_empty_filter", "E4", "negation_empty_filter", "Negated empty-string filter on ParentImage",
        "  sel:\n    EventID: 1\n  flt:\n    ParentImage: ''\n  condition: sel and not flt"),
    _mk("probe_e4_exists_true", "E4", "exists_true", "Exists true on User",
        "  sel:\n    User|exists: true\n  condition: sel"),
    _mk("probe_e4_exists_false", "E4", "exists_false", "Exists false on User",
        "  sel:\n    User|exists: false\n  condition: sel"),
    _mk("probe_e4_array_contains", "E4", "array_element_match", "Array contains admin",
        "  sel:\n    Tags|contains: 'admin'\n  condition: sel"),
    _mk("probe_e4_array_null", "E4", "array_null", "Array equals null",
        "  sel:\n    Tags: null\n  condition: sel"),
    _mk("probe_e4_array_exists", "E4", "array_exists", "Array exists true (distinguishing [] vs missing)",
        "  sel:\n    Tags|exists: true\n  condition: sel"),

    # ------------------------------------------------------------------
    # E5: Tokenization, Paths, URLs, Flags, Wildcards, Unicode
    # ------------------------------------------------------------------
    _mk("probe_e5_contains_flag", "E5", "hyphen_flag_contains", "Contains -EncodedCommand",
        "  sel:\n    CommandLine|contains: '-EncodedCommand'\n  condition: sel"),
    _mk("probe_e5_contains_url", "E5", "url_query_contains", "Contains URL with query",
        "  sel:\n    CommandLine|contains: 'https://evil.example/a?x=1&y=2'\n  condition: sel"),
    _mk("probe_e5_contains_unc", "E5", "unc_backslash_contains", "Contains UNC backslash path",
        "  sel:\n    CommandLine|contains: '\\\\\\\\10.0.0.5\\\\share'\n  condition: sel"),
    _mk("probe_e5_wildcard_newline", "E5", "wildcard_newline_dotall", "Wildcard across newline",
        "  sel:\n    CommandLine|contains: 'NoProfile*EncodedCommand'\n  condition: sel"),
    _mk("probe_e5_endswith_exe", "E5", "endswith_path", "Image endswith powershell.exe",
        "  sel:\n    Image|endswith: '\\\\powershell.exe'\n  condition: sel"),
    _mk("probe_e5_unicode_eszett", "E5", "unicode_casefold", "Unicode eszett case folding",
        "  sel:\n    CommandLine|contains: 'strasse.exe'\n  condition: sel"),
    _mk("probe_e5_unicode_turkish_i", "E5", "unicode_turkish_i", "Unicode Turkish dotted I case folding",
        "  sel:\n    CommandLine|contains: 'istanbul.exe'\n  condition: sel"),
    _mk("probe_e5_cased", "E5", "case_sensitive_modifier", "Cased Admin vs admin",
        "  sel:\n    User|cased: 'Admin'\n  condition: sel"),

    # ------------------------------------------------------------------
    # E6: Regex and Escaping (shorthands, flags, multiline, backslashes, lookahead)
    # ------------------------------------------------------------------
    _mk("probe_e6_re_basic", "E6", "regex_case_sensitive", "Regex case-sensitive Invoke-[A-Z]+",
        "  sel:\n    CommandLine|re: 'Invoke-[A-Z]+'\n  condition: sel"),
    _mk("probe_e6_re_ignorecase", "E6", "regex_flag_i", "Regex |re|i case-insensitive",
        "  sel:\n    CommandLine|re|i: 'invoke-[a-z]+'\n  condition: sel"),
    _mk("probe_e6_re_backslash", "E6", "regex_backslash_escape", "Regex literal backslash path",
        "  sel:\n    Image|re: 'Windows\\\\System32\\\\cmd\\.exe$'\n  condition: sel"),
    _mk("probe_e6_re_dotstar_newline", "E6", "regex_dotstar_newline", "Regex .* across newline without |s",
        "  sel:\n    ScriptBlockText|re: 'Write-Host.*Invoke-Expression'\n  condition: sel"),
    _mk("probe_e6_re_flag_s_dotall", "E6", "regex_flag_s", "Regex |re|s DOTALL across newline",
        "  sel:\n    ScriptBlockText|re|s: 'Write-Host.*Invoke-Expression'\n  condition: sel"),
    _mk("probe_e6_re_flag_m_multiline", "E6", "regex_flag_m", "Regex |re|m multiline anchor",
        "  sel:\n    ScriptBlockText|re|m: '^Invoke-Expression'\n  condition: sel"),
    _mk("probe_e6_re_digit_shorthand", "E6", "regex_digit_shorthand", "Regex \\d+ shorthand",
        "  sel:\n    CommandLine|re: 'listen=\\d{4}'\n  condition: sel"),
    _mk("probe_e6_re_space_shorthand", "E6", "regex_space_shorthand", "Regex \\s+ shorthand",
        "  sel:\n    CommandLine|re: 'whoami\\s+/all'\n  condition: sel"),
    _mk("probe_e6_re_word_shorthand", "E6", "regex_word_shorthand", "Regex \\w+ shorthand",
        "  sel:\n    CommandLine|re: '\\w+\\.exe'\n  condition: sel"),
    _mk("probe_e6_re_word_boundary", "E6", "regex_word_boundary", "Regex word boundary \\b",
        "  sel:\n    CommandLine|re: '\\bwhoami\\b'\n  condition: sel"),
    _mk("probe_e6_re_noncap", "E6", "regex_non_capturing_group", "Regex non-capturing group (?:a|b)",
        "  sel:\n    CommandLine|re: '(?:powershell|pwsh)\\.exe'\n  condition: sel"),

    # ------------------------------------------------------------------
    # E7: Modifier Composition & CIDR / Numeric / Fieldref / Base64
    # ------------------------------------------------------------------
    _mk("probe_e7_contains_all", "E7", "contains_all", "Contains all flags",
        "  sel:\n    CommandLine|contains|all:\n      - '-NoP'\n      - '-EncodedCommand'\n  condition: sel"),
    _mk("probe_e7_windash_contains", "E7", "windash_contains", "Windash contains -EncodedCommand",
        "  sel:\n    CommandLine|windash|contains: '-EncodedCommand'\n  condition: sel"),
    _mk("probe_e7_windash_contains_all", "E7", "windash_contains_all", "Windash + contains + all chain",
        "  sel:\n    CommandLine|windash|contains|all:\n      - '-NoP'\n      - '-EncodedCommand'\n  condition: sel"),
    _mk("probe_e7_cidr_12", "E7", "cidr_non_octet_boundary", "CIDR 172.16.0.0/12",
        "  sel:\n    DestinationIp|cidr: '172.16.0.0/12'\n  condition: sel"),
    _mk("probe_e7_cidr_20", "E7", "cidr_20_non_octet", "CIDR 10.10.16.0/20",
        "  sel:\n    DestinationIp|cidr: '10.10.16.0/20'\n  condition: sel"),
    _mk("probe_e7_cidr_24", "E7", "cidr_24", "CIDR 192.168.1.0/24",
        "  sel:\n    SourceIp|cidr: '192.168.1.0/24'\n  condition: sel"),
    _mk("probe_e7_numeric_gte", "E7", "numeric_gte", "DestinationPort >= 1024",
        "  sel:\n    DestinationPort|gte: 1024\n  condition: sel"),
    _mk("probe_e7_fieldref", "E7", "fieldref_eq", "Image equals ParentImage",
        "  sel:\n    Image|fieldref: ParentImage\n  condition: sel"),
    _mk("probe_e7_base64_contains", "E7", "base64_contains", "Base64 + contains pipe modifier",
        "  sel:\n    CommandLine|base64|contains: 'Invoke-Expression'\n  condition: sel"),
]
