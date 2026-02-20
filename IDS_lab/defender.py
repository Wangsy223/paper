"""
Defender module: generate Snort rules from a payload.
Replace the LLM stub with an API call to your chosen model.
"""
import shlex


def _escape_for_pcre(s):
    # very small helper to escape slashes; for production use a robust sanitizer
    return s.replace('/', '\\/')


def generate_rule(payload, out_path):
    """Generate a simple Snort PCRE rule from payload and write to out_path.

    In production, call an LLM API to craft robust PCREs and tune rule metadata.
    """
    pcre = _escape_for_pcre(payload)
    rule = f"alert tcp any any -> any any (msg:\"auto rule for payload\"; pcre:\"/{pcre}/i\"; sid:1000001; rev:1;)\n"
    with open(out_path, 'w') as f:
        f.write('# auto-generated rule\n')
        f.write(rule)
    return out_path
