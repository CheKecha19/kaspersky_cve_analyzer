# vulners.py
from __future__ import annotations

from .config import exp_log


def parse_vulners(cve_id: str, data: dict) -> dict:
    result = {
        "epss": None,
        "cisa_kev": False,
        "cvss_score": None,
        "cvss_vector": None,
        "exploit_refs": [],
    }
    try:
        records = data.get("data") or {}
        cve_data = (records.get("documents") or records).get(cve_id, {})
        if not cve_data:
            return result
        epss_info = cve_data.get("epss", [])
        if epss_info and isinstance(epss_info, list):
            try:
                result["epss"] = max(float(item.get("epss", 0)) for item in epss_info)
            except (ValueError, TypeError):
                pass
        if cve_data.get("cisa_kev"):
            result["cisa_kev"] = True
        elif cve_data.get("enchantments", {}).get("cisa_kev"):
            result["cisa_kev"] = True
        cvss_list = cve_data.get("cvss", [])
        if isinstance(cvss_list, dict):
            cvss_list = [cvss_list]
        if cvss_list and isinstance(cvss_list, list):
            try:
                best_cvss = max(cvss_list, key=lambda x: x.get("score", 0))
                result["cvss_score"] = float(best_cvss.get("score"))
                result["cvss_vector"] = best_cvss.get("vector")
            except (ValueError, TypeError):
                pass
        v3 = cve_data.get("cvss3") or {}
        v3 = v3.get("cvssV3", v3) if isinstance(v3, dict) else {}
        if str(v3.get("version", "")).startswith("3"):
            result.update(version_v3=v3["version"], score_v3=v3.get("baseScore"))
        elif str(result.get("cvss_vector")).startswith("CVSS:3."):
            result.update(
                version_v3=result["cvss_vector"][5:8], score_v3=result["cvss_score"]
            )
        refs = cve_data.get("references") or []
        if not refs and (
            len(
                records.get("documents") or [k for k in records if k.startswith("CVE-")]
            )
            == 1
        ):
            refs = records.get("references", [])
        if isinstance(refs, dict):
            refs = [
                r for group in refs.values() if isinstance(group, list) for r in group
            ]

        for ref in refs:
            ref_type = (ref.get("type") or "").lower()
            if ref_type in ("exploit", "poc", "metasploit", "githubexploit"):
                ref_url = ref.get("href") or ref.get("url")
                if ref_url:
                    result["exploit_refs"].append(ref_url)
    except Exception as e:
        exp_log.debug("Vulners enrich error for %s: %s", cve_id, e)
    return result
