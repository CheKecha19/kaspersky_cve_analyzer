# aggregate.py
"""Assemble the same two reports from independently arriving results."""
from .analysis import ExploitData, SourceData, assemble_cve
from .circl import CirclResult
from .detail import Col
from .msrc import MsrcResult
from .nvd import NvdResult
from .osv import OsvResult
from .workers import RESULT_TYPES


def restore(name, value):
    if name in RESULT_TYPES and value is not None:
        return RESULT_TYPES[name](**value)
    return value


def assemble(cid, meta, config, expected, received, additional):
    def value(name, default=None):
        return received.get(name, ("pending", None))[1] or default

    sources = SourceData(
        value("NVD", NvdResult()), value("OSV", OsvResult()),
        value("CIRCL", CirclResult()), value("MSRC", MsrcResult()),
        value("Vulners ID", {}),
    )
    kev = value("CISA KEV")
    if not kev and sources.vulners.get("cisa_kev"):
        kev = {"due_date": "N/A", "required_action": "N/A",
               "ransomware": "Unknown", "_source": "vulners"}
    found = {}
    checked = []
    errors = []
    for name in sorted(additional & expected):
        status, urls = received.get(name, ("pending", None))
        if status in ("data", "empty", "error"):
            checked.append(name)
        if status in ("pending", "skipped", "error"):
            errors.append(name)
        if urls:
            found[name] = list(urls)
    # References supplied by the existing batch API also appear in fast mode.
    refs = sources.vulners.get("exploit_refs") or []
    if refs:
        found["vulners.com"] = list(dict.fromkeys(found.get("vulners.com", []) + refs))
    exploit = None
    if config.flags.exploit_check or found:
        text = f"Найдено в {len(found)} источниках: {', '.join(found)}" if found else (
            "Проверка неполная" if errors else "Не найдено подтверждений о наличии публичных эксплойтов"
        )
        exploit = ExploitData(text, list(found),
                              [f"[{name}] {url}" for name, urls in found.items() for url in urls],
                              checked, errors)
    result = assemble_cve(cid, meta, config, sources, exploit, kev)
    pending = sorted(expected - received.keys())
    failed = sorted(name for name, (status, _) in received.items()
                    if status in ("error", "skipped"))
    if not kev and ("CISA KEV" not in received or received["CISA KEV"][0] in ("error", "skipped")):
        result.row[Col.CISA_KEV] = "Не проверено"
    if not (
        refs or (exploit and exploit.found_urls)
        or "Exploit" in sources.nvd.tags
    ) and (pending or failed) and result.summary[6] == "Не выявлен":
        result.summary[6] = "Не выявлен (проверка неполная)"
    return result
