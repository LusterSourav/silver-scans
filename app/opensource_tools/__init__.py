"""
Open Source Security Tools Integration for Silver Scan
Comprehensive open source alternatives to premium mobile security tools
"""

# The integrations are imported on first use. Importing this package for a helper such as safe_io
# then does not start the tool probes that some integration modules run at import time.
import importlib

_EXPORTS = {
    "MobSFIntegration": ".mobsf_integration",
    "FridaIntegration": ".frida_integration",
    "DrozerIntegration": ".drozer_integration",
    "ObjectionIntegration": ".objection_integration",
    "CuckooIntegration": ".cuckoo_integration",
    "DependencyCheckIntegration": ".dependency_check_integration",
    "TruffleHogIntegration": ".trufflehog_integration",
    "GhidraIntegration": ".ghidra_integration",
    "Radare2Integration": ".radare2_integration",
    "JADXIntegration": ".jadx_integration",
    "ApktoolIntegration": ".apktool_integration",
    "MISPIntegration": ".misp_integration",
    "OpenCTIIntegration": ".opencti_integration",
    "YetiIntegration": ".yeti_integration",
    "CVESearchIntegration": ".cve_search_integration",
    "GrypeIntegration": ".grype_integration",
    "TrivyIntegration": ".trivy_integration",
    "GitLeaksIntegration": ".gitleaks_integration",
    "DetectSecretsIntegration": ".detect_secrets_integration",
    "ProGuardIntegration": ".proguard_integration",
}

__all__ = list(_EXPORTS)


def __getattr__(name):
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module, __name__), name)
    globals()[name] = value
    return value
