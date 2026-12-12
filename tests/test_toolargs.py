import pytest

from zer0x.state import ScanProfile
from zer0x.toolargs import (
    dnsx_args, httpx_args, katana_args, naabu_args, nmap_executor_timeout_s,
    nmap_service_args, resolve_nmap_args, subfinder_args,
)


def test_subfinder_all_is_opt_in():
    assert "-all" not in subfinder_args("example.com")
    assert "-all" in subfinder_args("example.com", all_sources=True)


def test_dnsx_carries_the_wildcard_rule():
    args = dnsx_args(wildcard_threshold=5)
    assert "-auto-wildcard" in args
    assert args[args.index("-wt") + 1] == "5"
    assert "-cname" in args
    with pytest.raises(ValueError):
        dnsx_args(wildcard_threshold=0)


def test_httpx_emits_jsonl_with_hashes():
    args = httpx_args(ScanProfile(), rate=50)
    assert "-json" in args
    assert args[args.index("-hash") + 1] == "sha256"
    assert "-favicon" in args
    assert "-cdn" in args
    assert args[args.index("-rl") + 1] == "50"


def test_naabu_excludes_cdn_by_default():
    # Point 9: -exclude-cdn alone restricts CDN IPs in naabu itself;
    # there is no -ports flag, and no shared port restriction.
    args = naabu_args()
    assert "-exclude-cdn" in args
    assert "-ports" not in args and "-p" not in args
    assert args[args.index("-top-ports") + 1] == "100"
    assert "-exclude-cdn" not in naabu_args(exclude_cdn=False)


def test_katana_scope_and_known_files():
    args = katana_args()
    assert args[args.index("-fs") + 1] == "rdn"
    assert "-kf" in args
    assert "-jsonl" in args


def test_katana_known_files_needs_depth_three():
    with pytest.raises(ValueError):
        katana_args(depth=2, known_files=True)
    assert "-kf" not in katana_args(depth=2, known_files=False)


def test_katana_rejects_unknown_scope():
    with pytest.raises(ValueError):
        katana_args(field_scope="root")


def test_nmap_never_runs_vuln_scripts():
    args = nmap_service_args([80, 443])
    assert "--script" not in args
    # Only the ports already found open are fingerprinted; no -Pn by
    # default (v1.13.1 - plain-nmap behaviour, operator's call).
    assert "-Pn" not in args
    assert args[args.index("-p") + 1] == "80,443"
    assert args[args.index("--host-timeout") + 1] == "60s"


def test_nmap_discovery_default_top1000_no_pn_longer_host_timeout():
    # v1.13.1: discovery = plain `nmap <ip>` port set, host discovery
    # on, and a host-timeout a filtered top-1000 scan can finish in.
    args = resolve_nmap_args(None, state_profile=ScanProfile()).args
    assert args[args.index("--top-ports") + 1] == "1000"
    assert "-Pn" not in args
    assert args[args.index("--host-timeout") + 1] == "300s"
    assert "--open" in args and "-sV" in args
    assert args[args.index("--max-parallelism") + 1] == "10"
    # Executor ceiling follows the host-timeout, incl. extra override.
    assert nmap_executor_timeout_s(args) == 330.0
    assert nmap_executor_timeout_s(
        ["--host-timeout", "60s", "--host-timeout=5m"]) == 330.0
    assert nmap_executor_timeout_s(nmap_service_args([80])) == 90.0
