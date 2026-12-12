import pytest

from zer0x.state import ScanProfile
from zer0x.toolargs import (
    dnsx_args, httpx_args, katana_args, naabu_args, nmap_service_args, subfinder_args,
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
    # Host already known alive: no discovery probes, and only the ports
    # already found open are fingerprinted (never the top-1000 default).
    assert "-Pn" in args
    assert args[args.index("-p") + 1] == "80,443"
    assert args[args.index("--host-timeout") + 1] == "60s"
