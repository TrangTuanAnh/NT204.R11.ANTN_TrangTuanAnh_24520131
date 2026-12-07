"""Kiểm thử phân mức cảnh báo theo priority và classtype."""

from __future__ import annotations

import pytest

from src.alert.severity import SeverityPolicy, rank
from src.config import DEFAULT_CLASSTYPE_PRIORITY, SEVERITY_LEVELS, Config


@pytest.mark.parametrize("priority, classtype, expected", [
    (1, None, ("CRITICAL", "priority")), (2, "trojan-activity", ("HIGH", "priority")),
    (3, None, ("MEDIUM", "priority")), (4, None, ("LOW", "priority")),
    (0, "trojan-activity", ("LOW", "default")), (250, None, ("LOW", "default")),
    (None, "trojan-activity", ("CRITICAL", "classtype")), (None, "Trojan-Activity", ("CRITICAL", "classtype")),
    (None, "network-scan", ("MEDIUM", "classtype")),
    (None, "tcp-connection", ("LOW", "classtype")), (None, "khong-co-trong-bang", ("LOW", "default")),
    (None, None, ("LOW", "default")),
])
def test_default_mapping(priority, classtype, expected):
    assert SeverityPolicy(Config()).classify(priority, classtype) == expected


def test_default_classtype_table_follows_snort():
    assert len(DEFAULT_CLASSTYPE_PRIORITY) == 38
    assert DEFAULT_CLASSTYPE_PRIORITY["web-application-attack"] == 1
    assert DEFAULT_CLASSTYPE_PRIORITY["attempted-recon"] == 2


def test_partial_tables_merge_with_defaults():
    config = Config(severity_by_priority={"2": "critical"}, classtype_priority={"Noi-Bo": 2},
                    default_severity="medium")
    policy = SeverityPolicy(config)
    assert policy.classify(2, None) == ("CRITICAL", "priority")
    assert policy.classify(1, None) == ("CRITICAL", "priority")
    assert policy.classify(None, "noi-bo") == ("CRITICAL", "classtype")
    assert policy.classify(None, "NOI-BO") == ("CRITICAL", "classtype")
    assert policy.classify(None, "web-application-attack") == ("CRITICAL", "classtype")
    assert policy.classify(None, None) == ("MEDIUM", "default")


def test_rank_orders_levels():
    assert sorted(SEVERITY_LEVELS, key=rank) == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
