"""Run every fixture case against its rule, then check the build output."""

import configparser

import pytest
import yaml

import dac

CASES = [
    pytest.param(path, case, id=f"{path.stem}: {case['name']}")
    for path in dac.rule_files()
    for case in yaml.safe_load(dac.fixture_path(path).read_text(encoding="utf-8"))["cases"]
]


@pytest.mark.parametrize("path, case", CASES)
def test_case(path, case):
    alerts = dac.run_rule(path, dac.expand(case))
    if case["expect"] == "alert":
        assert alerts > 0, "rule missed an attack it should catch"
    elif case["expect"] == "no_alert":
        assert alerts == 0, "rule fired on normal activity"
    elif case["expect"] == "known_gap":
        assert alerts == 0, "gap is closed: change this case to 'alert'"
    else:
        pytest.fail(f"unknown expect value: {case['expect']}")


def test_benign_events_do_not_trigger_other_rules():
    """Normal activity written for one rule must stay quiet in all of them."""
    benign = [(p, c) for p in dac.rule_files()
              for c in yaml.safe_load(dac.fixture_path(p).read_text(encoding="utf-8"))["cases"]
              if c["expect"] == "no_alert"]
    noisy = [f"{rule.stem} fired on '{case['name']}'"
             for _, case in benign for rule in dac.rule_files()
             if dac.run_rule(rule, dac.expand(case))]
    assert not noisy


def test_lint_is_clean():
    assert dac.lint() == []


def test_build(tmp_path, monkeypatch):
    monkeypatch.setattr(dac, "BUILD", tmp_path)
    dac.build()
    conf = configparser.RawConfigParser()
    conf.optionxform = str
    conf.read(tmp_path / dac.APP / "default" / "savedsearches.conf", encoding="utf-8")
    assert len(conf.sections()) == len(dac.rule_files())
    for name in conf.sections():
        search = conf[name]["search"]
        assert search.startswith("`dac_index` ")
        assert 'source="WinEventLog:' not in search
        assert conf[name]["disabled"] == "1", "experimental rules must ship disabled"
